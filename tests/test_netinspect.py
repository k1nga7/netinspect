import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import yaml

from netinspect.collectors import huawei as hw
from netinspect.collectors import linux as lx
from netinspect.collectors import network as nw
from netinspect.config import ConfigError, Device, load_thresholds
from netinspect.connectors import CommandFailed, _check_network_command
from netinspect.history import HistoryStore, make_redacted_diff, normalize_config
from netinspect.models import RunResult, TargetResult
from netinspect.report import generate_reports
from netinspect.rules import check_huawei, check_linux, check_network
from netinspect.runner import apply_suppressions, clean_config_output, run_inspection
from netinspect.secrets import SecretResolver
from netinspect.config import load_inventory
from netinspect import vendors

TH = load_thresholds(None)


def _dev(**kw):
    base = dict(id="d1", name="测试设备", region="HQ", os="linux", role="server", model="Ubuntu 24.04",
                host="192.0.2.1", port=22, username="root", password_env="TEST_PASSWORD")
    base.update(kw)
    return Device(**base)


class LinuxParserTests(unittest.TestCase):
    def test_system_and_cpu(self):
        sys_out = ("HOSTNAME=hq-app\nOS=Ubuntu 24.04.5 LTS\nKERNEL=6.8.0-45-generic\nARCH=x86_64\n"
                   "UPTIME=864000.5\nBOOTTIME=2026-12-01 08:00:00\nNTP=yes\nNTP_ENABLED=yes\nTIMEZONE=Asia/Shanghai\nREBOOT_REQUIRED=no\n")
        s = lx.parse_linux_system(sys_out)
        self.assertEqual(s["os"], "Ubuntu 24.04.5 LTS")
        self.assertTrue(s["ntp_synced"])
        self.assertAlmostEqual(s["uptime_days"], 10.0, places=1)
        self.assertFalse(s["reboot_required"])
        vm = ("procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
              " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n"
              " 1  0      0 100000  20000 300000    0    0     1     2   10   20  5  3 90  1  1\n"
              " 1  0      0 100000  20000 300000    0    0     0     0  100  200 12  4 82  1  1\n")
        cpu = lx.parse_vmstat(vm)
        self.assertEqual(cpu["cpu_usage_percent"], 18)
        self.assertEqual(cpu["cpu_user_percent"], 12)
        load = lx.parse_loadavg("0.50 0.40 0.30 2/200 12345\n", 4)
        self.assertEqual(load["load_per_core"], 0.12)

    def test_memory_disk_ip_ports_sshd_accounts(self):
        mem = lx.parse_meminfo("MemTotal: 16000000 kB\nMemAvailable: 4000000 kB\nSwapTotal: 2000000 kB\nSwapFree: 1000000 kB\n")
        self.assertEqual(mem["mem_used_percent"], 75.0)
        self.assertEqual(mem["swap_used_percent"], 50.0)
        df = ("Filesystem Type 1K-blocks Used Available Capacity Mounted on\n"
              "/dev/sda1 ext4 100000000 85000000 15000000 85% /\n"
              "/dev/sdb1 ext4 200000000 50000000 150000000 25% /data\n")
        mounts = lx.parse_df_capacity(df)
        self.assertEqual(len(mounts), 2)
        self.assertEqual(mounts[0]["used_percent"], 85.0)
        ino = ("Filesystem Inodes IUsed IFree IUse% Mounted on\n"
               "/dev/sda1 1000 850 150 85% /\n/dev/sdb1 1000 10 990 1% /data\n")
        self.assertEqual(lx.parse_df_inode(ino)[0]["used_percent"], 85.0)
        ip_out = ("@@ADDR@@\neth0 UP 192.0.2.77/24\nlo UNKNOWN 127.0.0.1/8\n"
                  "@@LINK@@\neth0 UP aa:bb:cc:dd:ee:ff <BROADCAST>\nlo UNKNOWN 00:00:00:00:00:00\n"
                  "@@ROUTE@@\ndefault via 192.0.2.1 dev eth0\n192.0.2.0/24 dev eth0 proto kernel scope link\n"
                  "@@DNS@@\nnameserver 192.0.2.53\nnameserver 198.51.100.53\n")
        net = lx.parse_ip_output(ip_out)
        self.assertEqual(net["default_gateways"][0]["via"], "192.0.2.1")
        self.assertEqual(net["dns_servers"], ["192.0.2.53", "198.51.100.53"])
        self.assertEqual(next(i for i in net["interfaces"] if i["name"] == "eth0")["mac"], "aa:bb:cc:dd:ee:ff")
        ss = ('Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
              'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
              'udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* users:(("systemd-resolve",pid=2,fd=4))\n')
        ports = lx.parse_ss(ss)
        self.assertEqual(len(ports), 2)
        self.assertEqual(ports[0]["port"], 22)
        sshd = lx.parse_sshd("port 22\npermitrootlogin yes\npasswordauthentication yes\nmaxauthtries 6\n")
        self.assertEqual(sshd["permit_root_login"], "yes")
        self.assertEqual(sshd["max_auth_tries"], 6)
        acc = lx.parse_accounts("@@UID0@@\nroot\n@@NOPW@@\n@@SUDO@@\nops,admin\n@@AUTHKEYS@@\n2 /root/.ssh/authorized_keys\n@@JOURNAL_FAIL@@\n35\n@@LASTB@@\nbtmp begins Mon Dec 1\n")
        self.assertEqual(acc["extra_uid0_users"], [])
        self.assertEqual(acc["ssh_failed_24h"], 35)
        self.assertEqual(acc["sudo_users"], ["admin", "ops"])

    def test_linux_rules(self):
        dev = _dev()
        metrics = {
            "system": {"reboot_required": True, "ntp_synced": False},
            "cpu": {"cpu_usage_percent": 95, "load_per_core": 3.5, "cores": 2, "load1": 7.0},
            "memory": {"mem_used_percent": 85, "swap_used_percent": 60, "swap_total_mb": 100, "swap_used_mb": 60},
            "disks": [{"mount": "/", "type": "ext4", "used_percent": 92, "size_gb": 100, "used_gb": 92, "avail_gb": 8}],
            "inodes": [{"mount": "/", "used_percent": 85}],
            "network": {"interfaces": [{"name": "lo", "state": "UNKNOWN"}], "default_gateways": [], "dns_servers": []},
            "sshd": {"permit_root_login": "yes", "password_authentication": "yes", "permit_empty_passwords": "yes"},
            "accounts": {"extra_uid0_users": ["backdoor"], "empty_password_users": ["guest"], "ssh_failed_24h": 150},
            "failed_units": ["nginx.service"], "watched_services": {"docker": "inactive"},
            "docker": {"containers": [{"name": "c1", "state": "restarting", "status": "Restarting (1)"},
                                      {"name": "c2", "state": "exited", "status": "Exited (0)"}]},
            "certificates": [{"endpoint": "example.com:443", "not_after": "2026-12-20", "days_left": 4}],
        }
        ids = {f.rule_id: f.severity for f in check_linux(dev, metrics, TH)}
        self.assertEqual(ids["linux.cpu.high"], "critical")
        self.assertEqual(ids["linux.memory.warn"], "warning")
        self.assertEqual(ids["linux.disk./"], "critical")
        self.assertEqual(ids["linux.inode./"], "warning")
        self.assertEqual(ids["linux.ssh.empty_password"], "critical")
        self.assertEqual(ids["linux.ssh.root_password_login"], "warning")
        self.assertEqual(ids["linux.ssh.bruteforce"], "critical")
        self.assertEqual(ids["linux.account.uid0"], "critical")
        self.assertEqual(ids["linux.service.docker"], "critical")
        self.assertEqual(ids["linux.docker.unhealthy"], "warning")
        self.assertEqual(ids["linux.docker.exited"], "info")
        self.assertEqual(ids["linux.network.no_default_route"], "warning")
        self.assertEqual(ids["linux.cert.example.com:443"], "critical")
        self.assertEqual(ids["linux.ntp.unsynced"], "warning")


class HuaweiParserTests(unittest.TestCase):
    def test_version(self):
        usg = ("Huawei Versatile Routing Platform Software\n"
               "VRP (R) software, Version 5.170 (USG6300E V600R007C20SPC500)\n"
               "HUAWEI USG6315E uptime is 123 days, 4 hours, 5 minutes\n")
        v = hw.parse_huawei_version(usg)
        self.assertEqual(v["model"], "USG6315E")
        self.assertEqual(v["vrp_version"], "5.170")
        self.assertEqual(v["software_version"], "USG6300E V600R007C20SPC500")
        self.assertEqual(v["uptime_days"], 123.2)
        sw = ("Huawei Versatile Routing Platform Software\n"
              "VRP (R) software, Version 5.170 (S5731S-H V200R019C10SPC500)\n"
              "HUAWEI S5731S-H48T4X-A uptime is 10 days, 3 hours, 2 minutes\n")
        v2 = hw.parse_huawei_version(sw)
        self.assertEqual(v2["model"], "S5731S-H48T4X-A")
        self.assertIn("S5731S-H", v2["software_version"])
        # 实测 S5731 输出格式：HUAWEI <model> Routing Switch uptime is ...
        sw_real = ("Huawei Versatile Routing Platform Software\n"
                   "VRP (R) software, Version 5.170 (S5731 V200R022C00SPC500)\n"
                   "HUAWEI S5731S-H24T4XC-A Routing Switch uptime is 7 weeks, 4 days, 13 hours, 52 minutes\n")
        v3 = hw.parse_huawei_version(sw_real)
        self.assertEqual(v3["model"], "S5731S-H24T4XC-A")
        self.assertEqual(v3["vrp_version"], "5.170")
        self.assertEqual(v3["software_version"], "S5731 V200R022C00SPC500")
        self.assertEqual(v3["uptime_days"], 53.6)

    def test_cpu_memory_formats(self):
        c1 = hw.parse_huawei_cpu("CPU Usage Stat. Cycle: 60 (Second)\nCPU Usage            : 5%  Max: 12%\n")
        self.assertEqual(c1["current_percent"], 5)
        self.assertEqual(c1["max_percent"], 12)
        c2 = hw.parse_huawei_cpu("CPU utilization for five seconds: 35%/0%; one minute: 30%; five minutes: 25%\n")
        self.assertEqual(c2["five_min_percent"], 25)
        self.assertEqual(c2["current_percent"], 35)
        m1 = hw.parse_huawei_memory("Memory Using Percentage Is: 41%\n")
        self.assertEqual(m1["usage_percent"], 41)
        m2 = hw.parse_huawei_memory("Memory utilization  for five seconds: 14%/6%; one minute: 13%; five minutes: 12%\n")
        self.assertEqual(m2["usage_percent"], 14)
        self.assertEqual(m2["five_min_percent"], 12)
        # 实测 USG6315E 浮点 CPU 与 ten seconds 格式
        c3 = hw.parse_huawei_cpu(
            "CPU Usage Stat. Cycle: 60 (Second)\n"
            "CPU Usage : 28.2% Max: 62.0%\n"
            "CPU utilization for ten seconds: 28.2% : one minute: 23.1% : five minutes: 21.8%\n"
        )
        self.assertEqual(c3["current_percent"], 28.2)
        self.assertEqual(c3["max_percent"], 62)
        self.assertEqual(c3["five_sec_percent"], 28.2)
        self.assertEqual(c3["one_min_percent"], 23.1)
        self.assertEqual(c3["five_min_percent"], 21.8)
        c4 = hw.parse_huawei_cpu("CPU Usage : 4% Max: 59%\nCPU utilization for five seconds: 4%: one minute: 4%: five minutes: 4%\n")
        self.assertEqual(c4["current_percent"], 4)
        self.assertEqual(c4["five_sec_percent"], 4)
        # 实测 USG6315E 内存输出包含管理面/设备/动态内存
        m3 = hw.parse_huawei_memory(
            "Memory Using Percentage Is: 61%\n"
            "Memory Using Percentage Is: 49%\n"
            "Dynamic Memory Using Percentage Is: 51%\n"
        )
        self.assertEqual(m3["usage_percent"], 61)
        self.assertEqual(m3["device_usage_percent"], 49)
        self.assertEqual(m3["dynamic_usage_percent"], 51)

    def test_interfaces_routing_ntp_config(self):
        intf = ("Interface                   PHY   Protocol InUti OutUti   inErrors  outErrors\n"
                "GigabitEthernet0/0/1        up    up       1%     2%          0          3\n"
                "GigabitEthernet0/0/2        down  down     0%     0%          0          0\n"
                "GigabitEthernet0/0/3        *down down     0%     0%          0          0\n"
                "XGigabitEthernet0/0/4       up    up      10%    20%          1          0\n")
        info = hw.parse_huawei_interfaces(intf)
        self.assertEqual(info["summary"], {"total": 4, "up": 2, "down": 1, "admin_down": 1, "with_errors": 2})
        self.assertTrue(info["interfaces"][2]["admin_down"])
        self.assertEqual(info["interfaces"][0]["out_errors"], 3)
        rt = hw.parse_huawei_routing_stats("Total: 20\nActive: 15\nAdded: 15\nDeleted: 0\nFreed: 0\n")
        self.assertEqual(rt["active"], 15)
        # 实测表格型路由统计
        rt_real = (
            "Summary Prefixes : 25\n"
            "Proto     total      active      added        deleted      freed\n"
            "DIRECT    11         11          11           0            0\n"
            "STATIC    14         13          15           2            2\n"
            "Total     27         25          136          109          109\n"
        )
        rt2 = hw.parse_huawei_routing_stats(rt_real)
        self.assertEqual(rt2["total"], 27)
        self.assertEqual(rt2["active"], 25)
        self.assertEqual(rt2["summary_prefixes"], 25)
        self.assertEqual(rt2["protocols"]["static"], {"total": 14, "active": 13})
        self.assertTrue(hw.parse_huawei_ntp("clock status: synchronized\nclock stratum: 3\nreference clock ID: 192.0.2.123\n")["synchronized"])
        self.assertFalse(hw.parse_huawei_ntp("clock status: unsynchronized\n")["synchronized"])
        cfg = ("sysname HQ-SW-01\nstelnet server enable\ntelnet server enable\n"
               "ntp-service unicast-server 192.0.2.163\ninfo-center loghost 192.0.2.78\n"
               "snmp-agent\nsnmp-agent sys-info version v2c v3\nlocal-user admin password irreversible-cipher xxx\n")
        c = hw.parse_huawei_config(cfg)
        self.assertEqual(c["sysname"], "HQ-SW-01")
        self.assertTrue(c["ssh_enabled"])
        self.assertTrue(c["telnet_enabled"])
        self.assertEqual(c["ntp_servers"], ["192.0.2.163"])
        self.assertEqual(c["loghosts"], ["192.0.2.78"])
        self.assertTrue(c["snmp_configured"])
        self.assertEqual(c["snmp_versions"], ["v2c", "v3"])
        self.assertEqual(c["local_user_count"], 1)
        # 实测 USG6315E 配置格式
        usg_cfg = (
            "sysname HQ-FW_USG6315E\n"
            "undo telnet server enable\n"
            "manager-user netadmin\n"
            " service-type web terminal telnet ssh\n"
            "ntp-service unicast-server 192.0.2.124\n"
            "stelnet ipv4 server enable\n"
            "ssh server port 2222\n"
            "snmp-agent sys-info version v2c v3\n"
        )
        c2 = hw.parse_huawei_config(usg_cfg)
        self.assertEqual(c2["sysname"], "HQ-FW_USG6315E")
        self.assertTrue(c2["ssh_enabled"])
        self.assertEqual(c2["ssh_port"], "2222")
        self.assertFalse(c2["telnet_enabled"])
        self.assertEqual(c2["local_user_count"], 1)
        self.assertEqual(c2["ntp_servers"], ["192.0.2.124"])
        self.assertEqual(c2["loghosts"], [])

    def test_huawei_rules(self):
        dev = _dev(id="sw1", name="交换机", os="huawei_vrp", role="switch", monitored_interfaces=["GigabitEthernet0/0/2", "GE9/9/9"])
        metrics = {
            "version": {"uptime_seconds": 120, "uptime_text": "2 minutes"},
            "cpu": {"current_percent": 85, "max_percent": 90, "five_min_percent": 85},
            "memory": {"usage_percent": 95},
            "interface_info": hw.parse_huawei_interfaces(
                "Interface PHY Protocol InUti OutUti inErrors outErrors\n"
                "GigabitEthernet0/0/2 down down 0% 0% 0 0\nGigabitEthernet0/0/1 up up 1% 1% 0 5\n"),
            "routing": {"total": 10, "active": 0},
            "ntp": {"synchronized": False, "status": "unsynchronized", "enabled": True},
            "config_basic": {"ssh_enabled": True, "telnet_enabled": True, "ntp_servers": [], "loghosts": []},
        }
        ids = {f.rule_id: f.severity for f in check_huawei(dev, metrics, TH)}
        self.assertEqual(ids["huawei.cpu.warn"], "warning")
        self.assertEqual(ids["huawei.memory.high"], "critical")
        self.assertEqual(ids["huawei.uptime.recent_reboot"], "warning")
        self.assertEqual(ids["huawei.interface.GigabitEthernet0/0/2.down"], "critical")
        self.assertEqual(ids["huawei.interface.GE9/9/9.missing"], "warning")
        self.assertEqual(ids["huawei.routing.empty"], "critical")
        self.assertEqual(ids["huawei.ntp.unsynced"], "warning")
        self.assertEqual(ids["huawei.config.telnet"], "warning")
        self.assertEqual(ids["huawei.config.ntp"], "warning")
        self.assertEqual(ids["huawei.config.loghost"], "warning")


class MultiVendorParserTests(unittest.TestCase):
    def test_vendor_os_aliases_and_validation(self):
        from netinspect.overlay import normalize_device, validate_device

        self.assertEqual(vendors.normalize_os("huawei"), "huawei_vrp")
        self.assertEqual(vendors.normalize_os("H3C"), "h3c_comware")
        self.assertEqual(vendors.normalize_os("hp_comware"), "h3c_comware")
        self.assertEqual(vendors.normalize_os("cisco"), "cisco_ios")
        self.assertEqual(vendors.normalize_os("RGOS"), "ruijie_os")
        self.assertEqual(vendors.normalize_os("深信服"), "sangfor")
        self.assertIsNone(vendors.normalize_os("unknown_os"))
        self.assertTrue(vendors.is_network_os("h3c_comware"))
        self.assertFalse(vendors.is_network_os("linux"))

        raw = {"id": "h3c-sw", "name": "华三交换机", "region": "HQ", "os": "h3c", "host": "192.0.2.3"}
        dev = Device.from_dict(raw, 0)
        self.assertEqual(dev.os, "h3c_comware")
        self.assertEqual(dev.vendor, "h3c")
        self.assertEqual(normalize_device(raw)["os"], "h3c_comware")
        self.assertEqual(validate_device(normalize_device(raw)), [])
        bad = {"id": "x1", "name": "未知设备", "region": "HQ", "os": "fortinet", "host": "192.0.2.9"}
        self.assertTrue(any("os" in e for e in validate_device(normalize_device(bad))))
        with self.assertRaises(ConfigError):
            Device.from_dict(bad, 0)
        # 各厂商默认 Netmiko 驱动
        self.assertEqual(vendors.netmiko_types("h3c_comware")[0], "hp_comware")
        self.assertEqual(vendors.netmiko_types("cisco_ios")[0], "cisco_ios")
        self.assertEqual(vendors.netmiko_types("ruijie_os")[0], "ruijie_os")
        self.assertTrue(vendors.netmiko_types("sangfor"))

    def test_h3c_parsers(self):
        ver = nw.parse_version(
            "H3C Comware Software, Version 7.1.070, Release 6338P02\n"
            "Copyright (c) 2004-2023 New H3C Technologies Co., Ltd.\n"
            "H3C S5130S-28P-EI uptime is 0 weeks, 2 days, 1 hour, 20 minutes\n", "h3c_comware")
        self.assertEqual(ver["model"], "S5130S-28P-EI")
        self.assertEqual(ver["os_version"], "7.1.070")
        self.assertEqual(ver["software_version"], "Release 6338P02")
        self.assertEqual(ver["patch"], "6338P02")
        self.assertEqual(ver["uptime_days"], 2.1)
        cpu = nw.parse_cpu("Slot 1 CPU 0 CPU usage:\n  4% in last 5 seconds\n  5% in last 1 minute\n  5% in last 5 minutes\n", "h3c_comware")
        self.assertEqual(cpu["current_percent"], 4)
        self.assertEqual(cpu["five_min_percent"], 5)
        mem = nw.parse_memory(
            "Memory statistics are measured in KB:\nSlot 1:\n"
            "         Total    Used    Free    Shared   Buffers  Cached\n"
            "         1000000  300000  700000  0        1000     10000\n", "h3c_comware")
        self.assertEqual(mem["usage_percent"], 30.0)
        intf = nw.parse_interfaces(
            "Interface            Link Speed   Duplex Type PVID Description\n"
            "GE1/0/1              UP   1G(a)   F(a)   A    1    uplink\n"
            "GE1/0/2              DOWN auto    A      A    1\n"
            "GE1/0/3              ADM  auto    A      A    1\n", "h3c_comware")
        self.assertEqual(intf["summary"], {"total": 3, "up": 1, "down": 1, "admin_down": 1, "with_errors": 0})
        self.assertTrue(intf["interfaces"][2]["admin_down"])
        rt = nw.parse_routing("Summary Prefixes : 25\nProto total active added deleted freed\n"
                              "DIRECT 11 11 11 0 0\nTotal 27 25 136 109 109\n", "h3c_comware")
        self.assertEqual((rt["total"], rt["active"]), (27, 25))
        rt2 = nw.parse_routing("Total routes: 12\nActive routes: 10\n", "h3c_comware")
        self.assertEqual((rt2["total"], rt2["active"]), (12, 10))
        ntp = nw.parse_ntp("Clock status: synchronized\nClock stratum: 3\nReference clock ID: 192.0.2.20\n", "h3c_comware")
        self.assertTrue(ntp["synchronized"])
        self.assertEqual(ntp["stratum"], 3)
        self.assertEqual(ntp["reference"], "192.0.2.20")
        cfg = nw.parse_config(
            "sysname H3C-CORE\nstelnet server enable\ntelnet server enable\n"
            "ntp-service unicast-server 192.0.2.20\ninfo-center loghost 192.0.2.30\n"
            "snmp-agent\nsnmp-agent sys-info version v2c v3\nlocal-user netadmin class manage\n", "h3c_comware")
        self.assertEqual(cfg["sysname"], "H3C-CORE")
        self.assertTrue(cfg["ssh_enabled"])
        self.assertTrue(cfg["telnet_enabled"])
        self.assertEqual(cfg["ntp_servers"], ["192.0.2.20"])
        self.assertEqual(cfg["loghosts"], ["192.0.2.30"])
        self.assertEqual(cfg["snmp_versions"], ["v2c", "v3"])
        self.assertEqual(cfg["local_user_count"], 1)

    def test_cisco_parsers(self):
        ver = nw.parse_version(
            "Cisco IOS XE Software, Version 17.03.04\n"
            "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc7)\n"
            "cisco C9300-24T (X86) processor with 1234567K/6147K bytes of memory.\n"
            "hq-cisco uptime is 2 weeks, 3 days, 4 hours, 5 minutes\n", "cisco_ios")
        self.assertEqual(ver["model"], "C9300-24T")
        self.assertEqual(ver["os_version"], "17.03.04")
        self.assertEqual(ver["uptime_days"], 17.2)
        cpu = nw.parse_cpu("CPU utilization for five seconds: 5%/0%; one minute: 4%; five minutes: 4%\n", "cisco_ios")
        self.assertEqual((cpu["current_percent"], cpu["one_min_percent"], cpu["five_min_percent"]), (5, 4, 4))
        mem = nw.parse_memory("Processor Pool Total: 1048576 Used: 524288 Free: 524288\n", "cisco_ios")
        self.assertEqual(mem["usage_percent"], 50.0)
        intf = nw.parse_interfaces(
            "Interface              IP-Address      OK? Method Status                Protocol\n"
            "GigabitEthernet1/0/1   192.0.2.4       YES manual up                    up\n"
            "GigabitEthernet1/0/2   unassigned      YES unset  administratively down down\n"
            "GigabitEthernet1/0/3   unassigned      YES unset  down                  down\n", "cisco_ios")
        self.assertEqual(intf["summary"], {"total": 3, "up": 1, "down": 1, "admin_down": 1, "with_errors": 0})
        self.assertEqual(intf["interfaces"][0]["name"], "GigabitEthernet1/0/1")
        self.assertTrue(intf["interfaces"][1]["admin_down"])
        rt = nw.parse_routing("Route Source Networks Subnets Overhead Memory (bytes)\n"
                              "connected 3 0 0 432\nstatic 1 0 0 144\nTotal 4 1 0 576\n", "cisco_ios")
        self.assertEqual((rt["total"], rt["active"]), (5, 5))
        ntp = nw.parse_ntp("Clock is synchronized, stratum 3, reference is 192.0.2.20\n", "cisco_ios")
        self.assertTrue(ntp["synchronized"])
        self.assertEqual(ntp["stratum"], 3)
        self.assertEqual(ntp["reference"], "192.0.2.20")
        ntp_off = nw.parse_ntp("%NTP is not enabled.\n", "cisco_ios")
        self.assertFalse(ntp_off["synchronized"])
        self.assertFalse(ntp_off["enabled"])
        cfg = nw.parse_config(
            "!\nhostname HQ-CISCO\n!\nip ssh version 2\n!\nline vty 0 4\n transport input ssh\n!\n"
            "ntp server 192.0.2.20\nlogging host 192.0.2.30\nsnmp-server community public RO\n"
            "snmp-server user monitor group RO v3\nusername netadmin privilege 15 secret 5 $1$abc\n", "cisco_ios")
        self.assertEqual(cfg["sysname"], "HQ-CISCO")
        self.assertTrue(cfg["ssh_enabled"])
        self.assertFalse(cfg["telnet_enabled"])
        self.assertEqual(cfg["ntp_servers"], ["192.0.2.20"])
        self.assertEqual(cfg["loghosts"], ["192.0.2.30"])
        self.assertTrue(cfg["snmp_configured"])
        self.assertEqual(cfg["snmp_versions"], ["v2c", "v3"])
        self.assertEqual(cfg["local_user_count"], 1)
        cfg_telnet = nw.parse_config("hostname SW\nline vty 0 4\n transport input telnet ssh\n", "cisco_ios")
        self.assertTrue(cfg_telnet["telnet_enabled"])
        self.assertTrue(cfg_telnet["ssh_enabled"])

    def test_ruijie_and_sangfor_parsers(self):
        ver = nw.parse_version(
            "System description      : Ruijie RG-S5750-48GT4XS-E Switch\n"
            "System uptime           : 10 days, 2 hours, 3 minutes\n"
            "System software version : RGOS 11.0(4)B12P1\n", "ruijie_os")
        self.assertEqual(ver["model"], "RG-S5750-48GT4XS-E")
        self.assertEqual(ver["os_version"], "11.0(4)B12P1")
        self.assertEqual(ver["uptime_days"], 10.1)
        ver_colon = nw.parse_version("System uptime : 00:00:05:06\n", "ruijie_os")
        self.assertEqual(ver_colon["uptime_seconds"], 306)
        intf = nw.parse_interfaces(
            "Interface              IP-Address      OK? Method Status                Protocol\n"
            "GigabitEthernet 0/1    192.0.2.5       YES manual up                    up\n"
            "GigabitEthernet 0/2    unassigned      YES unset  administratively down down\n", "ruijie_os")
        self.assertEqual(intf["interfaces"][0]["name"], "GigabitEthernet 0/1")
        self.assertEqual(intf["summary"]["up"], 1)
        self.assertEqual(intf["summary"]["admin_down"], 1)
        cfg = nw.parse_config(
            "hostname RJ-SW\nenable service ssh-server\nenable service telnet-server\n"
            "ntp server 192.0.2.20\nlogging server 192.0.2.30\nsnmp-server community public RO\n"
            "username netadmin password 0 xxx\n", "ruijie_os")
        self.assertEqual(cfg["sysname"], "RJ-SW")
        self.assertTrue(cfg["ssh_enabled"])
        self.assertTrue(cfg["telnet_enabled"])
        self.assertEqual(cfg["loghosts"], ["192.0.2.30"])
        self.assertEqual(cfg["local_user_count"], 1)

        sv = nw.parse_version("Sangfor NGAF Version: 8.0.85\nModel: AF-2000\nSystem uptime: 45 days, 3 hours, 20 minutes\n", "sangfor")
        self.assertEqual(sv["model"], "AF-2000")
        self.assertEqual(sv["os_version"], "8.0.85")
        self.assertEqual(sv["uptime_days"], 45.1)
        self.assertEqual(nw.parse_cpu("CPU usage: 23%\n", "sangfor")["current_percent"], 23)
        self.assertEqual(nw.parse_memory("Memory usage: 41%\n", "sangfor")["usage_percent"], 41)
        s_intf = nw.parse_interfaces("Interface      Status\neth0           up\neth1           down\n", "sangfor")
        self.assertEqual(s_intf["summary"], {"total": 2, "up": 1, "down": 1, "admin_down": 0, "with_errors": 0})
        s_cfg = nw.parse_config(
            "hostname SF-AF\nssh server enable\nntp server 192.0.2.20\nlogging host 192.0.2.30\n"
            "snmp-server community public RO\nusername netadmin privilege 15 secret 5 $1$xyz\n", "sangfor")
        self.assertTrue(s_cfg["ssh_enabled"])
        self.assertEqual(s_cfg["ntp_servers"], ["192.0.2.20"])
        self.assertEqual(s_cfg["local_user_count"], 1)

    def test_network_rules_per_vendor(self):
        intf_cisco = nw.parse_interfaces(
            "Interface              IP-Address      OK? Method Status                Protocol\n"
            "GigabitEthernet1/0/2   unassigned      YES unset  administratively down down\n", "cisco_ios")
        metrics = {
            "version": {"uptime_seconds": 120, "uptime_text": "2 minutes"},
            "cpu": {"current_percent": 85, "five_min_percent": 85},
            "memory": {"usage_percent": 95},
            "interface_info": intf_cisco,
            "routing": {"total": 10, "active": 0},
            "ntp": {"synchronized": False, "status": "unsynchronized", "enabled": True},
            "config_basic": {"ssh_enabled": True, "telnet_enabled": True, "ntp_servers": [], "loghosts": []},
        }
        for os_name, prefix, iface in (
            ("huawei_vrp", "huawei", "GigabitEthernet1/0/2"),
            ("h3c_comware", "h3c", "GigabitEthernet1/0/2"),
            ("cisco_ios", "cisco", "GigabitEthernet1/0/2"),
            ("ruijie_os", "ruijie", "GigabitEthernet1/0/2"),
            ("sangfor", "sangfor", "GigabitEthernet1/0/2"),
        ):
            dev = _dev(id="sw1", name="交换机", os=os_name, role="switch", monitored_interfaces=[iface, "GE9/9/9"])
            ids = {f.rule_id: f.severity for f in check_network(dev, metrics, TH)}
            self.assertEqual(ids[f"{prefix}.cpu.warn"], "warning", os_name)
            self.assertEqual(ids[f"{prefix}.memory.high"], "critical", os_name)
            self.assertEqual(ids[f"{prefix}.uptime.recent_reboot"], "warning", os_name)
            self.assertEqual(ids[f"{prefix}.interface.{iface}.down"], "critical", os_name)
            self.assertEqual(ids[f"{prefix}.interface.GE9/9/9.missing"], "warning", os_name)
            self.assertEqual(ids[f"{prefix}.routing.empty"], "critical", os_name)
            self.assertEqual(ids[f"{prefix}.ntp.unsynced"], "warning", os_name)
            self.assertEqual(ids[f"{prefix}.config.telnet"], "warning", os_name)
            self.assertEqual(ids[f"{prefix}.config.ntp"], "warning", os_name)
            self.assertEqual(ids[f"{prefix}.config.loghost"], "warning", os_name)
        # 阈值可按厂商覆盖
        custom = {**TH, "cisco": {**TH["cisco"], "cpu_warning": 95, "cpu_critical": 99}}
        dev_c = _dev(id="sw1", name="交换机", os="cisco_ios", role="switch")
        ids_c = {f.rule_id for f in check_network(dev_c, metrics, custom)}
        self.assertNotIn("cisco.cpu.warn", ids_c)

    def test_readonly_guard_clean_config_and_redaction(self):
        for ok_cmd in ("display version", "display current-configuration", "show running-config", "show ip interface brief",
                       "screen-length 0 temporary", "screen-length disable", "terminal length 0"):
            _check_network_command(ok_cmd)
        for bad in ("configure terminal", "system-view", "reboot", "reload", "write memory", "delete flash:/x", "undo shutdown"):
            with self.assertRaises(CommandFailed):
                _check_network_command(bad)
        raw_cfg = ("HQ-CISCO#show running-config\nBuilding configuration...\n\n"
                   "Current configuration : 1234 bytes\n!\n! Last configuration change at 10:00:00 UTC Mon Jan 1 2026\n"
                   "!\nhostname HQ-CISCO\n!\nline vty 0 4\n transport input ssh\n!\nend\nHQ-CISCO#")
        cleaned = clean_config_output(raw_cfg)
        self.assertIn("hostname HQ-CISCO", cleaned)
        self.assertIn("transport input ssh", cleaned)
        self.assertNotIn("show running-config", cleaned)
        self.assertNotIn("Building configuration", cleaned)
        self.assertNotIn("Last configuration change", cleaned)
        self.assertNotIn("HQ-CISCO#", cleaned)
        old = "hostname HQ-CISCO\n!\nend\n"
        new = ("hostname HQ-CISCO\n!\nsnmp-server community public RO\nusername admin privilege 15 secret 5 $1$plain\n"
               "enable secret 5 $1$hidden\nlogging host 192.0.2.30\n!\nend\n")
        diff, stats = make_redacted_diff(old, new)
        self.assertGreaterEqual(stats["added_lines"], 4)
        self.assertNotIn("public RO", diff)
        self.assertNotIn("$1$plain", diff)
        self.assertNotIn("$1$hidden", diff)
        self.assertIn("logging host 192.0.2.30", diff)
        self.assertIn("敏感配置行已脱敏", diff)

    def test_collect_network_with_fake_connection(self):
        class FakeConn:
            def __init__(self, outputs):
                self.outputs = outputs
                self.commands = []

            def send(self, command, timeout=None):
                self.commands.append(command)
                out = self.outputs.get(command)
                if out is None:
                    raise CommandFailed("命令执行失败: " + command)
                return out

        # 深信服：第一条接口命令不被支持时自动尝试下一条
        outputs = {
            "show version": "Sangfor NGAF Version: 8.0.85\nModel: AF-2000\nSystem uptime: 45 days, 3 hours, 20 minutes\n",
            "show cpu": "CPU usage: 23%\n",
            "show memory": "Memory usage: 41%\n",
            "show interface brief": "% Invalid input detected at '^' marker.\n",
            "show ip interface brief": "Interface IP-Address OK? Method Status Protocol\neth0 192.0.2.6 YES manual up up\n",
            "show ip route summary": "Total routes: 3\n",
            "show ntp status": "Clock is synchronized, stratum 2, reference is 192.0.2.20\n",
            "show running-config": "hostname SF-AF\nssh server enable\nntp server 192.0.2.20\nlogging host 192.0.2.30\n",
        }
        dev = _dev(id="sf1", name="深信服防火墙", os="sangfor", role="firewall", host="192.0.2.6")
        conn = FakeConn(outputs)
        metrics, raw, errors = nw.collect_network(dev, conn, {"command_timeout": 5, "config_timeout": 10})
        self.assertEqual(errors, [])
        self.assertIn("show ip interface brief", conn.commands)
        self.assertEqual(metrics["version"]["model"], "AF-2000")
        self.assertEqual(metrics["cpu"]["current_percent"], 23)
        self.assertEqual(metrics["memory"]["usage_percent"], 41)
        self.assertEqual(metrics["interface_info"]["summary"]["up"], 1)
        self.assertEqual(metrics["config_basic"]["sysname"], "SF-AF")
        self.assertFalse(raw["config"].startswith("__ERROR__"))
        # 思科：所有命令均不支持时记录错误但流程不抛异常
        conn2 = FakeConn({})
        dev2 = _dev(id="cs1", name="思科交换机", os="cisco_ios", role="switch")
        metrics2, raw2, errors2 = nw.collect_network(dev2, conn2, {"command_timeout": 5, "config_timeout": 10})
        self.assertTrue(errors2)
        self.assertTrue(raw2["config"].startswith("__ERROR__"))
        self.assertEqual(metrics2["interface_info"]["interfaces"], [])


class ZabbixDbTests(unittest.TestCase):
    def test_whitelist_query_and_parse(self):
        from netinspect.zabbix import build_remote_db_query_command, build_zabbix_db_query, parse_zabbix_db_output
        zcfg = {
            "include_networks": ["192.0.2.0/24", "198.51.100.0/24", "127.0.0.0/8"],
            "exclude_name_keywords": ["IDC", "示例排除主机"],
        }
        sql = build_zabbix_db_query(zcfg)
        self.assertIn("INET_ATON(i.ip) BETWEEN", sql)
        self.assertIn("NOT LIKE '%idc%'", sql)
        self.assertIn("NOT LIKE '%示例排除主机%'", sql)
        self.assertIn("history_uint", sql)
        self.assertIn("###HOSTS", sql)
        self.assertNotIn("UPDATE ", sql.upper())
        self.assertNotIn("DELETE ", sql.upper())
        # 大小写不敏感关键词匹配：LOWER(...) LIKE，不依赖 MySQL/MariaDB 各版本 REGEXP 的大小写/引擎差异
        self.assertIn("LOWER(CONCAT(it.key_,' ',it.name)) LIKE '%cpu%'", sql)
        self.assertIn("LIKE '%health%'", sql)
        self.assertIn("LIKE '%fanspeed%'", sql)
        self.assertNotIn("REGEXP", sql)
        # 不再依赖 JSON_OBJECT（兼容旧版 MySQL/MariaDB）与全局 LIMIT 800
        self.assertNotIn("JSON_OBJECT", sql)
        self.assertNotIn("LIMIT 800", sql)
        self.assertIn("ORDER BY it.hostid, it.itemid", sql)
        self.assertIn("COALESCE(CAST(CASE it.value_type", sql)
        out = "\n".join([
            "###HOSTS",
            '{"hostid": 10795, "host": "Demo-SW", "name": "测试交换机", "status": 0, "iftype": 2, "main": 1, "ip": "198.51.100.2", "port": "161", "available": 1, "error": ""}',
            "###PROBLEMS",
            '{"eventid": 113802, "hostid": 10795, "name": "接口降速", "severity": 1, "clock": 1780000000, "acknowledged": 0}',
            '{"eventid": 999999, "hostid": 99999, "name": "非白名单主机事件", "severity": 5, "clock": 1780000000, "acknowledged": 0}',
            "###ITEMS",
            '{"hostid": 10795, "itemid": 1, "name": "MPU Board 0: CPU utilization", "key_": "system.cpu.util[hwEntityCpuUsage.1]", "units": "%", "value_type": 0, "state": 0, "error": "", "lastclock": 1780000005, "lastvalue": 4.0}',
            '{"hostid": 10795, "itemid": 2, "name": "无值监控项", "key_": "icmpping", "units": "", "value_type": 3, "state": 0, "error": "", "lastclock": null, "lastvalue": null}',
        ])
        hosts, problems, items = parse_zabbix_db_output(out)
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["interfaces"][0]["ip"], "198.51.100.2")
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0]["hosts"][0]["name"], "测试交换机")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["lastvalue"], "4.0")

        # MySQL/MariaDB 路径：TSV 输出解析（含 mysql -B 转义字段与空值跳过）
        tsv_out = "\n".join([
            "###HOSTS",
            "10795\tDemo-SW\t测试交换机\t0\t2\t1\t198.51.100.2\t161\t1\t\t5",
            "###PROBLEMS",
            "113802\t10795\t接口降速\t1\t1780000000\t0",
            "999999\t99999\t非白名单主机事件\t5\t1780000000\t0",
            "###ITEMS",
            "10795\t1\tMPU Board 0: CPU utilization\tsystem.cpu.util[hwEntityCpuUsage.1]\t%\t0\t0\t\t1780000005\t4.0",
            "10795\t2\t无值监控项\ticmpping\t\t3\t0\t\t\t",
            "10795\t3\tLine1\\nLine2\tsome.key\\twithtab\t℃\t0\t0\t\t1780000006\t12.5",
        ])
        hosts2, problems2, items2 = parse_zabbix_db_output(tsv_out)
        self.assertEqual(len(hosts2), 1)
        self.assertEqual(hosts2[0]["interfaces"][0]["ip"], "198.51.100.2")
        self.assertEqual(hosts2[0]["interfaces"][0]["port"], "161")
        self.assertEqual(hosts2[0]["status"], "0")
        self.assertEqual(len(problems2), 1)
        self.assertEqual(problems2[0]["name"], "接口降速")
        self.assertEqual(len(items2), 2)
        self.assertEqual((items2[0]["lastvalue"], items2[0]["lastclock"]), ("4.0", "1780000005"))
        self.assertEqual(items2[1]["name"], "Line1\nLine2")
        self.assertEqual(items2[1]["key_"], "some.key\twithtab")
        self.assertEqual(items2[1]["units"], "℃")

        # PostgreSQL/TimescaleDB 方言：json_build_object + 纯数值 IP 范围判断，且避免对 json 做 DISTINCT
        pg_sql = build_zabbix_db_query(zcfg, dialect="postgres")
        self.assertIn("json_build_object", pg_sql)
        self.assertIn("split_part(i.ip,'.',1)::bigint*16777216", pg_sql)
        self.assertIn("CASE WHEN i.ip ~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'", pg_sql)
        self.assertIn("LOWER(COALESCE(it.key_,'') || ' ' || COALESCE(it.name,'')) LIKE '%cpu%'", pg_sql)
        self.assertIn("LOWER(COALESCE(h.name,'') || ' ' || COALESCE(h.host,'')) NOT LIKE '%idc%'", pg_sql)
        self.assertNotIn("INET_ATON", pg_sql)
        self.assertNotIn("JSON_OBJECT", pg_sql)
        self.assertNotIn("REGEXP", pg_sql)
        self.assertNotIn("LIMIT 800", pg_sql)
        self.assertIn("SELECT DISTINCT p.eventid, h.hostid", pg_sql)
        self.assertNotIn("DISTINCT json_build_object", pg_sql)
        # 关键字中的单引号转义，避免 SQL 注入/语法错误
        inj_sql = build_zabbix_db_query({"include_networks": ["10.0.0.0/8"], "exclude_name_keywords": ["a'b"]})
        self.assertIn("'%a''b%'", inj_sql)

        # 远端命令：SQL 通过 base64 stdin，密码仅通过环境变量传入
        cmd_mysql = build_remote_db_query_command(
            {"db_conf": "/etc/zabbix/zabbix_server.conf", "db_type": "mysql"}, "SELECT 1;\nSELECT '中文';", "mysql")
        self.assertIn('MYSQL_PWD="$DBPASS"', cmd_mysql)
        self.assertIn('MYSQL_BIN=$(command -v mariadb || command -v mysql)', cmd_mysql)
        self.assertIn("--default-character-set=utf8mb4", cmd_mysql)
        self.assertIn('if [ -n "$DBHOST" ] && [ "$DBHOST" != "localhost" ]', cmd_mysql)
        self.assertIn('-D "${DBNAME:-zabbix}"', cmd_mysql)
        self.assertNotIn("SELECT 1;", cmd_mysql)
        import base64 as _b64
        import re as _re
        payload = _re.search(r"printf '%s' '([A-Za-z0-9+/=]+)' \| base64 -d", cmd_mysql)
        self.assertIsNotNone(payload)
        self.assertEqual(_b64.b64decode(payload.group(1)).decode("utf-8"), "SELECT 1;\nSELECT '中文';")
        cmd_pg = build_remote_db_query_command(
            {"db_conf": "/etc/zabbix/zabbix_server.conf", "db_type": "postgres"}, "SELECT '中文';", "postgres")
        self.assertIn('PGPASSWORD="$DBPASS"', cmd_pg)
        self.assertIn("PGCLIENTENCODING=UTF8", cmd_pg)
        self.assertIn("ON_ERROR_STOP=1", cmd_pg)
        self.assertIn('"$PSQL_BIN" -X -q -A -t', cmd_pg)
        self.assertIn('-U "$DBUSER" -d "${DBNAME:-zabbix}"', cmd_pg)
        self.assertNotIn("MYSQL_PWD", cmd_pg)
        payload_pg = _re.search(r"printf '%s' '([A-Za-z0-9+/=]+)' \| base64 -d", cmd_pg)
        self.assertIsNotNone(payload_pg)
        self.assertEqual(_b64.b64decode(payload_pg.group(1)).decode("utf-8"), "SELECT '中文';")

    def test_zabbix_db_client_detection_and_dialect_selection(self):
        from netinspect.zabbix import (
            ZabbixError,
            _normalize_db_dialect,
            parse_available_db_clients,
            select_db_dialects,
        )

        self.assertEqual(parse_available_db_clients("CLIENT_MYSQL\nCLIENT_POSTGRES\n"), ["mysql", "postgres"])
        self.assertEqual(parse_available_db_clients(""), [])
        self.assertEqual(_normalize_db_dialect("PostgreSQL"), "postgres")
        self.assertEqual(_normalize_db_dialect("mariadb"), "mysql")
        self.assertEqual(_normalize_db_dialect(""), "auto")
        self.assertEqual(select_db_dialects("auto", ["postgres"]), ["postgres"])
        self.assertEqual(select_db_dialects("auto", ["mysql", "postgres"]), ["mysql", "postgres"])
        self.assertEqual(select_db_dialects("mysql", ["mysql", "postgres"]), ["mysql"])
        self.assertEqual(select_db_dialects("postgres", ["mysql", "postgres"]), ["postgres"])
        with self.assertRaises(ZabbixError):
            select_db_dialects("postgres", ["mysql"])
        with self.assertRaises(ZabbixError):
            select_db_dialects("auto", [])

    def test_zabbix_whitelist_defaults_items_priority_and_filter_note(self):
        from netinspect.monitoring import DEFAULT_ZABBIX_INCLUDE_NETWORKS
        from netinspect.zabbix import (
            _build_zabbix_result,
            _configured_networks,
            _item_priority,
            _sql_whitelist,
            build_zabbix_db_query,
            zabbix_filter_note,
        )

        # 未配置白名单时使用常用内网网段默认值（仍排除公网与排除关键字主机）
        self.assertEqual(_configured_networks({}), list(DEFAULT_ZABBIX_INCLUDE_NETWORKS))
        self.assertEqual(DEFAULT_ZABBIX_INCLUDE_NETWORKS,
                         ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))
        default_sql = build_zabbix_db_query({})
        self.assertIn("INET_ATON(i.ip) BETWEEN 167772160 AND 184549375", default_sql)  # 10.0.0.0/8
        self.assertIn("INET_ATON(i.ip) BETWEEN 3232235520 AND 3232301055", default_sql)  # 192.168.0.0/16
        self.assertIn("INET_ATON(i.ip) BETWEEN 2130706432 AND 2147483647", default_sql)  # 127.0.0.0/8
        # 显式配置优先
        self.assertTrue(_sql_whitelist({"include_networks": ["192.0.2.0/24"]}).startswith("(INET_ATON(i.ip)"))

        # 关键指标排序：标量读数/利用率 > 单值健康状态 > 索引传感器状态 / 接口计数 > 其他
        self.assertEqual(_item_priority("h3cInletTempReading", "h3cInletTempReading"), 0)
        self.assertEqual(_item_priority("system.cpu.util[snmp]", "CPU utilization"), 0)
        self.assertEqual(_item_priority("h3cCPUHealthStatus[0]", "h3cCPUHealthStatus[0]"), 1)
        self.assertEqual(_item_priority("FANSpeed[0]", "FAN_[0]_Speed"), 2)
        self.assertEqual(_item_priority("MemStatus[5]", "Mem_[5]_Status"), 3)
        self.assertEqual(_item_priority("TempSensorStatus[42]", "TempSensor_[42]_Status"), 3)
        self.assertEqual(_item_priority("ifHCInOctets[1]", "Interface 1 traffic"), 2)
        self.assertEqual(_item_priority("sysUpTime", "System uptime"), 0)

        # 报告中显示生效的读取范围说明
        note = zabbix_filter_note({"include_networks": ["198.51.100.0/24"], "exclude_name_keywords": ["IDC"]})
        self.assertIn("扫描范围（内网网段）：198.51.100.0/24", note)
        self.assertIn("排除主机名关键字：IDC", note)
        self.assertIn("范围外或命中排除关键字的主机未读取，也未统计其数量", note)

        # 多主机数据构建：每台主机都能拿到自己的关键指标，且读数优先于大量状态索引
        raw_hosts = [
            {"hostid": "1", "host": "192.0.2.15", "name": "Server01--Lab", "status": "0",
             "interfaces": [{"ip": "192.0.2.15", "port": "161", "type": "2", "main": "1", "available": "1"}]},
            {"hostid": "2", "host": "198.51.100.80", "name": "Demo-NAS", "status": "0",
             "interfaces": [{"ip": "198.51.100.80", "port": "161", "type": "2", "main": "1", "available": "1"}]},
        ]
        raw_items = [
            {"hostid": "1", "itemid": "11", "key_": "MemStatus[5]", "name": "Mem_[5]_Status",
             "lastvalue": "0", "units": "", "lastclock": "1780000000", "value_type": "3"},
            {"hostid": "1", "itemid": "12", "key_": "h3cInletTempReading", "name": "h3cInletTempReading",
             "lastvalue": "22", "units": "", "lastclock": "1780000000", "value_type": "3"},
            {"hostid": "2", "itemid": "21", "key_": "system.cpu.util[snmp,0]", "name": "CPU utilization",
             "lastvalue": "0.46", "units": "%", "lastclock": "1780000000", "value_type": "0"},
        ]
        res = _build_zabbix_result({"max_items_per_host": 2}, [], raw_hosts, [], raw_items,
                                   source="ssh_db", source_label="db")
        self.assertEqual(res["host_count"], 2)
        by_name = {h["name"]: h for h in res["hosts"]}
        self.assertEqual([i["key"] for i in by_name["Server01--Lab"]["items"]],
                         ["h3cInletTempReading", "MemStatus[5]"])
        self.assertEqual([i["key"] for i in by_name["Demo-NAS"]["items"]], ["system.cpu.util[snmp,0]"])


class HistoryAndReportTests(unittest.TestCase):
    def test_diff_redaction(self):
        old = "sysname SW\nlocal-user admin password irreversible-cipher OLD\nntp-service unicast-server 192.0.2.123\n"
        new = "sysname SW\nlocal-user admin password irreversible-cipher NEW\nntp-service unicast-server 198.51.100.123\n"
        diff, stats = make_redacted_diff(old, new)
        self.assertNotIn("OLD", diff)
        self.assertNotIn("NEW", diff)
        self.assertIn("198.51.100.123", diff)
        self.assertIn("敏感配置行已脱敏", diff)
        self.assertEqual(stats["added_lines"], 2)
        self.assertEqual(stats["removed_lines"], 2)
        # 防火墙配置首行采集时间戳不应被当作配置变更
        c1 = normalize_config("2026-12-16 10:21:22.550 +08:00\n!Software Version X\nsysname FW\n")
        c2 = normalize_config("2026-12-16 10:39:23.780 +08:00\n!Software Version X\nsysname FW\n")
        self.assertEqual(c1, c2)
        self.assertTrue(c1.startswith("!Software Version"))

    def test_report_render(self):
        dev = _dev()
        tr = TargetResult(id="d1", name="测试Linux", region="HQ", os="linux", role="server", model="Ubuntu 24.04",
                          host="192.0.2.1", port=22, username="root", status="ok",
                          metrics={"system": {"hostname": "h1", "os": "Ubuntu 24.04", "ntp_synced": True},
                                   "cpu": {"cpu_usage_percent": 12.5}, "memory": {"mem_used_percent": 40},
                                   "disks": [{"mount": "/", "type": "ext4", "used_percent": 35, "size_gb": 100, "used_gb": 35, "avail_gb": 65}],
                                   "network": {"interfaces": [{"name": "eth0", "state": "UP", "ipv4": ["192.0.2.1/24"]}], "routes": ["default via 192.0.2.254 dev eth0"], "default_gateways": [{"via": "192.0.2.254", "dev": "eth0"}], "dns_servers": ["198.51.100.53"]},
                                   "listening_ports": [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"}],
                                   "sshd": {"port": "22"}, "accounts": {}, "failed_units": [], "watched_services": {}},
                          findings=check_linux(dev, {"system": {"ntp_synced": True}, "cpu": {"cpu_usage_percent": 12.5}, "memory": {"mem_used_percent": 40}, "disks": [], "network": {"interfaces": [{"name": "eth0", "state": "UP"}], "default_gateways": [{"via": "x"}], "dns_servers": ["198.51.100.53"]}, "sshd": {}, "accounts": {}}, TH))
        rr = RunResult(run_id="test_run", started_at="2026-12-16 10:00:00", finished_at="2026-12-16 10:00:05", duration_sec=5,
                       zabbix={"status": "skipped", "message": "未配置 Token", "hosts": [], "findings": []})
        rr.targets = [tr]
        rr.compute_summary()
        with tempfile.TemporaryDirectory() as td:
            paths = generate_reports(rr, Path(td) / "out")
            html = Path(paths["html"]).read_text(encoding="utf-8")
            self.assertIn("网络自动化巡检报告", html)
            self.assertIn("测试Linux", html)
            self.assertIn("网络设备/服务器 · 只读巡检 —— by: K1nga7", html)
            self.assertIn("v0.3.8", html)
            self.assertNotIn("OpenVPN", html)
            self.assertTrue(Path(paths["csv"]).is_file())
            self.assertTrue(Path(paths["json"]).is_file())


class OverlayTests(unittest.TestCase):
    def test_overlay_device_suppression_roundtrip(self):
        from netinspect.overlay import (
            add_suppression, delete_device, empty_overlay, import_devices, load_overlay,
            remove_suppression, restore_device, save_overlay, upsert_device,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config").mkdir()
            base = {
                "settings": {"report_dir": "../reports", "data_dir": "../data"},
                "zabbix": {"enabled": False},
                "suppressions": [{"target_id": "*", "rule_id": "linux.ssh.password_auth", "reason": "基础忽略"}],
                "devices": [
                    {"id": "d1", "name": "设备一", "region": "HQ", "os": "linux", "model": "Ubuntu 24.04",
                     "host": "192.0.2.1", "username": "root", "password_env": "P1"},
                ],
            }
            inv_path = root / "config" / "inventory.yaml"
            inv_path.write_text(yaml.safe_dump(base, allow_unicode=True), encoding="utf-8")
            local = root / "config" / "inventory.local.yaml"

            ov = empty_overlay()
            upsert_device(ov, {"id": "d1", "enabled": False, "port": 2222})  # 覆盖基础设备
            upsert_device(ov, {"id": "d2", "name": "设备二", "region": "HQ", "os": "linux",
                               "host": "192.0.2.2", "username": "root", "password_env": "P2"})
            save_overlay(local, ov)
            self.assertTrue(local.is_file())
            inv = load_inventory(inv_path)
            by = {d.id: d for d in inv.devices}
            self.assertEqual(list(by), ["d1", "d2"])
            self.assertFalse(by["d1"].enabled)
            self.assertEqual(by["d1"].port, 2222)
            self.assertEqual(by["d2"].host, "192.0.2.2")
            # 基础忽略项仍在
            self.assertEqual(len(inv.suppressions), 1)

            # 删除基础设备（软删除）与本地设备
            ov = load_overlay(local)
            delete_device(ov, "d1", True)
            delete_device(ov, "d2", False)
            save_overlay(local, ov)
            self.assertEqual([d.id for d in load_inventory(inv_path).devices], [])
            # 恢复基础设备，覆盖字段仍保留
            ov = load_overlay(local)
            restore_device(ov, "d1")
            save_overlay(local, ov)
            inv = load_inventory(inv_path)
            self.assertEqual([d.id for d in inv.devices], ["d1"])
            self.assertFalse(inv.devices[0].enabled)

            # 忽略项增删改
            ov = load_overlay(local)
            add_suppression(ov, {"target_id": "d1", "rule_id": "linux.disk.*", "match": "/data", "reason": "数据盘"})
            remove_suppression(ov, {"target_id": "*", "rule_id": "linux.ssh.password_auth", "match": ""})
            save_overlay(local, ov)
            inv = load_inventory(inv_path)
            rules = [(s["target_id"], s["rule_id"]) for s in inv.suppressions]
            self.assertEqual(rules, [("d1", "linux.disk.*")])
            # 重新添加被移除的基础忽略项
            ov = load_overlay(local)
            add_suppression(ov, {"target_id": "*", "rule_id": "linux.ssh.password_auth", "reason": "恢复"})
            save_overlay(local, ov)
            rules = [(s["target_id"], s["rule_id"]) for s in load_inventory(inv_path).suppressions]
            self.assertIn(("*", "linux.ssh.password_auth"), rules)
            self.assertIn(("d1", "linux.disk.*"), rules)

            # CSV 导入
            csv_path = root / "assets.csv"
            csv_path.write_text(
                "id,name,region,os,host,port,username,model,tags,enabled,check_docker\n"
                "d3,新服务器,HQ,linux,192.0.2.3,22,root,Ubuntu 24.04,\"hq,linux\",true,yes\n",
                encoding="utf-8-sig",
            )
            items = import_devices(csv_path)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["id"], "d3")
            self.assertEqual(items[0]["tags"], ["hq", "linux"])
            self.assertTrue(items[0]["check_docker"])

    def test_suppression_wildcards(self):
        from netinspect.models import Finding
        from netinspect.runner import _matches_suppression

        f = Finding(rule_id="linux.disk./data", severity="warning", target_id="hq-app",
                    target_name="VPN", region="HQ", category="disk", title="磁盘使用率偏高",
                    detail="/data (ext4) 已用 85%").to_dict()
        self.assertIsNotNone(_matches_suppression(f, [{"target_id": "hq-*", "rule_id": "linux.disk.*", "match": "", "reason": ""}]))
        self.assertIsNone(_matches_suppression(f, [{"target_id": "hq-app", "rule_id": "linux.disk.*", "match": "/home", "reason": ""}]))
        self.assertIsNone(_matches_suppression(f, [{"target_id": "hq-fw", "rule_id": "*", "match": "", "reason": ""}]))


class SuppressionTests(unittest.TestCase):
    def test_suppressions_and_report(self):
        from netinspect.models import Finding

        def mk(rule_id, severity, title, detail=""):
            return Finding(rule_id=rule_id, severity=severity, target_id="hq-app", target_name="测试服务器",
                           region="HQ", category="x", title=title, detail=detail, source="ssh")

        tr = TargetResult(
            id="hq-app", name="测试服务器", region="HQ", os="linux", role="server", model="Ubuntu 24.04",
            host="192.0.2.1", port=22, username="root", status="ok",
            findings=[
                mk("linux.account.uid0", "critical", "存在 root 之外的 UID 0 账号", "UID 0 账号: admin"),
                mk("linux.ssh.password_auth", "info", "SSH 开启了密码认证", "PasswordAuthentication yes"),
                mk("linux.systemd.failed", "warning", "存在失败的 systemd 服务", "失败单元: nginx.service"),
                mk("linux.ssh.root_password_login", "warning", "SSH 允许 root 密码登录", "PermitRootLogin yes"),
            ],
        )
        rr = RunResult(run_id="supp_test", started_at="2026-12-16 11:00:00", finished_at="2026-12-16 11:00:05",
                       zabbix={"status": "skipped", "message": "", "hosts": [], "findings": []})
        rr.targets = [tr]
        suppressions = [
            {"target_id": "hq-app", "rule_id": "linux.account.uid0", "match": "", "reason": "管理员账号"},
            {"target_id": "hq-app", "rule_id": "linux.systemd.failed", "match": "nginx.service", "reason": "未使用"},
            {"target_id": "*", "rule_id": "linux.ssh.password_auth", "match": "", "reason": "仅密码认证"},
        ]
        n = apply_suppressions(rr, suppressions)
        self.assertEqual(n, 3)
        self.assertEqual([f.rule_id for f in tr.findings], ["linux.ssh.root_password_login"])
        rr.compute_summary()
        self.assertEqual(rr.summary["severity_counts"], {"critical": 0, "warning": 1, "info": 0})
        self.assertEqual(rr.health, "warning")
        self.assertEqual(len(rr.suppressed), 3)
        with tempfile.TemporaryDirectory() as td:
            paths = generate_reports(rr, Path(td) / "out")
            html = Path(paths["html"]).read_text(encoding="utf-8")
            self.assertIn("已忽略项（管理员确认）", html)
            self.assertIn("仅密码认证", html)
            self.assertIn("管理员账号", html)
            import json
            js = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
            self.assertEqual(len(js["suppressed"]), 3)

    def test_project_inventory_settings(self):
        inv_path = Path(__file__).resolve().parent.parent / "config" / "inventory.yaml"
        inv = load_inventory(inv_path)
        self.assertEqual(inv.regions, ["HQ", "BRANCH"])
        by_id = {d.id: d for d in inv.devices}
        self.assertIn("hq-app", by_id)
        self.assertTrue(by_id["hq-app"].enabled)
        self.assertFalse(inv.zabbix.get("enabled", True), "示例清单应默认关闭 Zabbix，待用户配置后开启")
        # 示例清单只使用 RFC 5737 文档网段，不包含任何真实内网地址
        for d in inv.devices:
            self.assertTrue(d.host.startswith(("192.0.2.", "198.51.100.", "203.0.113.")),
                            f"示例清单应使用文档示例地址: {d.host}")
        rules = {(s["target_id"], s["rule_id"]) for s in inv.suppressions}
        self.assertIn(("hq-app", "linux.account.uid0"), rules)
        self.assertIn(("*", "linux.ssh.password_auth"), rules)


class RunnerFlowTests(unittest.TestCase):
    def test_config_change_between_runs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config").mkdir()
            inventory = {
                "settings": {"report_dir": "../reports", "data_dir": "../data", "timeout": 5},
                "zabbix": {"enabled": False},
                "devices": [{"id": "sw1", "name": "测试交换机", "region": "HQ", "os": "huawei_vrp", "role": "switch",
                             "model": "S5731S-H", "host": "192.0.2.1", "username": "admin", "password_env": "TEST_PW"}],
            }
            inv_path = root / "config" / "inventory.yaml"
            inv_path.write_text(yaml.safe_dump(inventory, allow_unicode=True), encoding="utf-8")
            inv = load_inventory(inv_path)
            os.environ["TEST_PW"] = "secret"

            def fake_collect(device, password, settings, thresholds):
                cfg = "sysname SW1\nstelnet server enable\nntp-service unicast-server 192.0.2.123\ninfo-center loghost 198.51.100.123\n"
                if fake_collect.run_no == 2:
                    cfg += "local-user admin password irreversible-cipher NEWSECRET\n"
                raw = {"version": "x", "config": "display current-configuration\n" + cfg + "\n<SW1>"}
                metrics = {"version": {"model": "S5731S-H"}, "cpu": {"current_percent": 5}, "memory": {"usage_percent": 20},
                           "interface_info": {"interfaces": [], "summary": {}}, "routing": {"total": 3, "active": 3},
                           "ntp": {"synchronized": True}, "config_basic": hw.parse_huawei_config(cfg)}
                tr = TargetResult(id=device.id, name=device.name, region=device.region, os=device.os, role=device.role,
                                  model=device.model, host=device.host, port=device.port, username=device.username,
                                  tags=list(device.tags), status="ok", metrics=metrics, raw=raw,
                                  findings=check_huawei(device, metrics, thresholds))
                return tr

            fake_collect.run_no = 1
            with patch("netinspect.runner._collect_one", side_effect=fake_collect):
                r1, p1 = run_inspection(inv, use_zabbix=False, resolver=SecretResolver(False), echo=lambda s: None)
            self.assertEqual(r1.targets[0].status, "ok")
            self.assertFalse(r1.targets[0].config_snapshot["compared"])
            self.assertEqual(r1.targets[0].config_snapshot["sha256"], r1.targets[0].config_snapshot["sha256"])

            fake_collect.run_no = 2
            with patch("netinspect.runner._collect_one", side_effect=fake_collect):
                r2, p2 = run_inspection(inv, use_zabbix=False, resolver=SecretResolver(False), echo=lambda s: None)
            snap = r2.targets[0].config_snapshot
            self.assertTrue(snap["compared"])
            self.assertTrue(snap["changed_since_last"])
            self.assertNotIn("NEWSECRET", snap["diff"])
            self.assertIn("敏感配置行已脱敏", snap["diff"])
            rule_ids = [f.rule_id for f in r2.targets[0].findings]
            self.assertIn("huawei.config.changed", rule_ids)
            html = Path(p2["html"]).read_text(encoding="utf-8")
            self.assertNotIn("NEWSECRET", html)
            # 历史库
            store = HistoryStore(inv.data_dir() / "history.db")
            try:
                self.assertEqual(len(store.list_runs()), 2)
                self.assertIsNotNone(store.latest_snapshot("sw1"))
            finally:
                store.close()
            os.environ.pop("TEST_PW", None)


class ZabbixSettingsTests(unittest.TestCase):
    def test_zabbix_overlay_override_and_encrypted_token(self):
        from netinspect.config import resolve_zabbix_token
        from netinspect.credstore import encrypt_secret
        from netinspect.monitoring import monitoring_summary_text, resolve_tool_secret
        from netinspect.overlay import empty_overlay, local_path, save_overlay

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config").mkdir()
            inv_path = root / "config" / "inventory.yaml"
            inv_path.write_text(yaml.safe_dump({
                "settings": {"report_dir": "../reports", "data_dir": "../data"},
                "zabbix": {
                    "enabled": False, "url": "http://base.example/api_jsonrpc.php", "token_env": "TEST_ZBX_TOKEN",
                    "ssh_db_fallback": True, "ssh_device_id": "mon", "db_conf": "/etc/zabbix/zabbix_server.conf",
                    "timeout": 20, "db_timeout": 45, "include_networks": ["127.0.0.0/8"],
                    "exclude_name_keywords": ["IDC"], "max_items_per_host": 60,
                },
                "devices": [{"id": "mon", "name": "监控服务器", "region": "HQ", "os": "linux", "host": "192.0.2.20"}],
            }, allow_unicode=True), encoding="utf-8")
            ov = empty_overlay()
            ov["zabbix"] = {
                "enabled": True, "url": "http://zabbix.example/api_jsonrpc.php",
                "token_enc": encrypt_secret("secret-token-xyz"),
                "include_networks": ["192.0.2.0/24", "198.51.100.0/24"],
            }
            ov["monitoring"] = {
                "prometheus": {"enabled": True, "url": "http://prom.example:9090",
                               "token_enc": encrypt_secret("prom-secret-abc")},
            }
            save_overlay(local_path(inv_path), ov)
            raw_local = local_path(inv_path).read_text(encoding="utf-8")
            self.assertNotIn("secret-token-xyz", raw_local)
            self.assertNotIn("prom-secret-abc", raw_local)
            inv = load_inventory(inv_path)
            z = inv.zabbix
            self.assertTrue(z["enabled"])
            self.assertEqual(z["url"], "http://zabbix.example/api_jsonrpc.php")
            self.assertEqual(z["include_networks"], ["192.0.2.0/24", "198.51.100.0/24"])
            # 本地覆盖层只覆盖了部分键，其余沿用基础清单
            self.assertTrue(z["ssh_db_fallback"])
            self.assertEqual(z["max_items_per_host"], 60)
            self.assertEqual(z["exclude_name_keywords"], ["IDC"])
            old = os.environ.pop("TEST_ZBX_TOKEN", None)
            try:
                self.assertEqual(resolve_zabbix_token(z), "secret-token-xyz")
                os.environ["TEST_ZBX_TOKEN"] = "env-token-override"
                self.assertEqual(resolve_zabbix_token(z), "env-token-override")
            finally:
                os.environ.pop("TEST_ZBX_TOKEN", None)
                if old is not None:
                    os.environ["TEST_ZBX_TOKEN"] = old
            self.assertTrue(inv.monitoring["prometheus"]["enabled"])
            self.assertEqual(resolve_tool_secret(inv.monitoring["prometheus"], "token_enc", "token_env"), "prom-secret-abc")
            status = monitoring_summary_text(z, inv.monitoring)
            self.assertIn("Zabbix", status)
            self.assertIn("Prometheus", status)
            self.assertNotIn("secret-token-xyz", status)
            self.assertNotIn("prom-secret-abc", status)
            # 未启用任何监控工具
            self.assertIn("未启用", monitoring_summary_text({"enabled": False}, {}))


class MonitoringCollectorTests(unittest.TestCase):
    class _Resp:
        def __init__(self, status_code=200, payload=None):
            self.status_code = status_code
            self._payload = payload

        def json(self):
            if isinstance(self._payload, Exception):
                raise self._payload
            return self._payload

    def test_zabbix_page_url_auto_discovery(self):
        from netinspect.monitoring import discover_zabbix_api, test_connection, zabbix_api_candidates

        c1 = zabbix_api_candidates("http://192.0.2.163/")
        self.assertIn("http://192.0.2.163/api_jsonrpc.php", c1)
        self.assertIn("http://192.0.2.163/zabbix/api_jsonrpc.php", c1)
        c2 = zabbix_api_candidates("http://192.0.2.163/zabbix/")
        self.assertEqual(c2[0], "http://192.0.2.163/zabbix/api_jsonrpc.php")
        c3 = zabbix_api_candidates("http://192.0.2.163/zabbix/index.php")
        self.assertIn("http://192.0.2.163/zabbix/api_jsonrpc.php", c3)
        c4 = zabbix_api_candidates("192.0.2.163")
        self.assertTrue(c4 and c4[0].startswith("http://192.0.2.163/"))

        calls = []

        def fake_post(url, json=None, headers=None, timeout=None, verify=None):
            calls.append(url)
            if url.endswith("/zabbix/api_jsonrpc.php"):
                return self._Resp(200, {"jsonrpc": "2.0", "result": "7.0.0", "id": 1})
            # 首页/错误路径返回 HTML（非 JSON）
            return type("HtmlResp", (), {"status_code": 200, "json": lambda self: (_ for _ in ()).throw(ValueError("html"))})()

        with patch("requests.post", side_effect=fake_post):
            api = discover_zabbix_api("http://zbx.example/zabbix/")
            self.assertEqual(api, "http://zbx.example/zabbix/api_jsonrpc.php")
            res_ok = test_connection("zabbix", {"url": "http://zbx.example/"})
            self.assertEqual(res_ok["status"], "ok")
            self.assertTrue(res_ok["resolved_url"].endswith("/zabbix/api_jsonrpc.php"))
        with patch("requests.post", side_effect=lambda *a, **k: self._Resp(404, {})):
            res_bad = test_connection("zabbix", {"url": "http://zbx.example/"})
            self.assertEqual(res_bad["status"], "error")
            self.assertIn("已自动尝试", res_bad["message"])

    def test_prometheus_collector(self):
        from netinspect.monitoring import collect_prometheus

        calls = []

        def fake_get(url, headers=None, auth=None, timeout=None, verify=None):
            calls.append((url, headers or {}))
            if url.endswith("/api/v1/targets"):
                return self._Resp(200, {"status": "success", "data": {"activeTargets": [
                    {"labels": {"job": "node", "instance": "192.0.2.10:9100"}, "health": "up"},
                    {"labels": {"job": "switch", "instance": "192.0.2.1:9116"}, "health": "down",
                     "scrapeUrl": "http://192.0.2.1:9116/metrics", "lastError": "connection refused"},
                ]}})
            if url.endswith("/api/v1/alerts"):
                return self._Resp(200, {"status": "success", "data": {"alerts": [
                    {"state": "firing", "labels": {"alertname": "CpuHigh", "severity": "critical"},
                     "annotations": {"summary": "CPU 使用率过高"}, "activeAt": "2026-01-01T00:00:00Z"},
                    {"state": "pending", "labels": {"alertname": "MemHigh"}, "annotations": {}, "activeAt": ""},
                ]}})
            return self._Resp(404, {})

        with patch("requests.get", side_effect=fake_get):
            res = collect_prometheus({"url": "http://prom.example:9090/", "token_env": "TEST_PROM_TOKEN"})
            os.environ["TEST_PROM_TOKEN"] = "prom-token"
            try:
                res = collect_prometheus({"url": "http://prom.example:9090/", "token_env": "TEST_PROM_TOKEN"})
            finally:
                os.environ.pop("TEST_PROM_TOKEN", None)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["target_count"], 2)
        self.assertEqual(res["problem_count"], 2)
        names = [p["name"] for p in res["problems"]]
        self.assertTrue(any("抓取目标异常" in n for n in names))
        self.assertTrue(any("CPU 使用率过高" in n for n in names))
        self.assertEqual(next(p for p in res["problems"] if "CPU" in p["name"])["severity"], "critical")
        self.assertTrue(any(h.get("Authorization") == "Bearer prom-token" for _u, h in calls))

    def test_grafana_collector(self):
        from netinspect.monitoring import collect_grafana

        def fake_get(url, headers=None, auth=None, timeout=None, verify=None):
            if url.endswith("/api/health"):
                return self._Resp(200, {"database": "ok", "version": "11.1.0"})
            if "/api/search" in url:
                return self._Resp(200, [{"title": "d1"}, {"title": "d2"}, {"title": "d3"}])
            if url.endswith("/api/alertmanager/grafana/api/v2/alerts"):
                return self._Resp(200, [
                    {"status": {"state": "active"}, "labels": {"alertname": "DiskFull", "severity": "critical"},
                     "annotations": {"summary": "磁盘将满"}, "startsAt": "2026-01-01T00:00:00Z"},
                    {"status": {"state": "suppressed"}, "labels": {"alertname": "Test"}, "annotations": {}, "startsAt": ""},
                    {"status": {"state": "resolved"}, "labels": {"alertname": "Old"}, "annotations": {}, "startsAt": ""},
                ])
            return self._Resp(404, {})

        with patch("requests.get", side_effect=fake_get):
            res = collect_grafana({"url": "http://grafana.example:3000", "token_env": "TEST_GRAFANA_TOKEN"})
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["target_count"], 3)
        self.assertEqual([p["severity"] for p in res["problems"]], ["critical", "warning"])
        self.assertIn("11.1.0", res["message"])
        # 填写管理页面地址（带 UI 路径）也能自动识别到服务根地址
        with patch("requests.get", side_effect=fake_get):
            res2 = collect_grafana({"url": "http://grafana.example:3000/login"})
        self.assertEqual(res2["status"], "ok")
        self.assertEqual(res2["url"], "http://grafana.example:3000")

    def test_prometheus_page_url_auto_detect(self):
        from netinspect.monitoring import collect_prometheus

        def fake_get(url, headers=None, auth=None, timeout=None, verify=None):
            if url == "http://prom.example:9090/api/v1/targets":
                return self._Resp(200, {"status": "success", "data": {"activeTargets": [
                    {"labels": {"job": "node", "instance": "192.0.2.10:9100"}, "health": "up"},
                ]}})
            if url == "http://prom.example:9090/api/v1/alerts":
                return self._Resp(200, {"status": "success", "data": {"alerts": []}})
            return self._Resp(404, {})

        with patch("requests.get", side_effect=fake_get):
            base = collect_prometheus({"url": "http://prom.example:9090/graph"})
            missing_scheme = collect_prometheus({"url": "prom.example:9090"})
        self.assertEqual((base["status"], base["target_count"], base["problem_count"]), ("ok", 1, 0))
        self.assertEqual(base["url"], "http://prom.example:9090")
        self.assertEqual(missing_scheme["status"], "ok")

    def test_nagios_and_generic_collectors(self):
        from netinspect.monitoring import collect_monitoring, collect_nagios

        def fake_get(url, headers=None, auth=None, timeout=None, verify=None):
            if "nagios.example" in url:
                return self._Resp(200, {"data": {"servicelist": [
                    {"host_name": "sw1", "service_description": "PING", "current_state": 0},
                    {"host_name": "sw2", "service_description": "HTTP", "current_state": 2},
                    {"host_name": "sw3", "service_description": "SSH", "current_state": 1},
                ]}})
            if "nightingale.example" in url:
                return self._Resp(200, {"data": {"list": [
                    {"name": "host1", "status": "online"}, {"name": "host2", "status": "offline"},
                ], "total": 2}})
            if "wgcloud.example" in url:
                return self._Resp(200, {"data": {"hosts": [{"hostname": "srv1", "status": "up"}], "alertCount": 0}})
            if "broken.example" in url:
                return self._Resp(500, {})
            return self._Resp(404, {})

        with patch("requests.get", side_effect=fake_get):
            ng = collect_nagios({"url": "http://nagios.example/nagios"})
            self.assertEqual(ng["target_count"], 3)
            self.assertEqual(ng["problem_count"], 2)
            sev = {p["name"]: p["severity"] for p in ng["problems"]}
            self.assertEqual(sev["sw2/HTTP"], "critical")
            self.assertEqual(sev["sw3/SSH"], "warning")
            agg = collect_monitoring({
                "prometheus": {"enabled": True, "url": "http://nightingale.example", "status_path": "/api/x"},
                "grafana": {"enabled": False, "url": "http://unused"},
                "nightingale": {"enabled": True, "url": "http://nightingale.example"},
                "wgcloud": {"enabled": True, "url": "http://wgcloud.example"},
            })
        # prometheus 指向通用夜莺 JSON：/api/v1/targets 等返回同样 payload，无法识别 targets 但 alerts 也为空 → 状态 ok 且 target_count None
        by_tool = {t["tool"]: t for t in agg["tools"]}
        self.assertNotIn("grafana", by_tool)
        self.assertEqual(by_tool["nightingale"]["target_count"], 2)
        self.assertEqual(by_tool["nightingale"]["problem_count"], 1)
        self.assertEqual(by_tool["wgcloud"]["target_count"], 1)
        self.assertEqual(by_tool["wgcloud"]["problem_count"], 0)
        self.assertIn(agg["status"], ("ok", "partial"))
        with patch("requests.get", side_effect=fake_get):
            bad = collect_monitoring({"prometheus": {"enabled": True, "url": "http://broken.example"},
                                      "nightingale": {"enabled": True, "url": "http://nightingale.example"}})
        self.assertEqual(bad["status"], "partial")
        self.assertEqual(bad["ok_count"], 1)
        self.assertEqual(bad["error_count"], 1)
        self.assertIn("HTTP 500", next(t for t in bad["tools"] if t["tool"] == "prometheus")["message"])

    def test_monitoring_platforms_http_integration(self):
        """本地 HTTP 模拟服务联调五个监控平台（含真实 Nagios 字典结构、页面地址识别、认证头与降级路径）。"""
        import json as _json
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from urllib.parse import parse_qs, urlsplit

        reqs = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, payload, ctype="application/json"):
                if isinstance(payload, bytes):
                    body = payload
                elif isinstance(payload, str):
                    body = payload.encode("utf-8")
                else:
                    body = _json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                u = urlsplit(self.path)
                qs = parse_qs(u.query)
                path = u.path
                reqs.append((path, qs, {k.lower(): v for k, v in self.headers.items()}))
                if path == "/prom/graph":
                    return self._send(200, "<html>graph</html>", "text/html")
                if path == "/prom/api/v1/targets":
                    return self._send(200, {"status": "success", "data": {"activeTargets": [
                        {"labels": {"job": "node", "instance": "192.0.2.1:9100"}, "health": "up"},
                        {"labels": {"job": "switch", "instance": "192.0.2.2:9116"}, "health": "down",
                         "lastError": "connection refused"},
                    ]}})
                if path == "/prom/api/v1/alerts":
                    return self._send(200, {"status": "success", "data": {"alerts": [
                        {"state": "firing", "labels": {"alertname": "CpHigh", "severity": "critical"},
                         "annotations": {"summary": "CPU 过高"}, "activeAt": "2026-12-18T00:00:00Z"},
                    ]}})
                if path == "/grafana/login":
                    return self._send(200, "<html>login</html>", "text/html")
                if path == "/grafana/api/health":
                    return self._send(200, {"database": "ok", "version": "11.2.0"})
                if path == "/grafana/api/search":
                    if qs.get("type") != ["dash-db"]:
                        return self._send(400, {"message": "bad query"})
                    return self._send(200, [{"title": "d1"}, {"title": "d2"}])
                if path == "/grafana/api/alertmanager/grafana/api/v2/alerts":
                    return self._send(404, {"message": "not found"})
                if path == "/grafana/api/alerts":
                    return self._send(200, [{"state": "alerting", "name": "DiskFull", "severity": "critical"}])
                if path == "/nagios/cgi-bin/status.cgi":
                    return self._send(200, "<html>nagios</html>", "text/html")
                if path == "/nagios/cgi-bin/statusjson.cgi":
                    if qs.get("query") != ["servicelist"] or qs.get("formatoptions") != ["json"]:
                        return self._send(400, {"error": "bad query"})
                    # Nagios Core statusjson.cgi：servicelist 是以 ID 为键的字典（不是数组）
                    return self._send(200, {"query": {"query_name": "servicelist"}, "data": {"servicelist": {
                        "1001": {"host_name": "sw1", "service_description": "PING", "current_state": 0},
                        "1002": {"host_name": "sw2", "service_description": "HTTP", "current_state": 2,
                                 "plugin_output": "CRITICAL"},
                        "1003": {"host_name": "sw3", "service_description": "SSH", "current_state": 1},
                        "1004": {"host_name": "sw4", "service_description": "DISK", "current_state": 3},
                    }}})
                if path == "/api/n9e/self/status":
                    return self._send(200, {"dat": {"list": [
                        {"hostname": "n9e-h1", "status": "online"},
                        {"hostname": "n9e-h2", "status": "offline"},
                    ]}})
                if path == "/api/n9e/hosts":
                    return self._send(200, {"dat": {"list": [{"hostname": "a"}, {"hostname": "b"}]}})
                if path == "/api/host/list":
                    return self._send(200, {"code": 200, "data": {"hosts": [
                        {"hostname": "wg-h1", "status": "up"},
                        {"hostname": "wg-h2", "status": "down"},
                    ]}})
                return self._send(404, "<html>404</html>", "text/html")

        from netinspect.monitoring import (
            collect_grafana, collect_nagios, collect_nightingale, collect_prometheus,
            collect_wgcloud, test_connection,
        )

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        base = f"http://127.0.0.1:{port}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            old_tok = os.environ.pop("TEST_PROM_HTTP", None)
            os.environ["TEST_PROM_HTTP"] = "tok-prom"
            try:
                pro = collect_prometheus({"url": f"{base}/prom/graph", "token_env": "TEST_PROM_HTTP"})
            finally:
                os.environ.pop("TEST_PROM_HTTP", None)
                if old_tok is not None:
                    os.environ["TEST_PROM_HTTP"] = old_tok
            self.assertEqual((pro["status"], pro["url"], pro["target_count"], pro["problem_count"]),
                             ("ok", f"{base}/prom", 2, 2))
            self.assertTrue(any(p["severity"] == "critical" for p in pro["problems"]))
            prom_reqs = [h for p, _q, h in reqs if p == "/prom/api/v1/targets"]
            self.assertTrue(prom_reqs and prom_reqs[0].get("authorization") == "Bearer tok-prom")

            graf = collect_grafana({"url": f"{base}/grafana/login", "verify_ssl": "true"})
            self.assertEqual((graf["status"], graf["url"], graf["target_count"], graf["problem_count"]),
                             ("ok", f"{base}/grafana", 2, 1))
            self.assertEqual(graf["problems"][0]["name"], "DiskFull")

            os.environ["TEST_NAG_HTTP"] = "pw-nagios"
            try:
                nag = collect_nagios({"url": f"{base}/nagios/cgi-bin/status.cgi?host=all",
                                      "username": "nagios", "password_env": "TEST_NAG_HTTP"})
            finally:
                os.environ.pop("TEST_NAG_HTTP", None)
            self.assertEqual((nag["status"], nag["target_count"], nag["problem_count"]), ("ok", 4, 3))
            self.assertEqual({p["name"]: p["severity"] for p in nag["problems"]},
                             {"sw2/HTTP": "critical", "sw3/SSH": "warning", "sw4/DISK": "warning"})
            nag_reqs = [h for p, _q, h in reqs if p == "/nagios/cgi-bin/statusjson.cgi"]
            self.assertTrue(nag_reqs and nag_reqs[0].get("authorization", "").startswith("Basic "))

            n9e = collect_nightingale({"url": base, "token_env": "TEST_N9E_HTTP"})
            self.assertEqual((n9e["status"], n9e["target_count"], n9e["problem_count"]), ("ok", 2, 1))
            self.assertEqual(n9e["problems"][0]["name"], "n9e-h2")
            n9e_no_state = collect_nightingale({"url": base, "status_path": "/api/n9e/hosts", "token_env": "TEST_N9E_HTTP"})
            self.assertEqual((n9e_no_state["target_count"], n9e_no_state["problem_count"]), (2, 0))
            os.environ.pop("TEST_N9E_HTTP", None)

            wg = collect_wgcloud({"url": base})
            self.assertEqual((wg["status"], wg["target_count"], wg["problem_count"]), ("ok", 2, 1))
            self.assertEqual(wg["problems"][0]["name"], "wg-h2")

            tc = test_connection("prometheus", {"url": f"{base}/prom/graph"})
            self.assertEqual((tc["status"], tc["resolved_url"]), ("ok", f"{base}/prom"))
            tc = test_connection("grafana", {"url": f"{base}/grafana/login"})
            self.assertEqual((tc["status"], tc["resolved_url"]), ("ok", f"{base}/grafana"))
            tc = test_connection("nagios", {"url": f"{base}/nagios/cgi-bin/status.cgi?host=all"})
            self.assertEqual(tc["status"], "ok")
            self.assertTrue(tc["resolved_url"].endswith("/nagios/cgi-bin/statusjson.cgi?query=servicelist&formatoptions=json"))
        finally:
            srv.shutdown()
            srv.server_close()


class SessionImportTests(unittest.TestCase):
    def _make_sessions(self, root: Path):
        xdir = root / "xshell_sessions"
        (xdir / "sub").mkdir(parents=True)
        (xdir / "sub" / "h3c-core.xsh").write_text(
            "[SessionInfo]\nVersion=7.0\n[CONNECTION]\nProtocol=SSH\nHost=192.0.2.3\nPort=22\n"
            "[CONNECTION:AUTHENTICATION]\nUserName=netadmin\nPassword=ZmFrZQ==\n", encoding="utf-8")
        (xdir / "serial-only.xsh").write_text(
            "[SessionInfo]\nVersion=7.0\n[CONNECTION]\nProtocol=Serial\nHost=COM3\nPort=0\n"
            "[CONNECTION:AUTHENTICATION]\nUserName=\n", encoding="utf-8")
        moba = root / "MobaXterm.ini"
        moba.write_text(
            "[Bookmarks]\nSubRep=\nImgNum=42\n核心网-华三=0#0#0%192.0.2.3%22%admin%#0%0\n"
            "分支服务器=0#0#0%192.0.2.5%2222%root%#0%0\n"
            "[Passwords]\nadmin@192.0.2.3=cipherA\n", encoding="utf-8")
        sdir = root / "scrt_sessions"
        (sdir / "core").mkdir(parents=True)
        (sdir / "core" / "cisco-sw.ini").write_text(
            'S:"Protocol Name"=SSH2\nS:"Hostname"=192.0.2.4\nS:"Username"=admin\n'
            'D:"Port"=00000016\nD:"Password V2"=03:abcd\n', encoding="utf-8")
        (sdir / "__Workspace").mkdir()
        (sdir / "__Workspace" / "ignored.ini").write_text('S:"Hostname"=192.0.2.200\n', encoding="utf-8")
        (sdir / "telnet.ini").write_text(
            'S:"Protocol Name"=Telnet\nS:"Hostname"=192.0.2.201\nS:"Username"=admin\n', encoding="utf-8")
        return xdir, moba, sdir

    def test_scan_three_clients_metadata_only(self):
        from netinspect.session_import import scan_sessions

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xdir, moba, sdir = self._make_sessions(root)
            info = scan_sessions(["xshell", "moba", "scrt"], xshell_dirs=[xdir], moba_ini=moba, scrt_dir=sdir,
                                 moba_registry=False)
            self.assertEqual(info["errors"], [])
            self.assertEqual(len(info["sessions"]), 4)
            by_key = {(s["client"], s["name"]): s for s in info["sessions"]}
            xs = by_key[("xshell", "h3c-core")]
            self.assertEqual((xs["host"], xs["port"], xs["username"]), ("192.0.2.3", 22, "netadmin"))
            self.assertTrue(xs["has_password"])
            self.assertTrue(xs["session_file"].endswith("h3c-core.xsh"))
            moba_h3c = by_key[("moba", "核心网-华三")]
            self.assertEqual((moba_h3c["host"], moba_h3c["port"], moba_h3c["username"]), ("192.0.2.3", 22, "admin"))
            self.assertTrue(moba_h3c["has_password"])
            self.assertIn("::核心网-华三", moba_h3c["session_file"])
            moba_srv = by_key[("moba", "分支服务器")]
            self.assertEqual((moba_srv["host"], moba_srv["port"], moba_srv["username"]), ("192.0.2.5", 2222, "root"))
            self.assertFalse(moba_srv["has_password"])
            sc = by_key[("scrt", "cisco-sw")]
            self.assertEqual((sc["host"], sc["port"], sc["username"]), ("192.0.2.4", 22, "admin"))
            self.assertTrue(sc["has_password"])
            self.assertEqual(Path(sc["session_file"]).name, "cisco-sw.ini")
            self.assertIn("core", Path(sc["session_file"]).parts)
            # 只扫描勾选的客户端
            only_x = scan_sessions(["xshell"], xshell_dirs=[xdir])
            self.assertEqual([s["client"] for s in only_x["sessions"]], ["xshell"])
            self.assertEqual(list(only_x["status"]), ["xshell"])
            # 未保存密码不写入明文密码字段
            for s in info["sessions"]:
                self.assertNotIn("password", s)

    def test_apply_session_import_creates_updates_and_skips_idc(self):
        from netinspect.session_import import apply_session_import, scan_sessions

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xdir, moba, sdir = self._make_sessions(root)
            (root / "config").mkdir()
            inv_path = root / "config" / "inventory.yaml"
            inv_path.write_text(yaml.safe_dump({
                "settings": {"report_dir": "../reports", "data_dir": "../data"},
                "zabbix": {"enabled": False},
                "regions": ["HQ", "BRANCH"],
                "devices": [{"id": "existing-cisco", "name": "已有思科交换机", "region": "HQ", "os": "cisco_ios",
                             "role": "switch", "host": "192.0.2.4", "port": 22, "username": "admin"}],
            }, allow_unicode=True), encoding="utf-8")
            info = scan_sessions(["xshell", "moba", "scrt"], xshell_dirs=[xdir], moba_ini=moba, scrt_dir=sdir,
                                 moba_registry=False)
            sessions = info["sessions"] + [{
                "client": "xshell", "client_label": "Xshell", "name": "IDC-核心交换机", "host": "192.0.2.99",
                "port": 22, "username": "admin", "has_password": False, "session_file": str(root / "idc.xsh"),
            }]
            res = apply_session_import(inv_path, sessions, region="branch", os_name="linux", role="server")
            self.assertEqual(res["created"], 3)  # xshell 1 台 + MobaXterm 2 个书签
            self.assertEqual(res["updated"], 1)  # 已有同 host/port/username 且未绑定会话文件的资产被绑定会话文件
            self.assertEqual(len(res["skipped"]), 1)
            self.assertIn("IDC", res["skipped"][0])
            inv = load_inventory(inv_path)
            by_id = {d.id: d for d in inv.devices}
            self.assertEqual(set(by_id), {"existing-cisco", "xsh-h3c-core", "moba-192-0-2-5", "moba-192-0-2-3"})
            self.assertEqual(by_id["existing-cisco"].name, "已有思科交换机")
            self.assertEqual(by_id["existing-cisco"].region, "HQ")
            self.assertTrue(by_id["existing-cisco"].session_file.endswith("cisco-sw.ini"))
            xdev = by_id["xsh-h3c-core"]
            # h3c-core 名称可推断为华三网络设备
            self.assertEqual((xdev.host, xdev.port, xdev.username, xdev.region, xdev.os, xdev.role),
                             ("192.0.2.3", 22, "netadmin", "BRANCH", "h3c_comware", "switch"))
            self.assertIn("xshell", xdev.tags)
            self.assertIn("session-import", xdev.tags)
            self.assertEqual(len(by_id["moba-192-0-2-5"].session_file.split("::")), 2)
            self.assertEqual(by_id["moba-192-0-2-5"].name, "分支服务器")
            # 重复导入不产生重复资产
            res2 = apply_session_import(inv_path, info["sessions"], region="BRANCH", os_name="linux", role="server")
            self.assertEqual(res2["created"], 0)
            self.assertEqual(res2["updated"], 4)
            self.assertEqual(len(load_inventory(inv_path).devices), 4)
            # 校验所有记录的密码字段为空（会话密码仍按需从会话文件读取）
            self.assertTrue(all(not d.password_enc for d in load_inventory(inv_path).devices))

    def test_xshell_dirs_support_7_and_above(self):
        from netinspect import sessions
        from netinspect.session_import import CLIENT_LABELS
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            docs = root / "Documents"
            appdata = root / "AppData" / "Roaming"
            created = []
            for ver in ("6", "7", "8", "9"):
                d = docs / "NetSarang Computer" / ver / "Xshell" / "Sessions"
                d.mkdir(parents=True)
                created.append((ver, d))
            d8a = appdata / "NetSarang Computer" / "8" / "Xshell" / "Sessions"
            d8a.mkdir(parents=True)
            with patch("pathlib.Path.home", return_value=root), patch.dict(os.environ, {"APPDATA": str(appdata)}):
                dirs = {str(p) for p in sessions._xshell_session_dirs()}
            for ver, d in created:
                if ver == "6":
                    self.assertNotIn(str(d), dirs)
                else:
                    self.assertIn(str(d), dirs)
            self.assertIn(str(d8a), dirs)
            self.assertEqual(CLIENT_LABELS["xshell"], "Xshell")

    def test_scrt_real_port_key_and_kind_inference(self):
        from netinspect.overlay import local_path, load_overlay, save_overlay, upsert_device
        from netinspect.session_import import apply_session_import, infer_session_kind, scan_sessions

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "scrt"
            (sdir / "SiteA" / "BranchA").mkdir(parents=True)
            (sdir / "SiteA" / "BranchB").mkdir(parents=True)
            # 真实 SecureCRT 格式：第一行带 BOM、端口键为 D:"[SSH2] Port"（十六进制 0x8ae=2222）
            (sdir / "SiteA" / "BranchA" / "BranchA-FW-Lab.ini").write_text(
                '\ufeffS:"Username"=admin\nS:"Protocol Name"=SSH2\nS:"Hostname"=192.0.2.1\n'
                'D:"[SSH2] Port"=000008ae\nD:"Password V2"=03:abcd\n', encoding="utf-8")
            (sdir / "SiteA" / "BranchB" / "BranchB-Switch-Lab.ini").write_text(
                'S:"Username"=admin\nS:"Protocol Name"=SSH2\nS:"Hostname"=192.0.2.2\n'
                'D:"[SSH2] Port"=00000016\n', encoding="utf-8")
            (sdir / "SiteA" / "BranchB" / "BranchB-Nginx-Lab.ini").write_text(
                'S:"Username"=manager\nS:"Protocol Name"=SSH2\nS:"Hostname"=192.0.2.3\n'
                'D:"[SSH2] Port"=00000016\n', encoding="utf-8")
            info = scan_sessions(["scrt"], scrt_dir=sdir)
            by_name = {s["name"]: s for s in info["sessions"]}
            self.assertEqual(by_name["BranchA-FW-Lab"]["port"], 2222)
            self.assertEqual(by_name["BranchA-FW-Lab"]["username"], "admin")
            self.assertEqual(by_name["BranchB-Switch-Lab"]["port"], 22)
            self.assertEqual(by_name["BranchB-Nginx-Lab"]["username"], "manager")

            # 设备类型推断：网络设备按名称/路径关键字识别；服务器返回 None 使用默认 linux
            self.assertEqual(infer_session_kind({"name": "BranchA-FW-Lab", "session_file": "SiteA/BranchA/BranchA-FW-Lab.ini"}),
                             ("huawei_vrp", "firewall"))
            self.assertEqual(infer_session_kind({"name": "BranchB-Switch-Lab", "session_file": "SiteA/BranchB/BranchB-Switch-Lab.ini"}),
                             ("huawei_vrp", "switch"))
            self.assertEqual(infer_session_kind({"name": "BranchB-Nginx-Lab", "session_file": "SiteA/BranchB/BranchB-Nginx-Lab.ini"}),
                             (None, None))
            self.assertEqual(infer_session_kind({"name": "h3c-core-switch"}), ("h3c_comware", "switch"))
            self.assertEqual(infer_session_kind({"name": "cisco-edge-fw"}), ("cisco_ios", "firewall"))
            self.assertEqual(infer_session_kind({"name": "sangfor-af2000"}), ("sangfor", "firewall"))
            self.assertEqual(infer_session_kind({"name": "ruijie-core", "session_file": "锐捷核心交换机.ini"}),
                             ("ruijie_os", "switch"))

            (root / "config").mkdir()
            inv_path = root / "config" / "inventory.yaml"
            inv_path.write_text(yaml.safe_dump({
                "settings": {"report_dir": "../reports", "data_dir": "../data"}, "zabbix": {"enabled": False},
                "regions": ["HQ", "BRANCH"],
                "devices": [{"id": "old-fw", "name": "旧导入防火墙", "region": "HQ", "os": "linux", "role": "server",
                             "host": "192.0.2.1", "port": 22, "username": "admin",
                             "session_file": str(sdir / "SiteA" / "BranchA" / "BranchA-FW-Lab.ini"),
                             "tags": ["securecrt", "session-import"]}],
            }, allow_unicode=True), encoding="utf-8")
            # 旧版导入的自动资产（linux/22）在重新导入时应按推断结果修正类型，并更新端口
            res = apply_session_import(inv_path, info["sessions"], region="HQ", os_name="linux", role="server")
            self.assertEqual((res["created"], res["updated"]), (2, 1))
            inv = load_inventory(inv_path)
            by_id = {d.id: d for d in inv.devices}
            self.assertEqual((by_id["old-fw"].os, by_id["old-fw"].role, by_id["old-fw"].port, by_id["old-fw"].vendor),
                             ("huawei_vrp", "firewall", 2222, "huawei"))
            sw = next(d for d in inv.devices if d.name == "BranchB-Switch-Lab")
            self.assertEqual((sw.os, sw.role, sw.port, sw.vendor), ("huawei_vrp", "switch", 22, "huawei"))
            nginx = next(d for d in inv.devices if d.name == "BranchB-Nginx-Lab")
            self.assertEqual((nginx.os, nginx.role, nginx.port), ("linux", "server", 22))


class CredentialStoreTests(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        from netinspect.credstore import SecretStoreError, decrypt_secret, encrypt_secret, is_encrypted

        pw = "P@ssw0rd-中文-123"
        token = encrypt_secret(pw)
        self.assertTrue(is_encrypted(token))
        self.assertNotIn(pw, token)
        self.assertEqual(decrypt_secret(token), pw)
        self.assertEqual(decrypt_secret(""), "")
        self.assertEqual(encrypt_secret(""), "")
        with self.assertRaises(SecretStoreError):
            decrypt_secret("not-a-token")
        with self.assertRaises(Exception):
            decrypt_secret(token[:-6] + "AAAAAA")


class SessionFileTests(unittest.TestCase):
    """使用公开算法参考向量与自构造样例验证 Xshell / MobaXterm 会话读取。"""

    def test_xshell_reference_vectors(self):
        from netinspect.sessions import xshell_decrypt

        sid = "S-1-5-21-917267712-1342860078-1792151419-512"
        self.assertEqual(xshell_decrypt("/6KaTrKwm0cmhr0yAWQ=", "5.0"), "This is a test")
        self.assertEqual(
            xshell_decrypt("hIMxIyQ3HbJsVIdbbunHvh7ZAvuN1NSJl8ZFL11+UJ+82+KAixa89O3OTAfRTg==", "5.1", sid=sid),
            "This is a test",
        )
        self.assertEqual(
            xshell_decrypt("zv21O1x43qRs3c5NckDHvh7ZAvuN1NSJl8ZFL11+UJ+82+KAixa89O3OTAfRTg==", "6.0",
                           username="Administrator", sid=sid),
            "This is a test",
        )
        self.assertEqual(
            xshell_decrypt("Rrm3P3AL0iDV7nBbS2bHvh7ZAvuN1NSJl8ZFL11+UJ+82+KAixa89O3OTAfRTg==", "6.0",
                           master_password="123123"),
            "This is a test",
        )

    def _xshell_blob(self, password: str, key: bytes) -> str:
        import base64
        import hashlib
        from Crypto.Cipher import ARC4

        raw = password.encode("utf-8")
        ct = ARC4.new(key).encrypt(raw) + hashlib.sha256(raw).digest()
        return base64.b64encode(ct).decode("ascii")

    def _xts_blob(self, text: str) -> str:
        import base64
        import hashlib
        from Crypto.Cipher import ARC4

        raw = text.encode("utf-8")
        key = hashlib.md5(b"!X@s#c$e%l^l&").digest()
        return base64.b64encode(ARC4.new(key).encrypt(raw) + hashlib.md5(raw).digest()).decode("ascii")

    def test_xshell_xsh_read(self):
        import hashlib
        from netinspect.sessions import read_xshell_session, read_session_password

        user, sid, pw = "TestUser", "S-1-5-21-1-2-3-1001", "xshell-pass-中文"
        old_env = {k: os.environ.pop(k, None) for k in (
            "NETINSPECT_XSHELL_USER", "NETINSPECT_XSHELL_SID", "NETINSPECT_XSHELL_MASTER_PASSWORD",
            "NETINSPECT_XSHELL_PASSPHRASE")}
        try:
            with tempfile.TemporaryDirectory() as td:
                p1 = Path(td) / "v7.xsh"
                p1.write_text(
                    "[SessionInfo]\nVersion=7.0\nUN=" + self._xts_blob(user) + "\nSI=" + self._xts_blob(sid) + "\n"
                    "[CONNECTION]\nHost=192.0.2.9\nPort=22\n"
                    "[CONNECTION:AUTHENTICATION]\nUserName=root\nPassword="
                    + self._xshell_blob(pw, hashlib.sha256((user + sid).encode()).digest()) + "\n",
                    encoding="utf-8",
                )
                info = read_xshell_session(p1)
                self.assertEqual(info["password"], pw)
                self.assertEqual(info["kind"], "Xshell")
                self.assertEqual(info["host"], "192.0.2.9")
                self.assertEqual(info["username"], "root")
                self.assertEqual(read_session_password(str(p1))["password"], pw)

                p2 = Path(td) / "v7-master.xsh"
                p2.write_text(
                    "[SessionInfo]\nVersion=7.0\n[CONNECTION]\nHost=192.0.2.10\nPort=22\n"
                    "[CONNECTION:AUTHENTICATION]\nUserName=admin\nPassword="
                    + self._xshell_blob("master-pw-result", hashlib.sha256(b"Master#1").digest()) + "\n",
                    encoding="utf-8",
                )
                os.environ["NETINSPECT_XSHELL_MASTER_PASSWORD"] = "Master#1"
                self.assertEqual(read_xshell_session(p2)["password"], "master-pw-result")
                os.environ.pop("NETINSPECT_XSHELL_MASTER_PASSWORD", None)
                # 无主密码且缺少 SID 信息时解密应明确失败
                with self.assertRaises(Exception):
                    read_xshell_session(p2)
        finally:
            for k in ("NETINSPECT_XSHELL_USER", "NETINSPECT_XSHELL_SID",
                      "NETINSPECT_XSHELL_MASTER_PASSWORD", "NETINSPECT_XSHELL_PASSPHRASE"):
                os.environ.pop(k, None)
            for k, v in old_env.items():
                if v is not None:
                    os.environ[k] = v

    def _moba_obfuscate(self, plain: bytes, key: bytes) -> str:
        ct = bytearray()
        k = bytearray(key)
        for b in plain:
            ct.append(k[b & 0x0F])
            k = k[-1:] + k[:-1]
            ct.append(k[b >> 4])
            k = k[-1:] + k[:-1]
        return bytes(ct).decode("ascii")

    def test_mobaxterm_ini_read(self):
        import hashlib
        from netinspect import sessions
        from netinspect.sessions import read_mobaxterm_session, read_session_password

        keys = ("NETINSPECT_MOBA_MASTER_PASSWORD", "NETINSPECT_MOBA_PASSPHRASE",
                "NETINSPECT_MOBA_SESSIONP", "NETINSPECT_MOBA_SYS_HOST", "NETINSPECT_MOBA_SYS_USER")
        old_env = {k: os.environ.pop(k, None) for k in keys}
        try:
            os.environ["NETINSPECT_MOBA_SYS_HOST"] = "test-pc"
            os.environ["NETINSPECT_MOBA_SYS_USER"] = "tester"
            conn_key = sessions._moba_key_session(b"test-pc", b"tester", b"192.0.2.5", b"root")
            cipher = self._moba_obfuscate("moba-密码-123".encode("utf-8"), conn_key)
            ini = Path(td_ini := tempfile.mkdtemp()) / "MobaXterm.ini"
            ini.write_text(
                "[Bookmarks]\nSubRep=\nImgNum=42\n我的服务器=0#0#0%192.0.2.5%22%root%#0%0\n"
                f"[Passwords]\nroot@192.0.2.5={cipher}\n",
                encoding="utf-8",
            )
            info = read_mobaxterm_session(ini, host="192.0.2.5", username="root")
            self.assertEqual(info["password"], "moba-密码-123")
            self.assertEqual(info["kind"], "MobaXterm")
            self.assertEqual(read_session_password(str(ini))["password"], "moba-密码-123")
            # 主密码模式（AES-CFB + Base64）
            import base64
            from Crypto.Cipher import AES

            mkey = hashlib.sha512(b"moba-master").digest()[:32]
            iv = AES.new(key=mkey, mode=AES.MODE_ECB).encrypt(b"\x00" * 16)
            enc = base64.b64encode(AES.new(key=mkey, iv=iv, mode=AES.MODE_CFB, segment_size=8).encrypt(b"safe-pass")).decode()
            ini2 = Path(td_ini) / "MobaXterm2.ini"
            ini2.write_text(
                "[Bookmarks_1]\n我的服务器=0#0#0%192.0.2.5%22%root%#0%0\n"
                f"[Passwords]\nroot@192.0.2.5={enc}\n",
                encoding="utf-8",
            )
            os.environ["NETINSPECT_MOBA_MASTER_PASSWORD"] = "moba-master"
            self.assertEqual(read_mobaxterm_session(ini2, host="192.0.2.5", username="root")["password"], "safe-pass")
            import shutil
            shutil.rmtree(td_ini, ignore_errors=True)
        finally:
            for k in keys:
                os.environ.pop(k, None)
            for k, v in old_env.items():
                if v is not None:
                    os.environ[k] = v


class CredentialResolutionTests(unittest.TestCase):
    def test_priority_env_enc_session(self):
        from netinspect.credstore import encrypt_secret
        from netinspect.secrets import SecretError, SecretResolver, describe_credentials

        old = os.environ.pop("NETINSPECT_PRIO_TEST_PASSWORD", None)
        try:
            dev = _dev(id="prio", password_env="NETINSPECT_PRIO_TEST_PASSWORD",
                       password_enc=encrypt_secret("enc-pass"), session_file="not-exist.xsh")
            r = SecretResolver(allow_prompt=False)
            # 加密存储优先于会话文件（会话文件不存在也能取到加密密码）
            self.assertEqual(r.get(dev.password_env, password_enc=dev.password_enc,
                                   session_file=dev.session_file), "enc-pass")
            self.assertEqual(describe_credentials(dev), "本地加密存储")
            self.assertNotIn("enc-pass", describe_credentials(dev))
            # 环境变量优先级最高
            os.environ[dev.password_env] = "env-pass"
            r2 = SecretResolver(allow_prompt=False)
            self.assertEqual(r2.get(dev.password_env, password_enc=dev.password_enc,
                                    session_file=dev.session_file), "env-pass")
            self.assertEqual(describe_credentials(dev), "环境变量/.env")
            os.environ.pop(dev.password_env, None)
            # 解密失败时回退会话文件
            bad = _dev(id="prio2", password_env="NETINSPECT_PRIO_TEST_PASSWORD",
                       password_enc="dpapi:v1:AAAA", session_file="")
            with self.assertRaises(SecretError):
                SecretResolver(allow_prompt=False).get(bad.password_env, password_enc=bad.password_enc)
            self.assertTrue(describe_credentials(bad).startswith("缺失(本地加密密码解密失败"))
            # 交互输入关闭 + 无凭据 → 明确报错
            none_dev = _dev(id="prio3", password_env="NETINSPECT_PRIO_TEST_PASSWORD")
            with self.assertRaises(SecretError):
                SecretResolver(allow_prompt=False).get(none_dev.password_env)
            self.assertTrue(describe_credentials(none_dev).startswith("缺失"))
        finally:
            os.environ.pop("NETINSPECT_PRIO_TEST_PASSWORD", None)
            if old is not None:
                os.environ["NETINSPECT_PRIO_TEST_PASSWORD"] = old


class RegionTests(unittest.TestCase):
    def test_custom_regions_and_removal(self):
        from netinspect.overlay import (
            add_region, empty_overlay, merge_regions, normalize_region, remove_region, validate_region,
        )

        ov = empty_overlay()
        self.assertEqual(add_region(ov, "sh"), "SH")
        self.assertEqual(add_region(ov, "SH"), "SH")
        self.assertEqual(ov["regions"], ["SH"])
        self.assertEqual(add_region(ov, "上海-机房_1"), "上海-机房_1")
        self.assertIsNotNone(validate_region("bad code"))
        self.assertIsNotNone(validate_region(""))
        with self.assertRaises(ValueError):
            add_region(ov, "bad code!")

        dev_hq = _dev(id="r1", region="HQ")
        dev_sh = _dev(id="r2", region="SH")
        self.assertEqual(merge_regions(["HQ"], [dev_hq], ov), ["HQ", "SH", "上海-机房_1"])
        # 删除无设备的自建区域后从列表消失
        remove_region(ov, "上海-机房_1")
        self.assertEqual(merge_regions(["HQ"], [dev_hq], ov), ["HQ", "SH"])
        self.assertIn("上海-机房_1", ov["region_removals"])
        # 有设备的区域即使被标记移除也仍然可选，避免设备失联
        remove_region(ov, "SH")
        self.assertEqual(merge_regions(["HQ"], [dev_hq, dev_sh], ov), ["HQ", "SH"])
        # 重复添加移除过的区域会清除移除标记
        add_region(ov, "上海-机房_1")
        self.assertNotIn("上海-机房_1", ov["region_removals"])
        # 无任何区域定义
        self.assertEqual(merge_regions([], [], empty_overlay()), [])
        self.assertEqual(normalize_region(" sh "), "SH")

    def test_inventory_regions_with_local_overlay(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config").mkdir()
            inv_path = root / "config" / "inventory.yaml"
            inv_path.write_text(yaml.safe_dump({
                "settings": {"report_dir": "../reports", "data_dir": "../data"},
                "zabbix": {"enabled": False},
                "devices": [{"id": "d1", "name": "设备一", "region": "HQ", "os": "linux", "host": "192.0.2.1"}],
            }, allow_unicode=True), encoding="utf-8")
            local = root / "config" / "inventory.local.yaml"
            local.write_text(yaml.safe_dump({"version": 1, "regions": ["SH", "CD"]}, allow_unicode=True), encoding="utf-8")
            from netinspect.overlay import load_overlay, save_overlay, upsert_device

            inv = load_inventory(inv_path)
            self.assertEqual(inv.regions, ["SH", "CD", "HQ"])
            # 设备可位于自建区域
            ov = load_overlay(local)
            upsert_device(ov, {"id": "d2", "name": "成都设备", "region": "CD", "os": "linux", "host": "192.0.2.2"})
            save_overlay(local, ov)
            inv = load_inventory(inv_path)
            self.assertEqual(inv.regions, ["SH", "CD", "HQ"])
            self.assertEqual({d.region for d in inv.devices}, {"HQ", "CD"})


class AssetImportTests(unittest.TestCase):
    def test_example_template_bom_and_password_encryption(self):
        from netinspect.credstore import decrypt_secret
        from netinspect.overlay import import_devices

        tpl = Path(__file__).resolve().parent.parent / "config" / "assets.example.csv"
        raw = tpl.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "模板应为 UTF-8 BOM，避免 Excel 中文乱码")
        text = raw.decode("utf-8-sig")
        self.assertIn("示例应用服务器", text)
        header = text.splitlines()[0]
        self.assertIn("password", header)
        self.assertIn("session_file", header)
        self.assertNotIn("scrt_session", header)
        self.assertNotIn("password_env", header)
        items = import_devices(tpl)
        self.assertEqual(len(items), 2)
        first, second = items
        self.assertEqual(first["name"], "示例应用服务器")
        self.assertTrue(first["password_enc"].startswith(("dpapi:v1:", "fernet:v1:")))
        self.assertEqual(decrypt_secret(first["password_enc"]), "示例密码请导入前替换")
        self.assertNotIn("password", first)
        self.assertNotIn("示例密码请导入前替换", repr(first))
        self.assertEqual(second["session_file"], "sessions/branch-fw.ini")
        self.assertNotIn("password_enc", second)
        self.assertEqual(second["tags"], ["branch", "network"])

    def test_gbk_csv_and_legacy_columns_and_yaml_plaintext(self):
        from netinspect.credstore import decrypt_secret
        from netinspect.overlay import import_devices

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gbk = root / "gbk.csv"
            gbk.write_bytes(
                "id,名称,区域,类型,地址,用户名,密码,标签\r\n"
                "cn-demo,中文设备,sh,linux,192.0.2.11,root,中文密码123,上海;linux\r\n".encode("gb18030")
            )
            items = import_devices(gbk)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["name"], "中文设备")
            self.assertEqual(items[0]["region"], "SH")
            self.assertEqual(items[0]["tags"], ["上海", "linux"])
            self.assertEqual(decrypt_secret(items[0]["password_enc"]), "中文密码123")
            self.assertNotIn("中文密码123", repr(items[0]))

            legacy = root / "legacy.csv"
            legacy.write_text(
                "id,name,region,os,host,username,password_env,scrt_session\n"
                "old1,旧模板,HQ,linux,192.0.2.9,root,NETINSPECT_OLD1_PASSWORD,sessions/demo/old.ini\n",
                encoding="utf-8-sig",
            )
            item = import_devices(legacy)[0]
            self.assertEqual(item["session_file"], "sessions/demo/old.ini")
            self.assertEqual(item.get("password_enc", ""), "")

            yml = root / "assets.yml"
            yml.write_text("devices:\n  - id: y1\n    name: YAML设备\n    region: SH\n    os: linux\n"
                           "    host: 192.0.2.8\n    password: yaml-secret\n", encoding="utf-8")
            item = import_devices(yml)[0]
            self.assertEqual(decrypt_secret(item["password_enc"]), "yaml-secret")
            self.assertNotIn("yaml-secret", repr(item))


class CleanupTests(unittest.TestCase):
    def test_cleanup_keeps_only_latest(self):
        import sqlite3
        import time
        from netinspect.cleanup import cleanup_old

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reports = root / "reports"
            reports.mkdir()
            names = ["20261217_090000", "20261217_091000", "20261217_092000"]
            for idx, name in enumerate(names):
                d = reports / name
                d.mkdir()
                (d / "report.html").write_text(f"<h1>{name}</h1>", encoding="utf-8")
                (d / "summary.json").write_text('{"run_id": "%s"}' % name, encoding="utf-8")
                ts = time.time() - (len(names) - idx) * 60
                os.utime(d, (ts, ts))
            (reports / "old.html").write_text("old", encoding="utf-8")
            (reports / "latest.html").write_text("stale", encoding="utf-8")

            data = root / "data"
            data.mkdir()
            db = data / "history.db"
            conn = sqlite3.connect(db)
            conn.executescript(
                "CREATE TABLE runs (run_id TEXT PRIMARY KEY, started_at TEXT, finished_at TEXT, health TEXT, summary_json TEXT, report_dir TEXT);"
                "CREATE TABLE snapshots (device_id TEXT NOT NULL, run_id TEXT NOT NULL, created_at TEXT NOT NULL, sha256 TEXT NOT NULL, config_text TEXT NOT NULL, diff_text TEXT, diff_json TEXT, PRIMARY KEY (device_id, run_id));"
            )
            for i, name in enumerate(names):
                conn.execute("INSERT INTO runs VALUES (?,?,?,?,?,?)", (name, f"2026-12-17 09:0{i}:00", "", "ok", "{}", str(reports / name)))
                conn.execute("INSERT INTO snapshots VALUES (?,?,?,?,?,?,?)", ("sw1", name, "x", "sha", "cfg", "", "{}"))
            conn.commit()
            conn.close()

            cfg = root / "config"
            cfg.mkdir()
            (cfg / "inventory.local.yaml").write_text("version: 1\n", encoding="utf-8")
            (cfg / "inventory.local.yaml.bak").write_text("old", encoding="utf-8")
            (cfg / "keep.yaml").write_text("x", encoding="utf-8")
            cache = root / "netinspect" / "__pycache__"
            cache.mkdir(parents=True)
            (cache / "m.pyc").write_bytes(b"0")

            res = cleanup_old(root)
            self.assertEqual(sorted(p.name for p in reports.iterdir() if p.is_dir()), ["20261217_092000"])
            self.assertEqual((reports / "latest.html").read_text(encoding="utf-8"), "<h1>20261217_092000</h1>")
            self.assertEqual((reports / "latest_summary.json").read_text(encoding="utf-8"), '{"run_id": "20261217_092000"}')
            self.assertFalse((reports / "old.html").exists())
            conn = sqlite3.connect(db)
            try:
                runs = [r[0] for r in conn.execute("SELECT run_id FROM runs")]
                snaps = [r[0] for r in conn.execute("SELECT run_id FROM snapshots")]
            finally:
                conn.close()
            self.assertEqual(runs, ["20261217_092000"])
            self.assertEqual(snaps, ["20261217_092000"])
            self.assertFalse((cfg / "inventory.local.yaml.bak").exists())
            self.assertTrue((cfg / "inventory.local.yaml").exists())
            self.assertTrue((cfg / "keep.yaml").exists())
            self.assertFalse(cache.exists())
            self.assertEqual(res["removed_history_runs"], 2)


class BrandingAndVersionTests(unittest.TestCase):
    def test_version_and_generic_copy(self):
        import netinspect
        from netinspect import gui, gui_forms, gui_tabs, report, rules

        self.assertEqual(netinspect.__version__, "0.3.8")
        self.assertEqual(netinspect.TAGLINE, "网络设备/服务器 · 只读巡检 —— by: K1nga7")
        pyproject = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "0.3.8"', pyproject)
        # 图形界面与规则模块不再出现 VPN 专门提示 / “自动读取 SecureCRT” 文案
        for mod in (gui, gui_forms, gui_tabs, rules, report):
            src = Path(mod.__file__).read_text(encoding="utf-8")
            for banned in ("OpenVPN", "自动读取 SecureCRT", "CRT 会话"):
                self.assertNotIn(banned, src, f"{mod.__name__} 不应包含 {banned}")
        tpl = (Path(__file__).resolve().parent.parent / "netinspect" / "templates" / "report.html.j2").read_text(encoding="utf-8")
        self.assertIn("{{ tagline }}", tpl)
        self.assertIn("v{{ version }}", tpl)
        self.assertNotIn("OpenVPN", tpl)

    def test_app_icon_assets(self):
        import struct

        root = Path(__file__).resolve().parent.parent
        ico = root / "assets" / "icon.ico"
        png = root / "assets" / "icon.png"
        self.assertTrue(ico.is_file(), "缺少应用图标 assets/icon.ico")
        self.assertTrue(png.is_file(), "缺少应用图标 PNG 预览 assets/icon.png")
        self.assertTrue(png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
        data = ico.read_bytes()
        reserved, kind, count = struct.unpack_from("<HHH", data, 0)
        self.assertEqual((reserved, kind), (0, 1), "不是有效的 ICO 文件")
        sizes = set()
        for i in range(count):
            w, h = struct.unpack_from("<BB", data, 6 + i * 16)
            sizes.add((256 if w == 0 else w, 256 if h == 0 else h))
        for need in ((16, 16), (32, 32), (48, 48), (256, 256)):
            self.assertIn(need, sizes, f"ICO 缺少 {need[0]}px 尺寸")
        # 构建脚本/主程序均已接入图标
        build_src = (root / "build_exe.py").read_text(encoding="utf-8")
        self.assertIn('assets" / "icon.ico', build_src)
        self.assertIn("--icon", build_src)
        gui_src = (root / "netinspect" / "gui.py").read_text(encoding="utf-8")
        self.assertIn("iconbitmap", gui_src)

    def test_update_check(self):
        from netinspect import GITHUB_LATEST_API, __version__
        from netinspect.update_check import check_latest_release, is_newer, parse_version

        self.assertEqual(parse_version("v0.3.8"), (0, 3, 8))
        self.assertEqual(parse_version("0.3.7-beta"), (0, 3, 7))
        self.assertEqual(parse_version(""), ())
        self.assertTrue(is_newer("v0.3.8", "0.3.7"))
        self.assertTrue(is_newer("0.4", "0.3.9"))
        self.assertFalse(is_newer("0.3.7", "0.3.7"))
        self.assertFalse(is_newer("v0.3.6", "0.3.7"))
        self.assertFalse(is_newer("not-a-version", "0.3.7"))
        self.assertFalse(is_newer("v0.3.7", "0.3.7"))

        class FakeResp:
            def __init__(self, status_code, payload=None):
                self.status_code = status_code
                self._payload = payload

            def json(self):
                if isinstance(self._payload, Exception):
                    raise self._payload
                return self._payload

        with patch("requests.get", return_value=FakeResp(200, {
            "tag_name": "v0.3.9", "html_url": "https://github.com/k1nga7/netinspect/releases/tag/v0.3.9",
            "name": "NetInspect 0.3.9", "published_at": "2026-12-18T00:00:00Z",
        })) as mocked:
            res = check_latest_release()
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["latest"], "0.3.9")
        self.assertEqual(res["current"], __version__)
        self.assertTrue(res["update_available"])
        self.assertEqual(res["url"], "https://github.com/k1nga7/netinspect/releases/tag/v0.3.9")
        self.assertEqual(mocked.call_args[0][0], GITHUB_LATEST_API)
        self.assertIn("timeout", mocked.call_args[1])

        with patch("requests.get", return_value=FakeResp(200, {"tag_name": "v0.3.8", "html_url": "https://x"})):
            res = check_latest_release()
        self.assertEqual(res["status"], "ok")
        self.assertFalse(res["update_available"])
        self.assertEqual(res["releases_url"], "https://github.com/k1nga7/netinspect/releases")
        with patch("requests.get", return_value=FakeResp(404)):
            res = check_latest_release()
        self.assertEqual(res["status"], "error")
        self.assertIn("Release", res["message"])
        with patch("requests.get", return_value=FakeResp(500)):
            res = check_latest_release()
        self.assertEqual(res["status"], "error")
        self.assertIn("500", res["message"])
        with patch("requests.get", side_effect=TimeoutError("timeout")):
            res = check_latest_release()
        self.assertEqual(res["status"], "error")
        self.assertIn("网络不可用", res["message"])

    def test_about_page_assets_and_links(self):
        import struct

        import netinspect
        from netinspect import gui_about

        root = Path(__file__).resolve().parent.parent
        self.assertEqual(netinspect.APP_NAME, "NetInspect")
        self.assertEqual(netinspect.APP_TITLE, "NetInspect 0.3.8")
        self.assertEqual(netinspect.APP_AUTHOR, "k1nga7")
        self.assertEqual(netinspect.GITHUB_USER_URL, "https://github.com/k1nga7")
        self.assertEqual(netinspect.GITHUB_REPO_URL, "https://github.com/k1nga7/netinspect")
        self.assertEqual(netinspect.GITHUB_RELEASES_URL, "https://github.com/k1nga7/netinspect/releases")

        gh = root / "assets" / "github.png"
        self.assertTrue(gh.is_file(), "缺少 GitHub 图标 assets/github.png")
        data = gh.read_bytes()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        w, h = struct.unpack(">II", data[16:24])
        self.assertEqual((w, h), (32, 32))
        icon128 = root / "assets" / "icon_128.png"
        self.assertTrue(icon128.is_file(), "缺少关于页图标 assets/icon_128.png")
        w, h = struct.unpack(">II", icon128.read_bytes()[16:24])
        self.assertEqual((w, h), (128, 128))

        text = gui_about.help_text()
        self.assertIn("NetInspect 0.3.8 使用说明", text)
        self.assertIn("关于与更新", text)
        self.assertIn(netinspect.GITHUB_REPO_URL, text)
        about_src = Path(gui_about.__file__).read_text(encoding="utf-8")
        for token in ("作者：", "github.png", "GITHUB_REPO_URL", "check_latest_release", "检查更新", "帮助（说明）"):
            self.assertIn(token, about_src)
        gui_src = (root / "netinspect" / "gui.py").read_text(encoding="utf-8")
        for token in ("AboutTab", "  关于  ", "NETINSPECT_NO_UPDATE_CHECK", "on_update_found"):
            self.assertIn(token, gui_src)
        self.assertNotIn("  说明  ", gui_src)

    def test_device_model_display_fallback(self):
        from netinspect.gui_tabs import device_model_display
        self.assertEqual(device_model_display("", "linux"), "Linux 服务器")
        self.assertEqual(device_model_display("  ", "huawei_vrp"), "华为 VRP")
        self.assertEqual(device_model_display("", "h3c_comware"), "华三 H3C Comware")
        self.assertEqual(device_model_display("USG6315E", "huawei_vrp"), "USG6315E")

    def test_release_naming_and_author_metadata(self):
        import sys

        root = Path(__file__).resolve().parent.parent
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        import build_exe
        import build_msi

        self.assertEqual(build_exe.EXE_NAME, "NetInspect 0.3.8.exe")
        self.assertEqual(build_exe.release_folder_name("x64"), "NetInspect-0.3.8-windows-x64")
        self.assertEqual(build_exe.release_zip_name("x86"), "NetInspect-0.3.8-windows-x86-portable.zip")
        self.assertEqual(build_exe.release_zip_name("x64"), "NetInspect-0.3.8-windows-x64-portable.zip")
        self.assertEqual(build_msi.EXE_NAME, "NetInspect 0.3.8.exe")
        self.assertEqual(build_msi.APP_TITLE, "NetInspect 0.3.8")
        self.assertEqual(build_msi.MANUFACTURER, "k1nga7")
        self.assertEqual(build_msi.release_msi_name("x64"), "NetInspect-0.3.8-windows-x64.msi")
        self.assertEqual(build_msi.release_msi_name("x86"), "NetInspect-0.3.8-windows-x86.msi")
        self.assertEqual(build_msi.release_dir_name("x64"), "NetInspect-0.3.8-windows-x64")

        build_src = (root / "build_exe.py").read_text(encoding="utf-8")
        for token in ("--version-file", "CompanyName", "APP_AUTHOR", "github.png", "icon_128.png",
                      "zf.comment", "LegalCopyright"):
            self.assertIn(token, build_src)
        msi_src = (root / "build_msi.py").read_text(encoding="utf-8")
        for token in ("ARPHELPLINK", "ARPURLINFOABOUT", "ARPURLUPDATEINFO", "APP_AUTHOR", "MANUFACTURER = APP_AUTHOR"):
            self.assertIn(token, msi_src)
        with tempfile.TemporaryDirectory() as td:
            p = build_exe.write_version_file(Path(td) / "version_info.txt")
            text = p.read_text(encoding="utf-8")
            self.assertIn("NetInspect 0.3.8", text)
            self.assertIn("'k1nga7'", text)
            self.assertIn("filevers=(0, 3, 8, 0)", text)
            self.assertIn("Copyright (C) 2026 k1nga7", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
