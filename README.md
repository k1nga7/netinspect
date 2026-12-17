# netinspect — 网络自动化巡检工具 (v0.3.4)

> 网络设备/服务器 · 只读巡检 —— by: K1nga7

面向多区域网络的只读巡检工具，提供命令行、桌面图形界面与一键巡检脚本：

- **网络设备（多厂商）**：华为 VRP（USG 防火墙 / S 系列交换机等）、华三 H3C Comware、思科 Cisco IOS / IOS-XE、锐捷 RGOS、深信服（AF / AC 等）；SSH 只读 `display` / `show` 命令，自动识别型号、CPU/内存、接口、路由、NTP 与基础安全配置
- **服务器**：Linux（Ubuntu / Rocky Linux / Debian / Kali 等，SSH 只读系统查询命令）
- **监控数据**：Zabbix 只读汇总。配置了 `ZABBIX_TOKEN` 时走只读 API；未配置时可通过指定服务器 SSH 只读查询 Zabbix 本机数据库（仅 `SELECT`，按网段白名单与名称关键字过滤）
- **凭据**：支持环境变量 / `.env`、**本地加密存储的密码**（新增/编辑资产直接填写，导入模板可直接填 `password` 列）、以及终端会话文件（**Xshell 7 `.xsh`/`.xts`**、**MobaXterm `MobaXterm.ini`**、**SecureCRT `.ini`**）。不要求填写 `.env`
- **多区域**：区域来自资产清单（示例为 `HQ`、`BRANCH`），可在图形界面“管理区域…”中**自建区域**（字母、数字、汉字、`-`、`_`，最长 16 位），资产可分配到自建区域
- **图形界面**：巡检、连通性检查、配置差异、历史记录、清理旧记录、资产管理（新增/编辑/删除/启停/导入 CSV 或 YAML）、忽略项管理、自动打开报告
- **报告**：中文单文件 HTML + JSON + CSV，自动保存历史记录与网络设备配置基线，配置变更自动 diff（敏感行脱敏）；已确认忽略的项单列“已忽略项”，不计入异常统计

> 安全约定：**严禁将 IDC 生产设备纳入巡检**。资产清单与 Zabbix 白名单应排除生产核心区域；所有设备侧命令均为只读 `display` / `show` 或系统查询命令（连接器内置只读命令前缀白名单，拒绝 `configure` / `system-view` / `reboot` 等配置类命令）；密码仅以加密形式保存在本机配置，不写入报告、日志或历史库。

---

## 1. 运行环境

### 1.1 直接使用发布包（推荐，无需 Python）

从 GitHub Releases 下载（64 位 Windows 10/11 推荐 x64，32 位 Windows 选 x86），**无需安装 Python、pip 或 `requirements.txt`**：

- Python 解释器（Python 3.12）、依赖库（`paramiko`、`netmiko`、`PyYAML`、`Jinja2`、`requests`、`pycryptodome`、`cryptography` 等）以及 Tcl/Tk 图形库均已打包进程序目录（`网络巡检工具.exe` + `_internal/`）
- Windows 10/11 自带所需的系统运行库组件；32 位程序可在 64 位 Windows 上通过 WOW64 运行，但 64 位系统推荐使用 x64 版本
- 首次运行会在程序同目录生成默认示例配置（`config/inventory.yaml`、`thresholds.yaml`、`assets.example.csv`、`.env.example`），不会覆盖已有配置
- **启动速度（自 v0.3.3 起优化）**：改为目录版（便携 zip / MSI 安装目录），不再使用每次启动都解压到临时目录的 PyInstaller 单文件模式。常规启动约 **0.3~1 秒**（旧单文件版实测约 30 秒）；安装/解压后首次启动如果系统安全软件正在后台扫描新文件，可能稍慢，之后即恢复快速启动

| 发布文件 | 架构 | 说明 |
|---|---|---|
| `netinspect-0.3.4-windows-x64-portable.zip` | x64 | 免安装便携版：解压到任意目录后运行 `网络巡检工具.exe`（需保留同目录 `_internal` 文件夹） |
| `netinspect-0.3.4-windows-x64.msi` | x64 | 当前用户安装包（无需管理员权限，创建开始菜单/桌面快捷方式，启动最快） |
| `netinspect-0.3.4-windows-x86-portable.zip` | x86 | 32 位免安装便携版 |
| `netinspect-0.3.4-windows-x86.msi` | x86 | 32 位当前用户安装包（可与 x64 版并存） |
| `SHA256SUMS.txt` | - | 以上文件的 SHA-256 校验值 |

### 1.2 源码运行 / 二次开发

- Python 3.12+（开发环境使用 64 位 Python；生成 32 位发布包需要 32 位 Python 3.12）
- 依赖：`paramiko`、`netmiko`、`PyYAML`、`Jinja2`、`requests`、`pycryptodome`（Windows 下加密优先使用系统 DPAPI，无需额外依赖；非 Windows 回退 Fernet，需 `cryptography`）
- 安装依赖并以可编辑模式安装（可选，安装后可使用 `netinspect` 命令）：

```powershell
python -m pip install -e .
```

- 打包为 `.exe` / `.msi` 时需要 `pyinstaller`（见第 9 节）；生成 MSI 使用 Python 3.12 标准库 `msilib`，无需 WiX 或管理员权限

```powershell
python -m netinspect --version
```

---

## 2. 快速开始

### 2.1 方式 A：桌面图形界面（推荐）

- 已安装 MSI 时：从开始菜单或桌面快捷方式启动 **「网络巡检工具」**
- 源码运行时：双击项目目录下的 `启动巡检工具.bat`，或执行 `python -m netinspect gui`

界面顶部标语：`网络设备/服务器 · 只读巡检 —— by: K1nga7`，标题显示版本 `v0.3.4`。

界面包含四个标签页：

| 标签页 | 功能 |
|---|---|
| **巡检** | 动态展示所有可用巡检区域及各自启用台数；勾选区域（默认勾选第一个区域，其余默认不勾选）后点击“开始巡检”，并发采集所选区域启用资产并生成报告。**没有任何区域定义时不显示复选框，直接显示“共计 N 台主机”，并巡检全部启用主机**。还提供：连通性检查（TCP + 凭据来源）、配置差异、打开最新报告 / 报告目录、历史记录、**清理旧记录**、管理区域… |
| **资产管理** | 新增、编辑、启用/停用、删除、恢复删除、管理区域、从 CSV/YAML 导入资产；勾选“显示已删除资产”可恢复基础资产；双击行可编辑 |
| **忽略项** | 新增/编辑/删除忽略规则（对象、规则 ID、详情匹配、原因）；命中项不计入异常统计，报告中列在“已忽略项” |
| **说明** | 使用说明与安全约定 |

**管理巡检区域对话框**：列出当前区域及各自资产台数，可输入区域代码新增，选中后删除空区域（区域下仍有资产时阻止删除并提示）。窗口支持自由拉伸，底部“删除选中区域 / 关闭”按钮与提示信息始终完整可见，支持回车快速添加。

**新增/编辑资产对话框**：直接填写设备信息、**密码**（掩码输入，留空表示保持已保存密码不变）与**会话文件**（可选，可点击“浏览…”选择 `.ini` / `.xsh` / `.xts` / `.mxtsessions`）。已保存的密码仅显示“已加密保存密码”提示，不会明文回显。

图形界面中的资产、区域、忽略项修改写入 `config/inventory.local.yaml`（自动 `.bak` 备份、原子写入），**不会修改带注释的基础清单** `config/inventory.yaml`。加载时自动叠加：`devices` 按 `id` 覆盖或新增，`deleted_devices` 为软删除，`regions` / `region_removals` 维护自建区域，`suppressions` 追加、`suppression_removals` 移除基础忽略项。

> 区域删除规则：区域下仍有资产（含停用）时阻止删除并提示先把资产迁移到其他区域；已无资产的区域删除后写入 `region_removals`，不再出现。若设备位于某区域，该区域始终可选，避免设备失联。

### 2.2 方式 B：一键巡检脚本

- **`一键巡检.bat`**：巡检全部启用设备（`python -m netinspect run --open`），完成后用默认浏览器打开最新报告，窗口保留结果提示。如只需巡检部分区域，可改用命令行 `--region`。
- 跨网段/远程区域资产需要本机先建立可用的网络连接（VPN、专线等），工具不管理也不提示具体连接配置；未连通时会按“不可达/超时”记录，不影响其他区域巡检。

### 2.3 资产清单与导入（CSV / YAML）

仓库内置的 `config/inventory.yaml` 为**通用示例模板**：区域 `HQ` / `BRANCH`，设备地址全部使用 RFC 5737 文档示例网段（`192.0.2.0/24`、`198.51.100.0/24`），用户名 `netadmin`，未配置任何真实凭据。请按实际环境修改，或直接在图形界面“资产管理”中维护。

导入模板：`config/assets.example.csv`（**UTF-8 BOM**，Excel 直接打开中文不乱码），列如下：

```
id,name,region,os,role,model,host,port,username,password,session_file,zabbix_host,tags,enabled,check_docker
```

- `password`：可直接填写明文密码，**导入时立即加密**并保存为 `password_enc`，导入结果与写盘内容均不含明文；同一资产已有加密密码时，模板留空不会覆盖已有密码
- `session_file`：可选，会话文件路径或 SecureCRT 相对路径；兼容旧列 `scrt_session`
- `tags`：逗号或分号分隔（如 `hq;linux`）
- 兼容 GBK/GB18030 编码的旧版 Excel CSV、旧列名（`password_env`、`scrt_session`）与 `*.yaml/*.yml` 设备列表
- 导入后新增/覆盖的设备写入覆盖层（`inventory.local.yaml`）

### 2.4 忽略项说明

`config/inventory.yaml` 的 `suppressions` 与图形界面新增的忽略项格式一致：

```yaml
suppressions:
  - target_id: hq-app           # 设备 id，支持 * 或前缀通配（如 hq-*）
    rule_id: linux.account.uid0 # 规则 id，支持 * 或前缀通配（如 linux.disk.*）
    match: ""                   # 可选：详情/标题/当前值中的子串（不区分大小写）
    reason: 管理员确认运维账号为在用管理账号
```

示例模板预置了两条演示规则：忽略 `hq-app` 的 UID 0 提示，以及忽略所有 Linux 主机的“SSH 开启了密码认证”提示；请按实际环境删改。

---

## 3. 凭据配置与安全

### 3.1 凭据来源与优先级

每台设备的登录密码按以下顺序解析（`netinspect/secrets.py`）：

1. **环境变量 / `.env`**：资产上的 `password_env` 指定的变量（可选，不要求配置）
2. **本地加密存储**：资产上的 `password_enc`（界面中直接填写的密码或导入模板的 `password` 列，经 `netinspect/credstore.py` 加密）
   - Windows 优先使用 **DPAPI**（`CryptProtectData`，仅当前 Windows 用户可解密，密文前缀 `dpapi:v1:`）
   - 非 Windows 或 DPAPI 不可用时回退 **Fernet**（密钥文件 `%LOCALAPPDATA%\netinspect\secret.key`，可用 `NETINSPECT_KEY_FILE` 指定；密文前缀 `fernet:v1:`）
3. **会话文件**：资产上的 `session_file`（或旧字段 `scrt_session`），读取其中保存的密码，自动识别：
   - **Xshell 7** `.xsh` / `.xts`：按会话文件 Version 选择密钥派生（<5.1 固定 MD5 密钥；5.1–5.2 SHA256(SID)；>5.2 SHA256(UserName+SID) 或主密码）；`.xts` 内 `UN`/`SI` 字段单独解密；带完整性校验，解密失败会给出明确原因
   - **MobaXterm**：`MobaXterm.ini` 的 `[Bookmarks*]` 与 `[Passwords]`，以及注册表 `HKCU\Software\Mobatek\MobaXterm\P`（Windows）；支持会话密钥派生与主密码 AES-CFB 模式
   - **SecureCRT**：`Password V2` 会话（`netinspect/scrt.py`，目录默认 `%APPDATA%\VanDyke\Config\Sessions`）
4. **交互输入**：以上均不可用且处于交互终端时提示输入（不回显、不落盘）；非交互场景（计划任务/无 TTY）直接给出“缺少凭据”及来源检查结果

常见可选环境变量（参考 `.env.example`）：

| 变量 | 说明 |
|---|---|
| `NETINSPECT_SCRT_PASSPHRASE` | SecureCRT 配置口令（若设置过） |
| `NETINSPECT_XSHELL_USER` / `NETINSPECT_XSHELL_SID` / `NETINSPECT_XSHELL_VERSION` / `NETINSPECT_XSHELL_MASTER_PASSWORD` | Xshell 会话缺少内嵌版本/用户/SID 信息或使用主密码时补充 |
| `NETINSPECT_MOBA_MASTER_PASSWORD` / `NETINSPECT_MOBA_SESSIONP` / `NETINSPECT_MOBA_SYS_HOST` / `NETINSPECT_MOBA_SYS_USER` | MobaXterm 主密码或注册表/系统凭据参数补充 |
| `NETINSPECT_<ID>_PASSWORD` | 环境变量方式覆盖对应资产 `password_env`（可选） |

> 说明：Xshell / MobaXterm 会话解析基于公开格式并通过离线自构造样例测试，不同版本可能存在差异；**真实环境若读取失败会给出原因并回退**，此时请在资产中直接填写密码（加密存储）。

### 3.2 密码与脱敏约定

- 密码只在内存中用于 SSH 登录；界面输入框掩码显示，已保存密码不回显
- 配置文件仅保存密文 `password_enc`，不保存明文；日志/报告/历史库不含密码
- 配置 diff 中的敏感行（密码、密钥、SNMP 团体字等）自动脱敏后再入库与展示

### 3.3 Zabbix 只读数据（Token 可选）

- **可选方式**：用浏览器登录 Zabbix → 用户设置 → API 令牌 → 创建只读 Token，设置环境变量 `ZABBIX_TOKEN`；工具只调用 `host.get` / `problem.get` / `item.get` 只读接口
- **未配置 Token 时**：当 `inventory.yaml` 中 `zabbix.enabled: true` 且 `zabbix.ssh_db_fallback: true`，工具使用 `zabbix.ssh_device_id` 对应资产的 SSH 凭据登录，仅执行 `SELECT` 只读查询本机 Zabbix 数据库（本地库连接信息取自配置），并在 SQL 层按 `include_networks` 网段白名单与 `exclude_name_keywords` 关键字过滤，不读取白名单外的主机
- 示例清单默认 `zabbix.enabled: false`；启用后请将 `url`、`ssh_device_id`、`include_networks`、`exclude_name_keywords` 改为实际值
- 两种方式之外的异常会在报告中显示跳过/失败原因，不影响 SSH 巡检本身

---

## 4. 使用方法（命令行）

在项目目录下执行（或任意位置使用已安装的 `netinspect`）：

```powershell
# 查看资产清单、区域与凭据来源
netinspect list

# 预检：清单格式、凭据、TCP 连通性、Zabbix Token
netinspect check

# 启动图形界面
netinspect gui

# 全部启用设备巡检（所有区域）
netinspect run

# 按区域巡检（支持逗号分隔与自建区域代码）
netinspect run --region HQ
netinspect run --region HQ,BRANCH

# 只巡检网络设备 / 指定设备
netinspect run --tags network
netinspect run --only hq-fw,hq-switch

# 跳过 Zabbix / 跳过历史库 / 指定并发数
netinspect run --no-zabbix --parallel 4

# 完成后自动用默认浏览器打开 HTML 报告
netinspect run --region HQ --open

# 查看历史巡检记录 / 最近一次网络设备配置变化（脱敏）
netinspect history
netinspect diff --device hq-switch

# 清理旧记录：仅保留最新一次巡检报告、历史 run 与配置快照
netinspect cleanup
```

退出码：`0` 无异常；`1` 存在警告；`2` 存在严重异常；`3` 配置/凭据错误。便于后续接入定时任务告警。

**清理旧记录**（`netinspect/cleanup.py`）：删除 `reports/` 下除最新一次 `<run_id>/` 与 `latest.html` / `latest_summary.json` 外的旧报告目录与杂项；`data/history.db` 仅保留最新 run 及其 `snapshots` 并 `VACUUM`；删除 `config/*.bak` 与项目下 `__pycache__`。图形界面“清理旧记录”按钮等价。

---

## 5. 支持的设备类型与示例资产清单

### 5.1 支持的设备类型（`os` 字段）

在 `config/inventory.yaml` 或图形界面“资产管理 → 类型（os）”中选择；`Device.from_dict` 与图形界面同时兼容常见别名（不区分大小写）：

| `os` 规范值 | 厂商 / 系统 | 兼容别名 | 说明 |
|---|---|---|---|
| `linux` | Linux 服务器 | `ubuntu` | Paramiko 系统查询命令 |
| `huawei_vrp` | 华为 VRP | `huawei`、`vrp` | `display` 命令（USG6315E / S5731S 等） |
| `h3c_comware` | 华三 H3C Comware | `h3c`、`hp_comware`、`comware` | `display` 命令（Comware 5 / 7） |
| `cisco_ios` | 思科 Cisco IOS / IOS-XE | `cisco`、`ios`、`cisco_xe` | `show` 命令（`terminal length 0`） |
| `ruijie_os` | 锐捷 RGOS | `ruijie`、`rgos` | `show` 命令（`terminal length 0`） |
| `sangfor` | 深信服（AF / AC 等） | `深信服` | 依次尝试 `show` 风格与常见 CLI，尽力解析 |

> 深信服各产品线的 SSH CLI 差异较大，采集器会按顺序尝试多个只读命令（如 `show version` / `show cpu` / `show memory` / `show interface brief` / `show ip interface brief` / `show running-config` 等）并兼容多种输出格式；若某型号部分命令不被支持，会在报告的“部分采集命令执行失败”中提示，其余已识别指标仍正常展示，可在 `reports/<run_id>/raw/<设备ID>/` 查看原始输出。

### 5.2 示例资产清单

示例清单位于 `config/inventory.yaml`，仅用于演示配置格式，所有地址均为 RFC 5737 文档网段，不可路由：

| 区域 | 设备 id | `os` | 示例地址 | 说明 |
|---|---|---|---|---|
| HQ | `hq-fw` | `huawei_vrp` | 192.0.2.1:22 | 华为 USG 防火墙示例 |
| HQ | `hq-switch` | `huawei_vrp` | 192.0.2.2:22 | 华为 S 系列交换机示例 |
| HQ | `hq-h3c-switch` | `h3c_comware` | 192.0.2.3:22 | 华三汇聚交换机示例 |
| HQ | `hq-cisco-switch` | `cisco_ios` | 192.0.2.4:22 | 思科接入交换机示例 |
| HQ | `hq-ruijie-switch` | `ruijie_os` | 192.0.2.5:22 | 锐捷接入交换机示例 |
| HQ | `hq-sangfor-fw` | `sangfor` | 192.0.2.6:22 | 深信服下一代防火墙示例 |
| HQ | `hq-app` | `linux` | 192.0.2.10:22 | Linux 应用服务器示例（含 Docker 检查） |
| HQ | `hq-monitor` | `linux` | 192.0.2.20:22 | Linux 监控服务器示例（Zabbix 数据库回退目标） |
| BRANCH | `branch-app` | `linux` | 198.51.100.10:22 | Linux 分支应用服务器示例 |

请通过图形界面“资产管理”或直接编辑 `config/inventory.yaml` 替换为实际纳管设备；Zabbix 白名单请同步调整，确保不包含生产核心区域。

---

## 6. 检查项说明

### Linux（Ubuntu / Rocky Linux / Debian / Kali 等）

- 系统：主机名、OS、内核、运行时长、启动时间、NTP 同步、是否有待重启更新
- CPU / 负载：CPU 使用率、iowait、核心数、1/5/15 分钟负载、每核负载
- 内存 / Swap：使用率、可用内存、Swap 使用率
- 磁盘：各挂载点容量使用率、inode 使用率
- 网络：网卡状态、IPv4/MAC、默认网关、路由表、DNS、监听端口
- SSH 配置：端口、PermitRootLogin、PasswordAuthentication、PermitEmptyPasswords 等
- 账号安全：额外 UID 0 账号、空密码账号、sudo 组、authorized_keys、24 小时 SSH 登录失败次数
- 时区：非 `Asia/Shanghai` 时给出提示（不影响 NTP 同步时的时间准确性，但日志时间戳会不一致）
- 服务：失败的 systemd 单元、`watch_services` 中关注的服务、Docker 容器状态（未安装/守护进程不可用会明确标注）
- 证书：可选的 `cert_endpoints`（`host:port`）证书到期检查

### 网络设备（华为 / 华三 / 思科 / 锐捷 / 深信服）

各厂商统一采集以下指标（只读命令，连接器仅允许 `display `、`show `、`screen-length `、`terminal length `、`terminal width ` 前缀）：

| 指标 | 华为 VRP | 华三 Comware | 思科 IOS | 锐捷 RGOS | 深信服 |
|---|---|---|---|---|---|
| 版本 / 运行时长 | `display version` | `display version` | `show version` | `show version` | `show version` 等（回退 `display version`） |
| CPU | `display cpu-usage` | `display cpu-usage` | `show processes cpu`（回退 `show cpu`） | `show cpu`（回退 `show processes cpu`） | `show cpu` / `show system resource` 等 |
| 内存 | `display memory-usage`（回退 `display memory`） | `display memory`（回退 `display memory-usage`） | `show processes memory` 等 | `show memory` 等 | `show memory` / `show system resource` 等 |
| 接口 | `display interface brief` | `display interface brief` | `show ip interface brief` | `show ip interface brief` | `show interface brief` / `show ip interface brief` / `show interface` 等 |
| 路由 | `display ip routing-table statistics` | `display ip routing-table statistics` | `show ip route summary` | `show ip route summary` / `show ip route` | `show ip route summary` 等 |
| NTP | `display ntp-service status` | `display ntp-service status` | `show ntp status` | `show ntp status` | `show ntp status` / `show ntp-service status` |
| 配置基线 | `display current-configuration` | `display current-configuration` | `show running-config` | `show running-config` | `show running-config` / `show configuration` 等 |

- 版本与运行时长：型号、系统/软件版本、补丁、uptime
- CPU / 内存利用率（超过阈值触发警告/严重告警，阈值按厂商前缀可单独调整）
- 接口：接口 UP / DOWN / 管理性关闭（admin down）状态、利用率与错包计数（不同厂商输出格式自动识别）
  - 在 `config/inventory.yaml` 对应设备的 `monitored_interfaces` 中填写关键接口名（如 `GigabitEthernet0/0/1`、`GE1/0/1`）后，接口 down / 管理性关闭 / 错包会触发告警；未填写时仅提示存在累计错包的 UP 接口
  - 思科/锐捷/深信服的 `show ip interface brief` 类摘要输出不含错包计数，因此不判定错包；接口状态仍会判定
- 路由：路由总数 / 活跃路由数（识别不到总数时跳过该规则；活跃路由为 0 告警）
- NTP：同步状态、stratum、参考时钟
- 基础配置：Telnet 是否开启、SSH 是否启用、NTP 服务器、日志服务器、SNMP、本地用户数量（各厂商配置语法分别解析）
- 配置基线：每次保存脱敏后的运行配置到 `data/history.db`，与上次对比；有变化时生成告警与脱敏 diff（已覆盖华为/华三/思科/锐捷/深信服的敏感行：密码、secret、SNMP community/user、key 等）
- 规则 ID 按厂商前缀区分：`huawei.*`、`h3c.*`、`cisco.*`、`ruijie.*`、`sangfor.*`（可在“忽略项”中按前缀通配忽略）

### 阈值调整

编辑 `config/thresholds.yaml` 可调整 CPU/内存/磁盘/inode/登录失败次数等阈值，无需改代码。网络设备阈值默认可在 `huawei` 段设置（各厂商共用），也可用 `h3c` / `cisco` / `ruijie` / `sangfor` 段按厂商单独覆盖。

---

## 7. 报告与数据位置

```
netinspect/
├── config/
│   ├── inventory.yaml        # 基础资产清单（示例模板；含注释、忽略项与安全约定）
│   ├── inventory.local.yaml  # 图形界面生成的新增/修改/软删除/忽略项/自建区域覆盖（运行时生成，已忽略）
│   ├── assets.example.csv    # 资产导入模板（UTF-8 BOM，含 password / session_file 列）
│   └── thresholds.yaml       # 阈值
├── data/
│   └── history.db            # SQLite：巡检历史、网络设备配置快照（运行时生成，已忽略）
└── reports/
    ├── latest.html           # 最近一次巡检报告（可直接浏览器打开）
    ├── latest_summary.json
    └── <巡检编号>/
        ├── report.html       # 中文 HTML 报告（页眉/页脚含版本 v0.3.4 与标语）
        ├── summary.json      # 完整结构化数据
        ├── findings.csv      # 异常清单（UTF-8 BOM，Excel 可直接打开）
        └── raw/<设备ID>/*.txt  # 原始命令输出（配置明文不入报告）
```

HTML 报告包含：整体状态与统计卡片（页眉显示工具版本与标语 `网络设备/服务器 · 只读巡检 —— by: K1nga7`）、异常汇总（可按严重级别筛选）、已忽略项（含忽略原因，不计入统计）、巡检对象状态表、各对象关键指标与明细表、配置变更 diff、Zabbix 监控汇总（SNMP / Agent 主机可用性、当前问题、关键指标）。

---

## 8. 项目结构

```
netinspect/
├── netinspect/
│   ├── __init__.py           # 版本 0.3.4 / APP_NAME / TAGLINE
│   ├── cli.py                # CLI 入口（run/list/check/history/diff/cleanup/gui）
│   ├── gui.py                # 图形界面主窗口（巡检/动态区域/区域管理/清理/历史）
│   ├── gui_tabs.py           # 资产管理页、忽略项管理页、区域管理对话框
│   ├── gui_forms.py          # 资产（密码+会话文件）、忽略项编辑对话框
│   ├── overlay.py            # inventory.local.yaml 覆盖层、区域增删、资产导入
│   ├── credstore.py          # 本地密码加密存储（DPAPI / Fernet）
│   ├── sessions.py           # Xshell 7 / MobaXterm / SecureCRT 会话读取
│   ├── scrt.py               # SecureCRT Password V2 解密
│   ├── secrets.py            # 凭据优先级解析与来源描述
│   ├── cleanup.py            # 清理旧报告 / 旧历史 / 缓存 / .bak
│   ├── paths.py              # 源码与 PyInstaller 冻结环境路径解析
│   ├── config.py             # 清单与阈值加载（叠加本地覆盖与区域合并）
│   ├── vendors.py            # 多厂商 OS 类型/别名、Netmiko 驱动、只读命令与规则前缀
│   ├── connectors.py         # Paramiko（Linux）与 Netmiko（多厂商网络设备）连接器、只读命令白名单
│   ├── collectors/linux.py   # Linux 采集与解析
│   ├── collectors/huawei.py  # 华为 VRP 采集与解析（兼容华三 Comware 输出）
│   ├── collectors/network.py # 华三/思科/锐捷/深信服采集、通用解析与命令回退
│   ├── rules.py              # 规则判定（生成中文 Finding）
│   ├── zabbix.py             # Zabbix 只读采集（API 或 SSH 只读数据库查询）
│   ├── history.py            # SQLite 历史与配置 diff/脱敏
│   ├── runner.py             # 并发调度、忽略项过滤与流程编排
│   ├── report.py             # HTML/JSON/CSV 报告
│   └── templates/report.html.j2
├── run_gui.pyw               # 无控制台窗口启动图形界面
├── build_exe.py              # PyInstaller 目录版打包脚本（同时生成便携 zip）
├── build_exe.bat             # 双击仅打包目录版与便携 zip
├── build_msi.py              # 使用 msilib 将目录版封装为 MSI 安装包
├── build_all.bat             # 双击依次生成 x64/x86 目录版、zip 与 msi
├── 一键巡检.bat              # 双击巡检全部启用设备并打开报告
├── 启动巡检工具.bat          # 双击启动图形界面（源码运行）
├── tests/test_netinspect.py  # 离线单测
├── config/                   # 示例清单、示例导入模板、阈值
├── .env.example              # 可选的环境变量凭据覆盖模板
└── pyproject.toml            # 版本 0.3.4
```

### 离线测试

```powershell
python -m unittest discover -s tests -v
```

当前 33 项单测全部通过，覆盖：Linux / 华为解析与规则、多厂商（华三 / 思科 / 锐捷 / 深信服）OS 归一化与解析规则、只读命令白名单、思科配置基线清理与脱敏、命令回退采集、Zabbix 白名单 SQL、配置 diff 脱敏、报告渲染（含版本/标语/通用文案）、覆盖层与忽略项通配、凭据优先级（环境变量 > 加密存储 > 会话文件 > 交互）、DPAPI/Fernet 加密往返、Xshell 参考向量与 `.xsh` 构造样例、MobaXterm `.ini` 会话/主密码样例、自建区域增删与清单合并、资产模板 BOM 与导入加密（含 GBK/旧列）、清理旧记录仅保留最新、品牌文案与示例清单通用性检查。

---

## 9. 打包为 Windows 发布包（便携目录 / zip / MSI）

> 最终用户只需要下载 Releases 中的 `*-portable.zip` 或 `*.msi` 即可使用，**不需要安装 Python 或 `requirements.txt`**。下文仅面向需要自行构建发布包的开发者。

### 9.0 为什么使用目录版而不是单文件 exe

PyInstaller `--onefile` 单文件每次启动都要把整个 Python 运行时、DLL、Crypto/OpenSSL、Tcl/Tk 解压到 `%TEMP%\_MEIxxxx`，再被系统安全软件逐文件扫描，实测启动需要 20~35 秒。现在改用 **`--onedir` 目录版**：

- 便携版：解压 zip 后目录内为 `网络巡检工具.exe` + `_internal/`，无需每次解压
- 安装版：MSI 直接把目录版安装到本机
- 裁剪了 GUI 不使用的 Tcl/Tk 时区库与多语言消息文件（约 750 个文件），目录内文件数约 300~350 个
- 实测后续启动约 **0.3~0.5 秒**（首次启动若安全软件正在扫描新文件可能稍慢）

### 9.1 生成目录版与便携 zip（x64 / x86）

```powershell
python -m pip install pyinstaller
python build_exe.py
# 或双击 build_exe.bat
```

PyInstaller 不支持交叉编译，产物架构取决于运行脚本的 Python 解释器：

- 使用 **64 位 Python 3.12**（已安装 `pyproject.toml` 依赖与 `pyinstaller`）→ `dist/netinspect-0.3.4-windows-x64/`、`dist/netinspect-0.3.4-windows-x64-portable.zip`
- 使用 **32 位 Python 3.12**（已安装同样依赖与 `pyinstaller`）→ `dist/netinspect-0.3.4-windows-x86/`、`dist/netinspect-0.3.4-windows-x86-portable.zip`
- 默认输出名由版本号与 Python 架构自动决定；`build_exe.py` 仅清理 `build/` 与 `*.spec`，不会删除 `dist/` 中另一架构的产物
- 可选参数：`--skip-zip` 只生成目录；`--clean-only` 仅清理 `build/` 与 `*.spec`

目录版为 PyInstaller `--onedir --windowed --contents-directory _internal`、无控制台窗口：

- 可执行文件统一命名为 `网络巡检工具.exe`，同目录 `_internal/` 为运行时文件（可执行文件与 `_internal` 必须放在一起，不能单独复制 exe）
- 仅打包运行所需资源：`netinspect/templates`、`config` 下的默认清单（`inventory.yaml`、`thresholds.yaml`、`assets.example.csv`）与 `.env.example`；**不包含** `.env`、`config/inventory.local.yaml`、`*.bak`、`data/`、`reports/` 或任何凭据
- 程序按 `paths.app_root()` 解析运行目录（`sys.executable` 所在目录）：首次运行会在 exe 同目录生成 `config/` 默认清单与 `.env.example`，巡检时自动创建 `reports/`、`data/`
- 已加入 `Crypto` 子模块收集（Xshell/MobaXterm/SecureCRT 解密依赖），`cryptography.fernet` 为可选回退依赖

### 9.2 生成 MSI 安装包（x64 / x86）

```powershell
python build_msi.py --dir dist/netinspect-0.3.4-windows-x64
python build_msi.py --dir dist/netinspect-0.3.4-windows-x86
# 或双击 build_all.bat（自动调用 64 位与 32 位 Python 依次生成两套目录版/zip + msi）
```

产物：`dist/netinspect-0.3.4-windows-x64.msi`、`dist/netinspect-0.3.4-windows-x86.msi`。

- 使用 Python 3.12 标准库 `msilib` 直接构建，不需要 WiX、不需要管理员权限（Python 3.13 起移除 `msilib`，请在 Python 3.12 下打包）
- `build_msi.py` 读取目录中 exe 的 PE 头自动识别 32/64 位，分别设置 MSI 摘要模板（`Intel` / `x64`）、组件属性、独立 `ProductCode` / `UpgradeCode` 与安装目录
- MSI 安装的是完整目录版（`网络巡检工具.exe` + `_internal/` 全部文件），不是单文件自解压版，因此安装后启动速度同样很快
- **当前用户安装**（`MSIINSTALLPERUSER=1`）：
  - x64 安装到 `%LOCALAPPDATA%\Programs\网络巡检工具\网络巡检工具.exe`，快捷方式名 `网络巡检工具`
  - x86 安装到 `%LOCALAPPDATA%\Programs\网络巡检工具 (x86)\网络巡检工具.exe`，快捷方式名 `网络巡检工具 (32 位)`，可与 x64 版并存
- 自动创建开始菜单与桌面快捷方式；可在“设置 → 应用”或 `msiexec /x` 中卸载
- 安装包不含源码、配置、报告或凭据；首次启动后在安装目录生成默认示例配置
- 支持静默安装：`msiexec /i dist/netinspect-0.3.4-windows-x64.msi /qn`，卸载：`msiexec /x dist/netinspect-0.3.4-windows-x64.msi /qn`

### 9.3 发布校验

```powershell
Get-FileHash dist\*.zip, dist\*.msi -Algorithm SHA256
```

四个发布文件（x64/x86 的 portable zip 与 msi）与 `SHA256SUMS.txt` 一并上传到 GitHub Releases；`dist/`、`build/`、`*.spec`、`*.exe`、`*.msi`、`*.zip` 默认不纳入 Git 源码仓库。

---

## 10. 注意事项与后续可调项

- 华为 / 华三 / 思科 / 锐捷 / 深信服的命令输出格式会随型号、系统版本与产品线差异略有不同（尤其是深信服各产品线 CLI）；首次对真实设备执行后，可查看 `reports/<run_id>/raw/` 原始输出确认解析是否完整，解析器会尽量兼容多版本格式，识别不到的可选指标保持为空而不误报
- 首次巡检会为网络设备建立配置基线（无 diff 告警）；之后每次巡检自动比较。防火墙配置输出首行附带的采集时间戳会被归一化忽略，不会误报配置变更
- 网络设备的 `monitored_interfaces` 初始为空（避免把未使用的 down 端口全部报成严重异常）；首次采集后可根据实际业务接口填写
- Zabbix Token 建议设置有效期并定期轮换；API 模式只调用只读接口，数据库回退模式只执行 `SELECT` 查询
- 忽略项可在图形界面“忽略项”页或 `config/inventory.yaml` 中随时增删；确认正常的情况（如管理员在用 UID 0 账号、仅密码认证）可通过 `suppressions` 忽略
- 图形界面中的资产/忽略项/区域修改保存在 `config/inventory.local.yaml`；删除该文件即可恢复为只使用基础清单 `config/inventory.yaml` 的状态
- 会话文件适配说明：Xshell 7 与 MobaXterm 基于公开格式实现了 `.xsh`/`.xts`、`MobaXterm.ini` 与注册表解析及解密，但在无真实会话文件的环境中仅通过离线自构造样例验证。若真实文件解密失败，工具会提示原因并回退到加密密码/交互输入
- 仓库默认不包含 `.env`、`inventory.local.yaml`、`reports/`、`data/`；如曾在本机运行过，上传前请确认这些路径未被提交（已在 `.gitignore` 中忽略）
