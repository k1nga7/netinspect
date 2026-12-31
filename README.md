# NetInspect（netinspect）— 网络设备 / 服务器自动化巡检工具 (v0.3.9)

> 网络设备/服务器 · 只读巡检 —— by: K1nga7


NetInspect 是一款面向多区域网络的只读巡检工具，提供命令行、桌面图形界面与一键巡检脚本（包名、命令行命令与环境变量前缀仍保持 `netinspect` / `NETINSPECT_*`）：

- **网络设备（多厂商）**：华为 VRP（USG 防火墙 / S 系列交换机等）、华三 H3C Comware、思科 Cisco IOS / IOS-XE、锐捷 RGOS、深信服（AF / AC 等）、**绿盟 NSFOCUS、安恒 DBAPPSecurity、山石 Hillstone、天融信 Topsec、启明星辰 Venustech、迪普 DPtech**；SSH 只读 `display` / `show` 命令，自动识别型号、CPU/内存、接口、路由、NTP 与基础安全配置
- **服务器**：Linux（Ubuntu / Rocky Linux / Debian / Kali 等，SSH 只读系统查询命令）
- **资产档案 / 硬件清单（只读）**：Linux 采集厂商/型号/SN/UUID/BIOS/主板/机箱、物理机或虚拟机识别、CPU 型号与拓扑、内存条（DIMM 槽位/容量/类型/频率/PN/SN）、物理磁盘/块设备、RAID 控制器/逻辑盘/物理盘槽位（storcli/perccli、ssacli、MegaCli、arcconf、mdadm）、网卡（PCI 型号/驱动/固件/速率/虚拟网卡）、GPU（nvidia-smi + lspci）、BMC/带外地址（ipmitool/racadm）；网络设备采集部件/S/N（华为/华三 `display device manuinfo`、思科 `show inventory` 等）；支持手工填写 SN、资产标签、带外地址
- **监控汇总**：Zabbix、Prometheus、Grafana、Nagios、Nightingale（夜莺）、WGCLOUD 只读汇总。Zabbix 配置了 `ZABBIX_TOKEN`（或本地加密 Token）时走只读 API，未配置时可通过指定服务器 SSH 只读查询 Zabbix 本机数据库（仅 `SELECT`，按网段白名单与名称关键字过滤）；其他监控工具通过只读 HTTP API 拉取主机/告警摘要
- **凭据**：支持环境变量 / `.env`、**本地加密存储的密码**（新增/编辑资产直接填写，导入模板可直接填 `password` 列）、以及终端会话文件（**Xshell（支持 7 及以上版本）`.xsh`/`.xts`**、**MobaXterm `MobaXterm.ini`**、**SecureCRT `.ini`**）。不要求填写 `.env`
- **多区域**：区域来自资产清单（示例为 `HQ`、`BRANCH`），可在图形界面“资产管理 → 管理区域…”中**自建区域**（字母、数字、汉字、`-`、`_`，最长 16 位），资产可分配到自建区域
- **图形界面**：巡检、连通性检查、配置差异、历史记录、清理旧记录、资产管理（新增/编辑/批量删除/启停/一键读取会话/导入 CSV 或 YAML）、监控汇总配置、忽略项管理、自动打开报告，以及**关于页**（软件信息、作者 k1nga7、GitHub 图标与链接、在线检查更新 + 帮助/说明）
- **报告**：中文单文件 HTML + JSON + CSV，自动保存历史记录与网络设备配置基线，配置变更自动 diff（敏感行脱敏）；已确认忽略的项单列“已忽略项”，不计入异常统计

> 安全约定：**严禁将 IDC 生产设备纳入巡检**。资产清单与 Zabbix 白名单应排除生产核心区域；所有设备侧命令均为只读 `display` / `show` 或系统查询命令（连接器内置只读命令前缀白名单，拒绝 `configure` / `system-view` / `reboot` 等配置类命令）；密码仅以加密形式保存在本机配置，不写入报告、日志或历史库。

---

## 1. 运行环境

### 1.1 直接使用发布包（推荐，无需 Python）

从 GitHub Releases 下载（64 位 Windows 10/11 推荐 x64，32 位 Windows 选 x86），**无需安装 Python、pip 或 `requirements.txt`**：

- Python 解释器（Python 3.12）、依赖库（`paramiko`、`netmiko`、`PyYAML`、`Jinja2`、`requests`、`pycryptodome`、`cryptography` 等）以及 Tcl/Tk 图形库均已打包进程序目录（`NetInspect 0.3.9.exe` + `_internal/`）
- Windows 10/11 自带所需的系统运行库组件；32 位程序可在 64 位 Windows 上通过 WOW64 运行，但 64 位系统推荐使用 x64 版本
- 首次运行会在程序同目录生成默认示例配置（`config/inventory.yaml`、`config/thresholds.yaml`、`config/assets.example.csv`，以及同目录的 `.env.example`），不会覆盖已有配置
- **启动速度（自 v0.3.3 起优化）**：改为目录版（便携 zip / MSI 安装目录），不再使用每次启动都解压到临时目录的 PyInstaller 单文件模式。常规启动约 **0.3~0.8 秒**（旧单文件版实测约 30 秒）；刚解压/安装后首次启动如果系统安全软件正在后台扫描新文件，可能稍慢，之后即恢复快速启动

| 发布文件 | 架构 | 说明 |
|---|---|---|
| `NetInspect-0.3.9-windows-x64-portable.zip` | x64 | 免安装便携版：解压到任意目录后运行 `NetInspect 0.3.9.exe`（需保留同目录 `_internal` 文件夹） |
| `NetInspect-0.3.9-windows-x64.msi` | x64 | 当前用户安装包（无需管理员权限，创建 `NetInspect 0.3.9` 开始菜单/桌面快捷方式，启动最快） |
| `NetInspect-0.3.9-windows-x86-portable.zip` | x86 | 32 位免安装便携版 |
| `NetInspect-0.3.9-windows-x86.msi` | x86 | 32 位当前用户安装包（可与 x64 版并存） |
| `SHA256SUMS.txt` | - | 以上文件的 SHA-256 校验值 |

### 1.2 源码运行 / 二次开发

- Python 3.10+（源码运行；开发与打包环境使用 64 位 Python 3.12，生成 32 位发布包需要 32 位 Python 3.12；打包 MSI 依赖的标准库 `msilib` 在 Python 3.13+ 已移除）
- 依赖：`paramiko`、`netmiko`、`PyYAML`、`Jinja2`、`requests`、`pycryptodome`（Windows 下加密优先使用系统 DPAPI，无需额外依赖；非 Windows 回退 Fernet，需 `cryptography`）
- 安装依赖并以可编辑模式安装（可选，安装后可使用 `netinspect` 命令）：

```powershell
python -m pip install -e .
```

- 打包为 `.exe` 需要 `pyinstaller`，生成 MSI 使用 Python 3.12 标准库 `msilib`（见第 9 节），无需 WiX 或管理员权限

```powershell
python -m netinspect --version
```

---

## 2. 快速开始

### 2.1 方式 A：桌面图形界面（推荐）

- 已安装 MSI 时：从开始菜单或桌面快捷方式启动 **「NetInspect 0.3.9」**（32 位为「NetInspect 0.3.9 (32 位)」）
- 源码运行时：双击项目目录下的 `启动巡检工具.bat`，或执行 `python -m netinspect gui`

界面包含五个标签页：

| 标签页 | 功能 |
|---|---|
| **巡检** | 动态展示所有可用巡检区域及各自启用台数；勾选区域（默认勾选第一个区域，其余默认不勾选）后点击“开始巡检”，并发采集所选区域启用资产并生成报告。**没有任何区域定义时不显示复选框，直接显示“共计 N 台主机”，并巡检全部启用主机**。还提供：**包含监控汇总** 开关、完成后自动打开报告、连通性检查（并发 TCP + 凭据来源）、配置差异、打开最新报告、**资产信息**（查看最近一次巡检的资产档案/CPU/内存条/RAID/磁盘/网卡/GPU/带外地址，支持筛选、明细查看、打开硬件清单 CSV）、打开报告目录、历史记录、**清理旧记录**。首页不放置管理区域与监控配置入口（分别在“资产管理”与“监控汇总”页），保持简洁 |
| **资产管理** | 工具栏顺序：新增资产、编辑选中、**一键读取会话…**（勾选 Xshell / MobaXterm / SecureCRT 后自动读取并导入；SecureCRT 从 `[SSH2] Port` 读取真实端口，按会话名称/路径关键字自动识别防火墙/交换机/路由器及厂商，服务器沿用默认类型；会话文件本身不保存厂商/操作系统，识别结果可在导入后编辑）、导入资产（CSV/YAML）、**批量删除**（按住 Ctrl / Shift 多选）、恢复删除、管理区域…、启用 / 停用、刷新；勾选“显示已删除资产”可恢复基础资产；双击行可编辑 |
| **监控汇总** | 独立配置页，按子标签配置常用监控工具的只读对接：**Zabbix、Prometheus、Grafana、Nagios、Nightingale（夜莺）、WGCLOUD**；支持 Token / 用户名密码（本机加密保存）、TLS 校验开关、超时与状态接口路径；底部提供“测试当前子页”（后台线程，不阻塞界面）与“保存全部设置”（写入本地覆盖清单） |
| **忽略项** | 新增/编辑/删除忽略规则（对象、规则 ID、详情匹配、原因）；命中项不计入异常统计，报告中列在“已忽略项” |

**管理巡检区域对话框**：列出当前区域及各自资产台数，可输入区域代码新增，选中后删除空区域（区域下仍有资产时阻止删除并提示）。窗口支持自由拉伸，底部“删除选中区域 / 关闭”按钮与提示信息始终完整可见，支持回车快速添加。

**新增/编辑资产对话框**：直接填写设备信息、**密码**（掩码输入，留空表示保持已保存密码不变）与**会话文件**（可选，可点击“浏览…”选择 `.ini` / `.xsh` / `.xts` / `.mxtsessions`）。已保存的密码仅显示“已加密保存密码”提示，不会明文回显。

图形界面中的资产、区域、忽略项与监控设置修改写入 `config/inventory.local.yaml`（自动 `.bak` 备份、原子写入），**不会修改带注释的基础清单** `config/inventory.yaml`。加载时自动叠加：`devices` 按 `id` 覆盖或新增，`deleted_devices` 为软删除，`regions` / `region_removals` 维护自建区域，`suppressions` 追加、`suppression_removals` 移除基础忽略项，`zabbix` / `monitoring` 覆盖监控汇总配置。

> 区域删除规则：区域下仍有资产（含停用）时阻止删除并提示先把资产迁移到其他区域；已无资产的区域删除后写入 `region_removals`，不再出现。若设备位于某区域，该区域始终可选，避免设备失联。

### 2.2 方式 B：一键巡检脚本

- **`一键巡检.bat`**：巡检全部启用设备（`python -m netinspect run --open`），完成后用默认浏览器打开最新报告，窗口保留结果提示。如只需巡检部分区域，可改用命令行 `--region`。
- 跨网段/远程区域资产需要本机先建立可用的网络连接（VPN、专线等），工具不管理也不提示具体连接配置；未连通时会按“不可达/超时”记录，不影响其他区域巡检。

### 2.3 资产清单与导入（CSV / YAML）

仓库内置的 `config/inventory.yaml` 为**通用示例模板**：区域 `HQ` / `BRANCH`，设备地址全部使用 RFC 5737 文档示例网段（`192.0.2.0/24`、`198.51.100.0/24`），用户名 `netadmin`，未配置任何真实凭据。请按实际环境修改，或直接在图形界面“资产管理”中维护。

导入模板：`config/assets.example.csv`（**UTF-8 BOM**，Excel 直接打开中文不乱码），列如下：

```
id,name,region,os,role,model,host,port,username,password,session_file,zabbix_host,tags,enabled,check_docker,asset_tag,serial,oob_address,collect_hardware
```

- `password`：可直接填写明文密码，**导入时立即加密**并保存为 `password_enc`，导入结果与写盘内容均不含明文；同一资产已有加密密码时，模板留空不会覆盖已有密码
- `session_file`：可选，会话文件路径或 SecureCRT 相对路径；兼容旧列 `scrt_session`
- `tags`：逗号或分号分隔（如 `hq;linux`）
- 兼容 GBK/GB18030 编码的旧版 Excel CSV、旧列名（`password_env`、`scrt_session`）与 `*.yaml/*.yml` 设备列表
- 导入后新增/覆盖的设备写入覆盖层（`inventory.local.yaml`）
- 可选手工资产字段（CSV 中文列名同义支持，界面“编辑资产”中也可填写）：
  - `serial` / `序列号` / `SN`：手工序列号；留空时显示自动采集值，填写后覆盖自动采集值
  - `asset_tag` / `资产标签`：资产标签/资产编号
  - `oob_address` / `带外地址`：BMC/iDRAC/iLO/IPMI 带外管理地址
  - `collect_hardware` / `采集硬件`：`false` 可对单台设备关闭硬件清单采集（默认 `true`）
- 全局设置 `settings.hardware_inventory: true` 控制是否采集硬件清单（默认开启），`settings.hardware_timeout: 30` 为单条硬件命令超时（秒）；采集命令均为只读，可选命令因非 root、未安装厂商工具或虚拟机环境不可用时仅在报告“资产采集说明”中提示，不影响主巡检结果和异常统计

### 2.5 资产档案与硬件清单

巡检报告每个对象新增“资产档案 / CPU 硬件 / 内存硬件”卡片，以及“物理磁盘 / 块设备”“RAID / 存储控制器”“RAID 逻辑盘 / 软件阵列”“RAID 物理盘 / 槽位”“网卡清单（硬件）”“GPU 卡”“内存条（DIMM）”“硬件清单 / 板卡模块”等明细表，同时输出 `hardware.csv` 汇总表（JSON 保存在 `summary.json` 的 `metrics.hardware` 中）。

- **权限说明**：基础 DMI/sysfs、CPU、块设备、PCI、网卡、`lspci` 等免 root；`dmidecode`（内存条/主板/BIOS 详细信息）、大部分 RAID 厂商工具与 `ipmitool lan print` 通常需要 root 或免密 sudo。程序会在非 root 时先尝试直接执行，若失败则记录说明并保留可采集项。
- **虚拟机**：自动识别物理机/虚拟机/容器与虚拟化平台（VMware、KVM/QEMU、Hyper-V、Xen、VirtualBox 等）；虚拟机中物理内存条/RAID/BMC 不适用或为虚拟设备，报告会标注说明，仍可采集虚拟磁盘、CPU 拓扑、vCPU、虚拟网卡与直通 GPU。
- **GPU**：`nvidia-smi` 可用时采集型号、显存、序列号、UUID、驱动/VBIOS、温度、利用率、功耗；其他显卡仅通过 `lspci` 采集 PCI 型号与驱动。
- **手工补录**：带外地址、SN、资产标签可在“资产管理 → 编辑选中”或资产清单中填写；手工值优先于自动采集值，并在报告中显示来源（`DMI` / `设备命令` / `手工登记` / `IPMI/ipmitool` 等）。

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
   - **Xshell（支持 7 及以上版本）** `.xsh` / `.xts`：按会话文件 Version 选择密钥派生（<5.1 固定 MD5 密钥；5.1–5.2 SHA256(SID)；>5.2 SHA256(UserName+SID) 或主密码）；`.xts` 内 `UN`/`SI` 字段单独解密；带完整性校验，解密失败会给出明确原因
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

### 3.3 监控汇总（Zabbix / Prometheus / Grafana / Nagios / Nightingale / WGCLOUD）

#### 3.3.1 Zabbix 只读数据（Token 可选，可在图形界面配置）

**在哪里添加 Zabbix 服务器 / 监控主机：**

1. **添加 Zabbix 服务器资产**：在“资产管理”中新增（或编辑）承载 Zabbix Server 的主机，填写 IP、SSH 端口、用户名及密码/会话文件（例如示例中的 `hq-monitor`）。该资产用于“SSH 只读查询 Zabbix 数据库”方式；如果只使用 API Token 方式，可不配置它的 SSH 凭据。
2. **配置 Zabbix 接入**：进入独立的 **“监控汇总”** 标签页 → **Zabbix** 子页，设置：
   - 是否启用 Zabbix 监控汇总；
   - Zabbix 地址：**可直接填写 Zabbix 管理页面地址**（如 `http://192.0.2.50/` 或 `http://host/zabbix/`），保存后的“测试当前子页”和实际巡检会自动尝试 `同路径/api_jsonrpc.php`、`/zabbix/api_jsonrpc.php`、`/api_jsonrpc.php` 并识别可用的 JSON-RPC 接口；也可直接填写完整的 `.../api_jsonrpc.php` 地址（`api_jsonrpc.php` 是 POST JSON-RPC 接口，浏览器直接打开可能显示空白或 404，属正常现象）；
   - API Token（可选，掩码输入，仅以本机加密形式保存为 `zabbix.token_enc`；`Token 环境变量名` 对应环境变量 / `.env` 优先）；
   - 或勾选“未配置 Token 时经 Zabbix 服务器 SSH 只读查询本机数据库（仅 SELECT）”，并选择上一步添加的“Zabbix 服务器资产”；
   - **扫描范围（内网网段）** `include_networks`、排除主机名关键字 `exclude_name_keywords`、每主机指标上限与超时时间。**注意**：本工具只读取“接口 IP 命中扫描范围”的 Zabbix 主机；Zabbix 中其它内网网段若未加入扫描范围，在报告中会表现为未读取。未配置时默认使用常用内网网段 `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8`（当前仅支持 IPv4 网段）；GUI 中提供“填入常用内网网段”按钮，若配置只有一个网段会给出显著提示（不静默改动白名单）；按需增删网段并用排除关键字过滤 `IDC` 等非纳管主机。
   - **数据库类型** `db_type`：默认 `auto` 自动识别 Zabbix 服务器上的 `mysql/mariadb` 或 `psql` 客户端（优先 MySQL，失败再尝试 PostgreSQL）；也可手动选择 `MySQL / MariaDB` 或 `PostgreSQL / TimescaleDB`。SSH 只读数据库方式支持 MySQL 5.5+/5.7/8.x、Percona、MariaDB 10.x/11.x 与 PostgreSQL/TimescaleDB；Oracle/SQLite 等其它数据库请使用 Zabbix API Token 只读方式。
   保存后写入 `config/inventory.local.yaml` 的 `zabbix` 覆盖段，不修改基础清单，下次巡检生效；“监控汇总”页顶部会显示当前已启用的监控工具列表。
3. **被监控主机**：由 Zabbix 平台自身维护（本工具不会向 Zabbix 添加或修改主机），巡检时按扫描范围与排除关键字**只读**拉取主机、当前问题与关键指标。在“资产管理”编辑资产时可填写 **“Zabbix 主机名（zabbix_host）”** 把 Zabbix 主机与 SSH 巡检对象关联；未关联的 Zabbix 主机仍会显示在报告“Zabbix 监控汇总”中，并标注“未纳入 SSH 巡检（仅 Zabbix 监控）”。

**如何读取数据：**

- **Token（API）方式**：环境变量 / `.env` 的 `ZABBIX_TOKEN`（或自定义 `token_env`）或“监控汇总 → Zabbix”中填写的加密 Token 优先；工具只调用 `host.get` / `problem.get` / `item.get` 只读接口。
- **SSH 只读数据库方式**：未配置 Token 时，当 `zabbix.enabled: true` 且 `zabbix.ssh_db_fallback: true`，使用 `zabbix.ssh_device_id` 对应资产的 SSH 凭据登录 Zabbix 服务器，仅执行 `SELECT` 只读查询 Zabbix 数据库（数据库连接信息取自 `zabbix.db_conf` 的 DBHost/DBPort/DBName/DBUser/DBPassword，密码仅通过 `MYSQL_PWD` / `PGPASSWORD` 环境变量传递），并在 SQL 层按 `include_networks` 扫描范围与 `exclude_name_keywords` 关键字过滤，不读取范围外主机。关键监控项匹配使用 `LOWER(...) LIKE '%关键字%'`（不依赖 REGEXP 引擎/大小写排序规则，MySQL/MariaDB 各版本行为一致，避免 `h3cCPUHealthStatus`、`TempSensorReading` 等驼峰 key 被漏读），不使用 `JSON_OBJECT`（MySQL/MariaDB 路径输出 TSV，PostgreSQL 路径输出 `json_build_object`），不再使用全局 `LIMIT 800` 截断（每台范围内主机的关键指标都会读取，再按“每主机最多指标条目”截取并按读数/利用率/健康状态优先排序）；报告的扫描范围说明会显示当前生效的网段与排除关键字。
- 首页“包含监控汇总”复选框控制本次巡检是否读取所有监控汇总（Zabbix 及其他监控工具；取消勾选或命令行 `--no-zabbix` 即全部跳过）；示例清单默认 `zabbix.enabled: false`。未启用时报告中会标记为已跳过，读取失败时会记录失败原因，不影响 SSH 巡检本身。

#### 3.3.2 其他常用监控工具（“监控汇总”标签页 → 对应子页，只读 HTTP API）

| 工具 | 默认读取接口 / 说明 | 认证与可配置项 |
|---|---|---|
| **Prometheus** | `GET /api/v1/targets`（抓取目标数与异常目标）、`GET /api/v1/alerts`（firing 告警） | Bearer Token（环境变量 `PROMETHEUS_TOKEN` 或本地加密）、Basic 认证、TLS 校验、超时 |
| **Grafana** | `GET /api/health`、`GET /api/search?type=dash-db`（Dashboard 数）、`/api/alertmanager/grafana/api/v2/alerts`（回退 `/api/alerts`） | Bearer Token（`GRAFANA_TOKEN` 或本地加密）、TLS 校验、超时 |
| **Nagios** | Nagios Core 状态 JSON CGI（默认 `/cgi-bin/statusjson.cgi?query=servicelist&formatoptions=json`），兼容数组与 Nagios 实际的 `{id: {...}}` 字典结构（`servicelist`/`hostlist`），统计服务/主机数与 WARNING/CRITICAL/UNKNOWN | Basic 认证（用户名+密码，本地加密）、状态接口路径、TLS 校验、超时 |
| **Nightingale（夜莺）** | 默认 `GET /api/n9e/self/status`（可按版本调整状态接口路径），自动识别返回 JSON 中的主机/告警列表（主机列表即使没有状态字段也会统计对象数） | Bearer Token 与 `X-User-Token` 同时发送（`NIGHTINGALE_TOKEN` 或本地加密，兼容不同版本）、Basic 认证、状态接口路径、TLS 校验、超时 |
| **WGCLOUD** | 默认 `GET /api/host/list`（可按版本调整“状态接口路径”；留空时使用默认路径并回退探测服务地址），自动识别主机/告警列表 | Token/API Key（`WGCLOUD_TOKEN` 或本地加密）、Basic 认证、状态接口路径、TLS 校验、超时 |

- **地址自动识别**：各工具子页的“服务地址”均可填写管理页面地址（如 Prometheus 的 `/graph`、Grafana 的 `/login` 或 `/d/xxx`、Nagios 的 `/nagios/` 页面）；点击底部 **“测试当前子页”** 或巡检时会自动去除页面路径并尝试常见 API 路径。测试成功后，Zabbix 会回填识别到的 `api_jsonrpc.php` 地址，Prometheus / Grafana 会回填识别到的服务根地址（界面修改需点击“保存全部设置”后生效）；Nagios / Nightingale / WGCLOUD 会在测试结果中显示实际读取地址。
- 以上工具的配置保存在 `config/inventory.local.yaml` 的 `monitoring` 段（Token/密码仅保存 `token_enc` / `password_enc` 密文），也可在基础清单 `inventory.yaml` 中预置 `monitoring:` 段。
- 每个工具读取失败不会影响其他工具与 SSH 巡检；结果在报告“监控汇总（Prometheus / Grafana / Nagios / Nightingale / WGCLOUD）”章节中列出（工具、状态、对象数、问题数、告警明细）。Nightingale / WGCLOUD 不同版本 API 路径可能不同，可在对应子页调整“状态接口路径”；若返回内容不是标准列表结构，会标注“接口可访问，但未识别到标准主机/告警列表”。

---

## 4. 使用方法（命令行）

在项目目录下执行（或任意位置使用已安装的 `netinspect`）：

```powershell
# 查看资产清单、区域与凭据来源
netinspect list

# 预检：清单格式、凭据、TCP 连通性、Zabbix 接入方式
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

# 跳过监控汇总（Zabbix 及 Prometheus / Grafana / Nagios / Nightingale / WGCLOUD）/ 跳过历史库 / 指定并发数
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

**清理旧记录**（`netinspect/cleanup.py`）：删除 `reports/` 下除最新一次 `<run_id>/` 与 `latest.html` / `latest_summary.json` / `latest_hardware.csv` 外的旧报告目录与杂项；`data/history.db` 仅保留最新 run 及其 `snapshots` 并 `VACUUM`；删除 `config/*.bak` 与项目下 `__pycache__`。图形界面“清理旧记录”按钮等价。

---

## 5. 支持的设备类型与示例资产清单

### 5.1 支持的设备类型（`os` 字段）

在 `config/inventory.yaml` 或图形界面“资产管理 → 类型（os）”中选择；`Device.from_dict` 与图形界面同时兼容常见别名（不区分大小写）：

| `os` 规范值 | 厂商 / 系统 | 兼容别名 | 说明 |
|---|---|---|---|
| `linux` | Linux 服务器 | `ubuntu`、`linux_server` | Paramiko 系统查询命令 |
| `huawei_vrp` | 华为 VRP | `huawei`、`vrp` | `display` 命令（USG6315E / S5731S 等） |
| `h3c_comware` | 华三 H3C Comware | `h3c`、`hp_comware`、`comware`、`华三` | `display` 命令（Comware 5 / 7） |
| `cisco_ios` | 思科 Cisco IOS / IOS-XE | `cisco`、`ios`、`cisco_xe`、`cisco_iosxe`、`思科` | `show` 命令（`terminal length 0`） |
| `ruijie_os` | 锐捷 RGOS | `ruijie`、`rgos`、`锐捷` | `show` 命令（`terminal length 0`） |
| `sangfor` | 深信服（AF / AC 等） | `深信服` | 依次尝试 `show` 风格与常见 CLI，尽力解析 |
| `nsfocus` | 绿盟 NSFOCUS | `nsfocus_os`、`nsfocus_security`、`绿盟`、`绿盟科技` | `show` 命令多命令回退，兼容 `display` 风格 |
| `dbappsecurity` | 安恒 DBAPPSecurity | `dbapp`、`dba`、`安恒`、`安恒信息` | `show` 命令多命令回退，兼容 `display` 风格 |
| `hillstone` | 山石 Hillstone / StoneOS | `stoneos`、`山石`、`山石网科` | `show` 命令多命令回退，兼容 `display` 风格 |
| `topsec` | 天融信 Topsec | `topsec_os`、`topsec_ngfw`、`天融信` | `show` 命令多命令回退，兼容 `display` 风格 |
| `venustech` | 启明星辰 Venustech | `venus`、`启明星辰`、`启明` | `show` 命令多命令回退，兼容 `display` 风格 |
| `dptech` | 迪普 DPtech | `dptechnology`、`迪普`、`迪普科技` | `show` 命令多命令回退，兼容 `display` 风格 |

> 深信服、绿盟、安恒、山石、天融信、启明星辰、迪普等国产安全设备各产品线的 SSH CLI 差异较大，采集器会按顺序尝试多个只读命令（如 `show version` / `show cpu` / `show system resource` / `show memory` / `show interface brief` / `show ip interface brief` / `show interface` / `show ip route summary` / `show ntp status` / `show configuration running` / `show running-config` 等，必要时回退 `display` 风格）并兼容多种输出格式；若某型号部分命令不被支持，会在报告的“部分采集命令执行失败”中提示，其余已识别指标仍正常展示，可在 `reports/<run_id>/raw/<设备ID>/` 查看原始输出。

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

请通过图形界面“资产管理”或直接编辑 `config/inventory.yaml` 替换为实际纳管设备；Zabbix 白名单请同步调整，**把需要读取的全部内网网段都加入 `include_networks`**（默认示例包含 RFC 5737 文档网段、回环地址与常用内网 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`），并用 `exclude_name_keywords` 确保不读取 `IDC` 等生产核心区域主机。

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

### 网络设备（华为 / 华三 / 思科 / 锐捷 / 深信服 / 绿盟 / 安恒 / 山石 / 天融信 / 启明星辰 / 迪普）

各厂商统一采集以下指标（只读命令，连接器仅允许 `display `、`show `、`screen-length `、`terminal length `、`terminal width ` 前缀）：

| 指标 | 华为 VRP | 华三 Comware | 思科 IOS | 锐捷 RGOS | 深信服 | 绿盟 / 安恒 / 山石 / 天融信 / 启明星辰 / 迪普 |
|---|---|---|---|---|---|---|
| 版本 / 运行时长 | `display version` | `display version` | `show version` | `show version` | `show version` 等（回退 `display version`） | `show version`（回退 `display version`） |
| CPU | `display cpu-usage` | `display cpu-usage` | `show processes cpu`（回退 `show cpu`） | `show cpu`（回退 `show processes cpu`） | `show cpu` / `show system resource` 等 | `show cpu` / `show system resource` / `show system cpu` / `show resource` 等 |
| 内存 | `display memory-usage`（回退 `display memory`） | `display memory`（回退 `display memory-usage`） | `show processes memory` 等 | `show memory` 等 | `show memory` / `show system resource` 等 | `show memory` / `show system resource` / `show system memory` 等 |
| 接口 | `display interface brief` | `display interface brief` | `show ip interface brief` | `show ip interface brief` | `show interface brief` / `show ip interface brief` / `show interface` 等 | `show interface brief` / `show interface status` / `show ip interface brief` / `show interface` 等 |
| 路由 | `display ip routing-table statistics` | `display ip routing-table statistics` | `show ip route summary` | `show ip route summary` / `show ip route` | `show ip route summary` 等 | `show ip route summary` / `show route summary` / `show ip route` / `show route` 等 |
| NTP | `display ntp-service status` | `display ntp-service status` | `show ntp status` | `show ntp status` | `show ntp status` / `show ntp-service status` | `show ntp status` / `show ntp` / `show system ntp` 等 |
| 配置基线 | `display current-configuration` | `display current-configuration` | `show running-config` | `show running-config` | `show running-config` / `show configuration` 等 | `show configuration running` / `show running-config` / `show configuration` / `show config` 等 |

- 版本与运行时长：型号、系统/软件版本、补丁、uptime
- CPU / 内存利用率（超过阈值触发警告/严重告警，阈值按厂商前缀可单独调整）
- 接口：接口 UP / DOWN / 管理性关闭（admin down）状态、利用率与错包计数（不同厂商输出格式自动识别）
  - 在 `config/inventory.yaml` 对应设备的 `monitored_interfaces` 中填写关键接口名（如 `GigabitEthernet0/0/1`、`GE1/0/1`）后，接口 down / 管理性关闭 / 错包会触发告警；未填写时仅提示存在累计错包的 UP 接口
  - 华三/思科/锐捷/深信服/绿盟/安恒/山石/天融信/启明星辰/迪普的接口摘要输出通常不含错包计数，因此不判定错包（仅华为 VRP 提取 inErrors/outErrors）；接口状态仍会判定
- 路由：路由总数 / 活跃路由数（识别不到总数时跳过该规则；活跃路由为 0 告警）
- NTP：同步状态、stratum、参考时钟
- 基础配置：Telnet 是否开启、SSH 是否启用、NTP 服务器、日志服务器、SNMP、本地用户数量（各厂商配置语法分别解析）
- 配置基线：每次保存脱敏后的运行配置到 `data/history.db`，与上次对比；有变化时生成告警与脱敏 diff（已覆盖各厂商的敏感行：密码、secret、SNMP community/user、key 等）
- 规则 ID 按厂商前缀区分：`huawei.*`、`h3c.*`、`cisco.*`、`ruijie.*`、`sangfor.*`、`nsfocus.*`、`dbappsecurity.*`、`hillstone.*`、`topsec.*`、`venustech.*`、`dptech.*`（可在“忽略项”中按前缀通配忽略）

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
    ├── latest_summary.json   # 最近一次巡检结构化数据（含资产/硬件信息）
    ├── latest_hardware.csv   # 最近一次巡检资产/硬件清单 CSV
    └── <巡检编号>/
        ├── report.html       # 中文 HTML 报告（页眉/页脚含版本 v0.3.9 与标语）
        ├── summary.json      # 完整结构化数据（含 metrics.hardware 资产档案与硬件清单）
        ├── findings.csv      # 异常清单（UTF-8 BOM，Excel 可直接打开）
        ├── hardware.csv      # 资产/硬件清单汇总（UTF-8 BOM，Excel 可直接打开）
        └── raw/<设备ID>/*.txt  # 原始命令输出（配置明文不入报告）
```

HTML 报告包含：整体状态与统计卡片（页眉显示工具名称/版本 `NetInspect v0.3.9` 与标语 `网络设备/服务器 · 只读巡检 —— by: K1nga7`）、异常汇总（可按严重级别筛选）、已忽略项（含忽略原因，不计入统计）、巡检对象状态表、各对象关键指标与明细表（含资产档案、CPU/内存硬件、内存条、物理磁盘、RAID 控制器/逻辑盘/物理盘槽位、网卡硬件、GPU 卡、网络设备硬件部件清单与资产采集说明）、配置变更 diff、Zabbix 监控汇总（SNMP / Agent：主机可用性、当前问题、关键指标）、监控汇总（多工具：Prometheus / Grafana / Nagios / Nightingale / WGCLOUD 的对象数、问题数与告警明细）。

---

## 8. 项目结构

```
netinspect/
├── netinspect/
│   ├── __init__.py           # 版本 0.3.9 / APP_NAME=NetInspect / APP_AUTHOR=k1nga7 / 链接常量 / TAGLINE
│   ├── cli.py                # CLI 入口（run/list/check/history/diff/cleanup/gui）
│   ├── gui.py                # 图形界面主窗口（巡检/动态区域/历史/清理/关于入口，懒加载监控汇总页）
│   ├── gui_about.py          # “关于”标签页（关于 + 帮助（说明）；软件信息、作者/GitHub 图标链接、在线更新检查）
│   ├── update_check.py       # 在线检查更新（只读查询 GitHub Releases 最新版本，不自动下载/安装）
│   ├── gui_tabs.py           # 资产管理页（含批量删除/一键读取会话）、忽略项管理页、区域管理对话框
│   ├── gui_forms.py          # 资产（密码+会话文件+手工资产字段）、忽略项编辑对话框
│   ├── gui_assets.py         # 首页“资产信息”窗口（最近一次巡检的资产档案/硬件清单查看与筛选）
│   ├── gui_sessions.py       # 一键读取会话对话框（勾选 Xshell / MobaXterm / SecureCRT）
│   ├── gui_monitoring.py     # “监控汇总”标签页（Zabbix/Prometheus/Grafana/Nagios/Nightingale/WGCLOUD）
│   ├── monitoring.py         # Prometheus / Grafana / Nagios / Nightingale / WGCLOUD 只读采集
│   ├── session_import.py     # 会话文件扫描元数据解析与导入资产覆盖层
│   ├── overlay.py            # inventory.local.yaml 覆盖层（资产/区域/忽略项/Zabbix/monitoring 设置）、资产导入
│   ├── credstore.py          # 本地密码加密存储（DPAPI / Fernet）
│   ├── sessions.py           # Xshell（7 及以上版本）/ MobaXterm / SecureCRT 会话读取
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
│   ├── collectors/hardware.py # Linux 资产档案/硬件清单采集（DMI/CPU/内存条/磁盘/RAID/网卡/GPU/BMC）
│   ├── collectors/net_hardware.py # 网络设备硬件部件清单采集与手工资产字段合并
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
├── assets/
│   ├── icon.ico              # 应用图标（16~256 多尺寸，用于 exe / 窗口 / 快捷方式 / MSI）
│   ├── icon.png              # 256×256 图标 PNG
│   ├── icon_128.png          # 128×128 图标 PNG（关于页展示）
│   ├── icon_preview.png      # 图标预览图（大图 + 深浅背景各尺寸）
│   └── make_icon.py          # 图标生成脚本（Pillow）
├── tests/test_netinspect.py  # 离线单测
├── config/                   # 示例清单、示例导入模板、阈值
├── LICENSE                   # MIT License（Copyright (c) 2026 k1nga7）
├── SECURITY.md               # 安全策略与漏洞报告方式
├── .env.example              # 可选的环境变量凭据覆盖模板
└── pyproject.toml            # 版本 0.3.9（MIT 许可证）
```

### 离线测试

```powershell
python -m unittest discover -s tests -v
```

当前 69 项单测全部通过，覆盖：Linux / 华为解析与规则、新增厂商（绿盟/安恒/山石/天融信/启明星辰/迪普）别名/解析/命令回退/规则前缀/会话推断与硬件清单解析、MIT License 与 SECURITY.md 检查、资产档案/硬件清单解析（DMI/内存条、lscpu/cpuinfo、lsblk、lspci、网卡 ethtool、nvidia-smi GPU、storcli/perccli、ssacli、MegaCli、arcconf、mdadm、IPMI/racadm、华为/华三/思科硬件清单）、硬件采集禁用开关与手工字段覆盖、硬件报告 HTML/JSON/`hardware.csv` 渲染、首页“资产信息”窗口数据行/明细格式化、底部状态栏与按钮分离布局、`latest_summary.json` / `latest_hardware.csv` 读取与清理同步、多厂商（华三 / 思科 / 锐捷 / 深信服）OS 归一化与解析规则、只读命令白名单、思科配置基线清理与脱敏、命令回退采集、Zabbix 扫描范围 SQL（默认内网网段、`LOWER+LIKE` 关键项匹配、TSV/JSON 双格式解析、无全局 LIMIT 截断、关键指标优先级、MySQL 与 PostgreSQL 方言生成、远端命令 base64/密码环境变量、自动识别与降级顺序）与本地覆盖配置/加密 Token、Zabbix 页面地址自动识别 API、Prometheus / Grafana / Nagios / Nightingale / WGCLOUD 监控采集解析与页面地址自动识别（含本地 HTTP 模拟服务联调：Nagios 字典结构、Grafana 旧告警接口回退、Basic/Bearer 认证头、Nightingale 无状态主机列表）、配置 diff 脱敏、报告渲染（含版本/标语/通用文案/多工具监控汇总）、覆盖层与忽略项通配、凭据优先级（环境变量 > 加密存储 > 会话文件 > 交互）、DPAPI/Fernet 加密往返、Xshell 参考向量与 `.xsh` 构造样例、MobaXterm `.ini` 会话/主密码样例、一键读取会话元数据扫描与导入、SecureCRT `[SSH2] Port` 十六进制端口解析与设备类型推断（FW/Switch/厂商等）、Xshell（7 及以上版本）会话目录发现、资产管理“型号/系统”列在未填写型号时回退显示设备类型、应用图标 ICO 多尺寸与构建接入、关于页资源（`icon_128.png` / `github.png`）与帮助文案、在线更新版本比较与 GitHub API 结果解析（模拟网络响应）、发布产物命名与作者元数据（NetInspect 0.3.9、k1nga7）、自建区域增删与清单合并、资产模板 BOM 与导入加密（含 GBK/旧列）、清理旧记录仅保留最新、品牌文案与示例清单通用性检查。

---

## 9. 打包为 Windows 发布包（便携目录 / zip / MSI）

> 最终用户只需要下载 Releases 中的 `*-portable.zip` 或 `*.msi` 即可使用，**不需要安装 Python 或 `requirements.txt`**。下文仅面向需要自行构建发布包的开发者。

### 9.0 为什么使用目录版而不是单文件 exe

PyInstaller `--onefile` 单文件每次启动都要把整个 Python 运行时、DLL、Crypto/OpenSSL、Tcl/Tk 解压到 `%TEMP%\_MEIxxxx`，再被系统安全软件逐文件扫描，实测启动需要 20~35 秒。现在改用 **`--onedir` 目录版**：

- 便携版：解压 zip 后目录内为 `NetInspect 0.3.9.exe` + `_internal/`，无需每次解压
- 安装版：MSI 直接把目录版安装到本机
- 所有发布产物统一以 **NetInspect + 版本号** 命名（如 `NetInspect-0.3.9-windows-x64-portable.zip`、`NetInspect 0.3.9.exe`、`NetInspect 0.3.9`），exe 版本信息资源 / MSI 属性 / zip 注释均写入作者 **k1nga7** 与 GitHub 仓库地址
- 裁剪了 GUI 不使用的 Tcl/Tk 时区库、多语言消息、多余 Tcl 编码文件与重复的 api-ms-win 系统转发 DLL（x64 裁剪 869 个文件、x86 裁剪 831 个，x64 目录 238 个文件、x86 227 个）；监控汇总页改为首次切换到该页时才构建，进一步减少启动耗时
- 实测后续启动约 **0.3~0.8 秒**；**注意**：刚解压的便携版（或刚安装的 MSI 版）前 1~2 次启动，Windows Defender / 安全软件可能在后台扫描这 200 多个新文件，首次可能耗时数秒到十余秒（与脚本启动时 Python 代码本身约 0.5 秒不同，这是系统安全软件扫描新文件导致），扫描缓存后即恢复快速启动；如安全策略允许，可将便携目录加入安全软件信任/排除目录，或使用 MSI 安装版

### 9.1 生成目录版与便携 zip（x64 / x86）

```powershell
python -m pip install pyinstaller
python build_exe.py
# 或双击 build_exe.bat
```

PyInstaller 不支持交叉编译，产物架构取决于运行脚本的 Python 解释器：

- 使用 **64 位 Python 3.12**（已安装 `pyproject.toml` 依赖与 `pyinstaller`）→ `dist/NetInspect-0.3.9-windows-x64/`、`dist/NetInspect-0.3.9-windows-x64-portable.zip`
- 使用 **32 位 Python 3.12**（已安装同样依赖与 `pyinstaller`）→ `dist/NetInspect-0.3.9-windows-x86/`、`dist/NetInspect-0.3.9-windows-x86-portable.zip`
- 默认输出名由应用名、版本号与 Python 架构自动决定；`build_exe.py` 仅清理 `build/` 与 `*.spec`，不会删除 `dist/` 中另一架构的产物
- 可选参数：`--skip-zip` 只生成目录；`--clean-only` 仅清理 `build/` 与 `*.spec`

目录版为 PyInstaller `--onedir --windowed --contents-directory _internal`、无控制台窗口：

- 可执行文件统一命名为 `NetInspect 0.3.9.exe`，同目录 `_internal/` 为运行时文件（可执行文件与 `_internal` 必须放在一起，不能单独复制 exe）
- exe 文件属性通过 PyInstaller `--version-file` 写入：产品名 `NetInspect 0.3.9`、文件说明、版本 `0.3.9`、公司/作者 `k1nga7`、版权 `Copyright (C) 2026 k1nga7` 与 GitHub 仓库地址（`Comments`）
- 仅打包运行所需资源：`netinspect/templates`、`config` 下的默认清单（`inventory.yaml`、`thresholds.yaml`、`assets.example.csv`）、`.env.example` 与 `assets/` 下的 `icon.ico`、`icon.png`、`icon_128.png`、`github.png`（exe 图标、窗口图标与关于页图片）；**不包含** `.env`、`config/inventory.local.yaml`、`*.bak`、`data/`、`reports/` 或任何凭据
- 便携 zip 注释写入 `NetInspect 0.3.9 by k1nga7 - https://github.com/k1nga7/netinspect`
- 程序按 `paths.app_root()` 解析运行目录（`sys.executable` 所在目录）：首次运行会在 exe 同目录生成 `config/` 默认清单与 `.env.example`，巡检时自动创建 `reports/`、`data/`
- 已加入 `Crypto` 子模块收集（Xshell/MobaXterm/SecureCRT 解密依赖），`cryptography.fernet` 为可选回退依赖

### 9.2 生成 MSI 安装包（x64 / x86）

```powershell
python build_msi.py --dir dist/NetInspect-0.3.9-windows-x64
python build_msi.py --dir dist/NetInspect-0.3.9-windows-x86
# 或双击 build_all.bat（自动调用 64 位与 32 位 Python 依次生成两套目录版/zip + msi）
```

产物：`dist/NetInspect-0.3.9-windows-x64.msi`、`dist/NetInspect-0.3.9-windows-x86.msi`。

- 使用 Python 3.12 标准库 `msilib` 直接构建，不需要 WiX、不需要管理员权限（Python 3.13 起移除 `msilib`，请在 Python 3.12 下打包）
- `build_msi.py` 读取目录中 exe 的 PE 头自动识别 32/64 位，分别设置 MSI 摘要模板（`Intel` / `x64`）、组件属性、独立 `ProductCode` / `UpgradeCode` 与安装目录；MSI 发行者/联系信息（`Manufacturer` / `ARPCONTACT`）、注释、`ARPHELPLINK`、`ARPURLINFOABOUT`、`ARPURLUPDATEINFO` 均写入作者 **k1nga7** 与 GitHub 仓库/Releases 链接
- MSI 安装的是完整目录版（`NetInspect 0.3.9.exe` + `_internal/` 全部文件），不是单文件自解压版，因此安装后启动速度同样很快
- **当前用户安装**（`MSIINSTALLPERUSER=1`）：
  - x64 产品名 / 快捷方式名 `NetInspect 0.3.9`，安装到 `%LOCALAPPDATA%\Programs\NetInspect 0.3.9\NetInspect 0.3.9.exe`
  - x86 产品名 / 快捷方式名 `NetInspect 0.3.9 (32 位)`，安装到 `%LOCALAPPDATA%\Programs\NetInspect 0.3.9 (x86)\NetInspect 0.3.9.exe`，可与 x64 版并存
- 自动创建开始菜单与桌面快捷方式；可在“设置 → 应用”或 `msiexec /x` 中卸载
- 安装包不含源码、配置、报告或凭据；首次启动后在安装目录生成默认示例配置
- 支持静默安装：`msiexec /i dist/NetInspect-0.3.9-windows-x64.msi /qn`，卸载：`msiexec /x dist/NetInspect-0.3.9-windows-x64.msi /qn`

### 9.3 发布校验

```powershell
Get-FileHash dist\*.zip, dist\*.msi -Algorithm SHA256
```

四个发布文件（x64/x86 的 portable zip 与 msi）与 `SHA256SUMS.txt` 一并上传到 GitHub Releases；`dist/`、`build/`、`*.spec`、`*.exe`、`*.msi`、`*.zip` 默认不纳入 Git 源码仓库。

---

## 10. 注意事项与后续可调项

- 华为 / 华三 / 思科 / 锐捷 / 深信服 / 绿盟 / 安恒 / 山石 / 天融信 / 启明星辰 / 迪普的命令输出格式会随型号、系统版本与产品线差异略有不同（尤其是国产安全设备各产品线 CLI）；首次对真实设备执行后，可查看 `reports/<run_id>/raw/` 原始输出确认解析是否完整，解析器会尽量兼容多版本格式，识别不到的可选指标保持为空而不误报
- 首次巡检会为网络设备建立配置基线（无 diff 告警）；之后每次巡检自动比较。防火墙配置输出首行附带的采集时间戳会被归一化忽略，不会误报配置变更
- 网络设备的 `monitored_interfaces` 初始为空（避免把未使用的 down 端口全部报成严重异常）；首次采集后可根据实际业务接口填写
- Zabbix Token 建议设置有效期并定期轮换；API 模式只调用只读接口，数据库回退模式只执行 `SELECT` 查询。数据库回退的扫描范围目前仅支持 IPv4；如 Zabbix 使用 Oracle/SQLite 等未内置方言的数据库，请改用 API Token 只读方式
- 其他监控平台（Prometheus / Grafana / Nagios / Nightingale / WGCLOUD）均通过只读 HTTP GET 采集；已用本地模拟服务验证接口识别、认证头、降级路径与 JSON 解析，真实环境若版本接口路径不同，可在“监控汇总”对应子页调整“状态接口路径”并使用“测试当前子页”确认实际读取地址
- 忽略项可在图形界面“忽略项”页或 `config/inventory.yaml` 中随时增删；确认正常的情况（如管理员在用 UID 0 账号、仅密码认证）可通过 `suppressions` 忽略
- 图形界面中的资产/忽略项/区域/监控设置修改保存在 `config/inventory.local.yaml`；删除该文件即可恢复为只使用基础清单 `config/inventory.yaml` 的状态（监控 Token/密码等本地加密凭据也会一并清除）
- 会话文件适配说明：Xshell（支持 7 及以上版本）与 MobaXterm 基于公开格式实现了 `.xsh`/`.xts`、`MobaXterm.ini` 与注册表解析及解密，但当前环境无真实 Xshell/MobaXterm 会话文件，仅通过离线自构造样例验证；SecureCRT 已基于本机真实会话验证端口/设备类型元数据读取，密码解密采用 Password V2 实现（如设置过配置口令可通过 `NETINSPECT_SCRT_PASSPHRASE` 提供）。若真实文件解密失败，工具会提示原因并回退到加密密码/交互输入
- 在线更新检查仅以只读 `GET https://api.github.com/repos/k1nga7/netinspect/releases/latest` 查询最新 Release 版本（超时 6 秒，后台线程执行，不阻塞界面；断网/被墙时只提示可前往 GitHub Releases 查看）；不会自动下载、替换或安装任何文件。无需自动检查时可设置环境变量 `NETINSPECT_NO_UPDATE_CHECK=1`
- 仓库默认不包含 `.env`、`inventory.local.yaml`、`reports/`、`data/`；如曾在本机运行过，上传前请确认这些路径未被提交（已在 `.gitignore` 中忽略）

---

## 11. 许可证与安全策略

### 11.1 许可证（MIT）

本项目采用 **MIT License** 开源，版权声明为 `Copyright (c) 2026 k1nga7`。完整条款见仓库根目录 [LICENSE](LICENSE)。

### 11.2 安全策略

安全漏洞报告方式、支持版本、安全设计约定与隐私清理要求见 [SECURITY.md](SECURITY.md)：

- 请通过 GitHub **私密漏洞报告**提交安全问题，不要公开披露利用细节或真实环境敏感信息
- 提交问题、日志或截图前请移除真实密码/Token、真实内网 IP/主机名、设备 SN/UUID、真实报告与 `.env` / `config/inventory.local.yaml` 等本地文件
- 本项目仅做只读巡检；**严禁将 IDC 生产设备纳入巡检**；报告与 `hardware.csv` 包含资产信息，请妥善保管本地 `reports/` 与 `data/`
