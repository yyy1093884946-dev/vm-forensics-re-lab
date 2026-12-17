# 本地隔离虚拟机样本行为分析与数字取证标准作业手册（SOP）

> **适用范围**：本手册用于在已部署完成的隔离 VMware Windows 10 实验室中，对待分析二进制样本（尤其具备**加壳保护、运行期释放并清理自身、加载第三方或自定义内核驱动、跨重启改变系统/硬件标识、关机前外联回传**等特征的样本）开展**行为分析、内存取证、流量记录与硬件一致性评估**。

---

## 一、新对话一键启动交接模板（Session Kickoff Prompt）

在新开启的 AI 助手对话中复制以下模板，将 `<...>` 占位符替换为你的本机实际配置与待分析目标参数：

````markdown
本次任务为【本地隔离虚拟化实验室内的样本行为分析与数字取证】，仅在本地断网隔离环境操作，不涉及任何外部网络目标。请先遵循本机实验室配置：

### 1. 宿主机路径与工具链
- 工具集根目录：`<DOCS_ROOT>`（含 `mcp/`、`guest_tools/`、`scripts/`）
- 工作区根目录：`<WORKSPACE_ROOT>`
  - 设备标识基线：`<WORKSPACE_ROOT>\baselines\clean_baseline.json`
  - 流量捕获与响应日志：`<WORKSPACE_ROOT>\captures\`（含 `net_responder.jsonl`）
  - 内存取证报告：`<WORKSPACE_ROOT>\reports\`
  - 文件中转目录：`<WORKSPACE_ROOT>\guest_drop\`
- Python 取证环境：`<VENV_PYTHON>`（已装 `mcp`、`volatility3`、`pefile`、`capstone`、`yara-python`、`pycryptodome`、`pywinrm`）
- 静态与内存工具：DIE (`<DIEC_EXE>`)、MemProcFS (`<MEMPROCFS_DIR>`)、WinDbg/KD、微软符号 `_NT_SYMBOL_PATH`
- 抓包网卡（Host-Only `VMnet1`）：`<VMNET1_GUID>`（宿主机 `<HOST_BIND_IP>`）

### 2. 靶机（VM）配置与隔离网络
- VMX 路径：`<VMX_PATH>`
- 隔离网络：仅主机模式 `VMnet1`（宿主机 `<HOST_BIND_IP>/24`，靶机 `<GUEST_IP>/24`，默认网关与 DNS 指向 `<HOST_BIND_IP>`；宿主机防火墙已阻断靶机访问宿主机 TCP `445, 139, 3389`）
- WinRM 通道：`<GUEST_IP>:5985`，用户名 `<GUEST_USER>`（密码已在 `mcp/lab_config.json` 中配置，未装 VMware Tools 以保留去虚拟化特征）
- 靶机内部基线：`powercfg /h off`、`WaitToKillServiceTimeout=15000`、`CrashDumpEnabled=1`、`Sysmon64` 运行中（`FileDelete` 自动归档目录 `C:\SysmonArchive\`）
- 可用快照：
  1. `01_Clean_NoDebug`（默认清洁态：无内核调试标志，用于无调试运行、自删留底、标识对比、内存取证与关机捕获）
  2. `02_Clean_KD_Serial`（内核联调态：开启 `bcdedit /debug on` 串口 `COM1` `\\.\pipe\com_1` `115200`）

### 3. 已挂载 MCP 与参考手册
- `vm-forensics-lab`（`<DOCS_ROOT>\mcp\vm_forensics_mcp.py`）
- `ida-pro-mcp`（`http://127.0.0.1:13337/mcp`，`streamable-http`）
- 标准作业手册：`<DOCS_ROOT>\SOP.md`

### 4. 本次待分析对象与目标
- **样本加密压缩包路径**：`[填写压缩包路径，例如 <WORKSPACE_ROOT>\guest_drop\sample.zip]`
- **解压密码**：`[例如 infected]`
- **已知静态线索**：`[例如 加壳类型 / 疑似加载驱动 / 配置文件路径]`
- **本轮验证目标**：`[例如 1) 截留自删驱动/DLL；2) 内存还原脱壳映像；3) 对比重启前后硬件标识；4) 捕获外联载荷]`

请先执行 `vm_control("status")` 确认环境连通性，再按 `SOP.md` 六阶段流程逐步推进并汇报每步客观证据。
````

---

## 二、安全隔离红线与开跑前自检清单

投递任何未知样本前，确认以下 5 条红线全部满足：

1. **网络隔离检查**：确认靶机仅保留 1 块网卡且为 **仅主机模式（Host-Only / `VMnet1`）**，严禁改为桥接（Bridged）或 NAT；宿主机防火墙规则 `VM-Lab-Block-Guest-SMB-RDP` 保持启用。
2. **共享通道禁用**：VMware 共享文件夹、拖放、剪贴板共享保持关闭；样本与取证产物统一经 `guest_file_transfer`（WinRM `PSSession`）单向按需传输。
3. **样本宿主机存放规范**：未知样本在宿主机保留加密压缩包形式；静态分析时仅在 `<WORKSPACE_ROOT>\guest_drop\` 临时解压只读打开，**绝对禁止在宿主机运行**。
4. **金丝雀测试凭据原则**：在靶机界面输入测试账号/激活码/凭据时，**绝对禁止使用真实数据**，一律构造易于在内存与流量中检索的金丝雀字符串（例如 `canary_user_001` / `CanaryPass_Lab!`）。
5. **MCP 配置规范**：修改客户侧 MCP 配置时，HTTP 型服务端（如 `ida-pro-mcp`）的 `transport` 须声明为 `streamable-http`。

---

## 三、MCP 工具与配套软件速查表

### 1. `vm-forensics-lab` MCP 工具清单（11 个核心工具）

| 工具名 | 关键参数 | 核心用途 |
| :--- | :--- | :--- |
| `vm_control` | `action` (`status` / `list_snapshots` / `snapshot` / `revert` / `start` / `stop` / `suspend`), `snapshot_name` | 封装 `vmrun.exe -T ws`；`stop` 优先走 WinRM 优雅关机并在超时后兜底硬关机；空闲态自动安全清理 UI `.lck` 锁 |
| `guest_exec` | `command`, `timeout_sec` (默认 60) | 通过 WinRM 在靶机内执行 PowerShell 命令，带 stdout/stderr 长度保护 |
| `guest_exec_interactive` | `executable_path`, `arguments`, `working_dir`, `via_explorer`, `wait_seconds` | 通过交互式计划任务（`LogonType Interactive`）将 GUI 程序投送到桌面 Session 1，支持 `via_explorer=True` 由 `explorer.exe` 派生 |
| `guest_file_transfer` | `direction` (`push` / `pull`), `host_path`, `guest_path` | 基于 WinRM `PSSession` 传输文件（自动创建靶机父目录） |
| `guest_hwid_audit` | `label` | 采集 BIOS / 主板 / 磁盘 / UUID / 网卡 MAC / C 盘卷序列号 / `MachineGuid`，存至 `baselines\<label>.json` 并自动对比 `clean_baseline.json` |
| `pcap_capture` | `action` (`start` / `stop` / `summary`), `label`, `display_filter` | 宿主机带外启停 `tshark.exe` 监听 `VMnet1`，落盘 `.pcapng` 并支持 Wireshark 过滤语法查看摘要 |
| `net_responder_control` | `action` (`start` / `stop` / `status` / `logs`), `tail_lines` | 启停 `net_responder.py`（绑定 `host_bind_ip`，响应 UDP/53 DNS 与 HTTP/80 NCSI 探测），日志写 `net_responder.jsonl` |
| `static_pe_triage` | `file_path` | 计算 MD5/SHA256、调用 `diec.exe` 识别加壳，并用 `pefile` 解析区段熵值与导入表 |
| `volatility_run` | `image_path`, `plugin`, `extra_args` | 调用 Volatility 3 解析 `.vmem` / `.dmp` 内存镜像，全量输出落盘 `reports\` 并返回前 120 行预览 |
| `memprocfs_inspect` | `image_path`, `action` (`pslist` / `vfs_list` / `vfs_read_text` / `vfs_extract` / `dump_module`), `target`, `output_file`, `enable_symbolserver` | 免 Dokany 驱动调用 MemProcFS 页表重组与 VFS 接口，枚举进程、读取 `/sys/drivers/driver_irp.txt`、无损导出进程模块与内核驱动 |
| `kd_remote_cmd` | `commands`, `remote` (默认 `tcp:server=127.0.0.1,port=5005`), `timeout_sec` | 向宿主机已开启的 `windbg.exe -server` 发送调试命令，并自动以 `Ctrl+B` 安全脱离而不关闭服务端 |

### 2. 配套 GUI 工具启动方式

* **IDA Pro MCP 联动**：打开 IDA Pro 加载已脱壳或还原后的二进制文件，在插件菜单启动 `ida_mcp`（监听 `http://127.0.0.1:13337/mcp`）。
* **WinDbg 双机协同服务端**（切至 `02_Clean_KD_Serial` 快照时在宿主机运行）：
  ```powershell
  & "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\windbg.exe" -server tcp:port=5005 -k com:pipe,port=\\.\pipe\com_1,resets=0,reconnect
  ```

---

## 四、六阶段标准行为分析作业流程

### 阶段 0：环境复位与带外监听启动

1. 复位到无调试基线快照：
   - `vm_control("status")`
   - `vm_control("revert", "01_Clean_NoDebug")` -> `vm_control("start")` -> 等待 WinRM 上线后执行 `guest_exec("hostname")`。
2. 确认存在初始基线 `baselines\clean_baseline.json`（若无则调用 `guest_hwid_audit("clean_baseline")`）。
3. 启动宿主机带外应答与全流量捕获（**早于样本投递**）：
   - `net_responder_control("start")`
   - `pcap_capture("start", label="run1_initial")`

### 阶段 1：宿主机静态特征初筛

1. 将目标压缩包解压至 `<WORKSPACE_ROOT>\guest_drop\sample.exe`。
2. 调用 `static_pe_triage("<WORKSPACE_ROOT>\\guest_drop\\sample.exe")`，核查 MD5/SHA256、`diec` 加壳类型、区段熵值（`> 7.0` 多为压缩/加密区段）与导入表。
3. 若外层壳较浅可直接用 IDA 分析；若为强保护壳（如 VMProtect/Enigma/Themida），先进入阶段 2–3 在无调试靶机中运行并从内存还原。

### 阶段 2：首轮无调试动态运行与自删文件截留

1. 投递样本：`guest_file_transfer("push", "<WORKSPACE_ROOT>\\guest_drop\\sample.exe", "C:\\Samples\\sample.exe")`。
2. 使用 `guest_exec_interactive` 在桌面 Session 1 启动目标（**禁止用 `guest_exec` 直接启 GUI 程序**）：
   - 常规启动：`guest_exec_interactive("C:\\Samples\\sample.exe", wait_seconds=10)`
   - 若样本校验父进程为资源管理器：`guest_exec_interactive("C:\\Samples\\sample.exe", via_explorer=True, wait_seconds=10)`
   - 如需截图或自动输入金丝雀文本，可用 `guest_tools/Shot.cs` 与 `guest_tools/TypeKeys.cs` 编译产物通过 `guest_exec_interactive` 投送执行。
3. **截留释放与自删文件**：
   - 检查 Sysmon 归档目录：`guest_exec("Get-ChildItem C:\\SysmonArchive -Force | Select Name, Length, LastWriteTime")`
   - 查询 Sysmon 事件日志（Event ID `1` 进程、`6` 驱动加载、`11` 文件创建、`13` 注册表、`23` 删除归档）：
     ```powershell
     Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 100 |
       Where-Object { $_.Id -in 1,6,11,13,23 } |
       Select-Object TimeCreated, Id, Message | Format-List
     ```
   - 用 `guest_file_transfer("pull", ...)` 将 `C:\SysmonArchive\` 下落盘的 `.sys` / `.dll` / 配置文件拉回宿主机静态分析。

### 阶段 3：物理内存转储与映像还原 / 内核模块提取

趁样本在内存中保持展开态与驱动加载态时：

1. 执行 `vm_control("snapshot", "03_PostRun_LiveMem")` 或 `vm_control("suspend")` 固化完整 `.vmem` 物理内存文件（4 GB 内存写入约需 5–8 分钟，耐心等待勿强杀）。
2. 定位 `.vmem` 文件，**优先使用 `memprocfs_inspect` 按页表重组还原**（禁止对物理 `.vmem` 做裸字节切片，大于 4 KB 的映像在物理内存中不连续）：
   - 枚举进程与内核驱动 IRP 表：
     - `memprocfs_inspect("<path_to.vmem>", "pslist")`
     - `memprocfs_inspect("<path_to.vmem>", "vfs_read_text", target="/sys/drivers/driver_irp.txt")`
   - 按页表无损导出展开态主模块或内核驱动（送入 IDA 或用 `scripts/extract_image.py`、`scripts/trim_pe.py` 裁剪）：
     - `memprocfs_inspect("<path_to.vmem>", "dump_module", target="sample.exe:sample.exe")`
     - `memprocfs_inspect("<path_to.vmem>", "dump_module", target="kernel:<driver.sys>")`
3. 配合 `volatility_run` 运行 `windows.malfind`、`windows.driverscan`、`windows.driverirp` 交叉核验。

### 阶段 4：跨重启持久化排查与硬件标识对比

1. 在靶机执行重启触发开机重放与延迟生效项：`guest_exec("Restart-Computer -Force")`。
2. 等待 60–100 秒待 WinRM 上线后，执行：
   - `guest_hwid_audit("after_reboot")` 自动对比 `clean_baseline.json`。
   - 需要细粒度基线及反作弊一致性检测时，把 `scripts/verify_hwid.ps1`、`scripts/verify_ace.ps1` 与编译后的 `cpuid_probe.exe` 推入靶机 `C:\LabVerify\` 运行；需要验证无外网重放能力时运行 `scripts/offline_regression.ps1 -Mode arm`。
3. 结合重启前后 Sysmon 日志定位自启计划任务、服务项或启动脚本；若怀疑存在内核级文件隐藏，先 `vm_control("stop")` 关机，再对 `.vmdk` 执行离线只读检查对比差异。

### 阶段 5：受控交互与关机前外联流量取证

**严禁仅依赖靶机内抓包（关机阶段用户态抓包进程会提前终止）**，必须通过宿主机带外组件捕获：

1. 确认宿主机 `net_responder_control("status")` 与 `pcap_capture` 均运行中；若样本自建 TLS 连接，可配套使用 `scripts/gen_cert.py` 生成实验证书并在宿主机启动 `scripts/tls_observer.py` 记录明文请求，事后用 `scripts/parse_sni.py` 分析 ClientHello SNI 与密码套件。
2. 在靶机界面输入金丝雀字符串后，执行 `vm_control("stop")` 触发正常系统冷关机（确保 `powercfg /h off` 与 `WaitToKillServiceTimeout=15000` 已生效）。
3. 靶机断电后在宿主机收网分析：
   - `pcap_capture("stop")`
   - `pcap_capture("summary", display_filter="dns or http or tls or tcp.flags.syn==1")`
   - `net_responder_control("logs", tail_lines=100)`
   - 用 `tshark -r <.pcapng> -q -z follow,tcp,ascii,<流编号>` 检索载荷中是否包含金丝雀字符串或系统标识。

### 阶段 6：双机串口内核动态联调

1. `vm_control("revert", "02_Clean_KD_Serial")` -> `vm_control("start")`。
2. 在宿主机启动 `windbg.exe -server tcp:port=5005 -k com:pipe,port=\\.\pipe\com_1,resets=0,reconnect`。
3. 通过 `kd_remote_cmd` 下发内核调试命令（注意：**切勿传入 `q` 命令**，否则会关闭整个 WinDbg 服务端）：
   - 核查符号与模块：`!sym noisy; .reload /f; lm`
   - 断下目标驱动加载：`sxe ld:<driver_name>`
   - 检查驱动对象派遣函数表：`!drvobj \Driver\<driver_name> 2`
   - 校验内核系统模块代码段完整性：`!chkimg -d <module_name>`

---

## 五、常见异常与排错要点

1. **带内存快照（`snapshot`）写入耗时数分钟**：VMware 对 4 GB 内存采取后台惰性转储（约 8–9 MB/s），`.vmsn` 前几分钟为 `0` 字节属正常现象，切勿强杀 `vmrun.exe`；仅固化磁盘状态时请先 `vm_control("stop")` 再拍快照。
2. **关机态出现 `.vmx.lck` 锁冲突**：Workstation UI 打开标签页时即使 VM 已关机也会持锁；`vm_forensics_mcp.py` 内置在零运行态自动安全释放闲置 UI 锁的逻辑。
3. **禁止对无 Tools 靶机使用 `vmrun stop soft`**：去虚拟化镜像未装 VMware Tools，直接软关机会阻塞超时；统一走 `vm_control("stop")`（WinRM `Stop-Computer -Force` + 超时兜底硬关机）。
4. **冷重启后 WinRM 短暂不可达**：Windows 10 启动时网卡先上线，WinRM 服务约在开机后 60–100 秒就绪，遇连接超时等待 30–60 秒重试即可。
5. **IDA 加载大体积内存重建 PE 崩溃**：先用 `scripts/trim_pe.py` 剥离无关资源/调试区段仅保留 `.text/.rdata/.data/.pdata`，再载入 IDA 分析。
