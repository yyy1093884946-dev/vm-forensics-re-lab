# Windows 样本逆向分析、动态取证与硬件特征验证工具集（通用脱敏版）

本目录提供一套可跨机器直接迁移的**断网隔离 Windows 样本逆向分析与数字取证实验室工具集**，覆盖静态特征初筛、自动化虚拟机控制、Session 1 桌面交互投递、自删文件截留、免驱动物理内存重组、带外流量捕获及硬件一致性校验。

所有脚本已彻底剥离特定目标信息、私有密码、本机路径与网卡 GUID，通过 `mcp/lab_config.json` 或环境变量统一注入配置。

---

## 一、目录结构与文件职责

```text
Docs/
├── LICENSE                          MIT 开源协议
├── .gitignore                       排除镜像、专有二进制、密钥与运行痕迹
├── README.md                        本说明文档（环境搭建与工具来源清单）
├── SOP.md                           六阶段标准作业手册与 AI 接管 Prompt 模板
├── mcp/                             AI 客户端 MCP 自动化控制层
│   ├── vm_forensics_mcp.py          11 合一 VM 取证 MCP 服务端（stdio）
│   ├── net_responder.py             隔离网段伪造 DNS (UDP/53) 与 HTTP NCSI (TCP/80) 应答器
│   ├── lab_config.example.json      宿主机工具路径、网卡 GUID 与靶机凭据模板
│   └── requirements.txt             Python 3.12 依赖清单
├── guest_tools/                     投放至靶机（VM）内部使用的轻量探针与规则
│   ├── sysmon_config.xml            Sysmon64 规则（自动将自删 .exe/.dll/.sys/.ini/.dat 归档至 C:\SysmonArchive）
│   ├── Shot.cs                      桌面截图与可见窗口枚举（C#，系统内置 csc.exe 可编译）
│   ├── TypeKeys.cs                  模拟点击与金丝雀字符串自动输入（C#）
│   ├── StackWalk.cs                 目标进程线程调用栈采集（C#）
│   ├── cpuid_probe.c                CPUID 叶子探针（检测 HYPERVISOR_BIT、0x40000000 厂商叶、品牌串）
│   └── enable_autologon.ps1         配置靶机 AutoAdminLogon 自动登录（密码通过参数传入）
├── scripts/                         宿主机分析脚本与靶机通用验收脚本
│   ├── tls_observer.py              独立 TLS/HTTP 观测代理（记录明文请求并可自定义响应）
│   ├── parse_sni.py                 解析 ClientHello 原始报文中的 SNI / ALPN / TLS 版本 / 密码套件
│   ├── gen_cert.py                  生成实验 Root CA 与多 SAN 叶子证书
│   ├── extract_image.py             从全量 Minidump 重建展开态 PE（raw == virtual）
│   ├── trim_pe.py                   裁剪大体积重建 PE（仅保留核心节区以便反汇编器稳定加载）
│   ├── verify_hwid.ps1              硬件/系统标识基线采集与前后对比脚本（支持 -IgnoreFields）
│   ├── verify_ace.ps1               反作弊视角硬件与系统面一致性校验脚本（51 项检查）
│   └── offline_regression.ps1       断网重启自动化回归脚本（移除默认网关后验证开机任务并自动恢复）
└── vm-image/                        去虚拟化 VMX 参数配置模板与靶机初始化说明
    ├── README_VM.md                 去虚拟化配置说明、默认凭据与初始化指南
    └── Win10-NoVM-Clean.vmx.example 去虚拟化与 Host-Only 隔离 .vmx 参数配置模板
```

> 说明：本开源仓库仅托管纯文本源码、SOP 文档与去虚拟化 `.vmx` 参数配置模板（`vm-image/Win10-NoVM-Clean.vmx.example`），不包含操作系统镜像与商业软件二进制；读者可依据该模板自行构建去虚拟化 Win10 虚拟机，或联系作者单独获取配套纯净单盘镜像。

---

## 二、与实机 x64dbg 动态脱壳 / 结构还原的对比

在面对加壳软件、强自保护程序、两阶段投递或带内核驱动（BYOVD）的目标时，**本工具集可以替代 80% 以上传统实机 `x64dbg` 的动态脱壳与结构还原工作，且在抗检测、安全性、覆盖面和自动化效率上明显优于实机 `x64dbg`**。

### 1. 为什么在多数场景下比实机 x64dbg 更好用

| 对比维度 | 传统实机 `x64dbg`（+ Scylla） | 本工具集（无调试去虚拟化 VM + 宿主机带外还原） |
| :--- | :--- | :--- |
| **对抗反调试 / 保护壳** | 属于 Ring3 侵入式附加，即使配反反调试插件仍易触发 `BeingDebugged`、调试端口、硬件断点、时间差或内核回调检测，导致样本秒退或走假分支 | **零调试器侵入**：在无调试、无断点的去虚拟化 VM 中让样本自然完成解密展开，再由宿主机带外直接拍 `.vmem` 内存快照并用 `MemProcFS` 页表重组导出，目标全程无感知 |
| **分析视野（Ring3 + Ring0）** | 仅覆盖用户态进程；遇到释放后秒删 `.sys` 漏洞驱动、改内核结构或关机外联时难以追踪 | **用户态 + 内核态 + 网络全链路**：`Sysmon64` 自动归档自删驱动/配置 + `MemProcFS` 秒级导出进程映像与内核模块/IRP 表 + 宿主机 `tshark`/`net_responder` 全程带外抓包 + 必要时无缝切 `02_Clean_KD_Serial` 串口 `WinDbg` |
| **实机风险与可复现性** | 实机直跑易引发系统蓝屏、引导扇区/注册表污染、推广夹带或驱动残留，难以瞬间复原 | Host-Only 完全断网隔离 + 快照秒级回滚；每次分析均可留下 `.vmem` + `.pcapng` + 重建 PE 的完整可复现证据链 |
| **大体积强壳结构还原** | 几十 MB 的虚拟打包/多层壳在常规 dump 后常因脏节区导致 IDA 加载崩溃 | `MemProcFS` 页表无损导出 + `extract_image.py`（重建 `raw == virtual`）+ `trim_pe.py`（裁剪冗余节区仅留核心代码/数据节），直接送入 IDA Pro + `ida-pro-mcp` 批量分析 |
| **人工成本与自动化** | 强依赖人工手找 OEP、手修 IAT、反复重启复现 | 全部控制面已封装进 `vm-forensics-lab` MCP，AI 助手可按 `SOP.md` 自动完成复位、投递、截留、导出与静态交叉引用 |

### 2. 客观适用边界（什么时候仍需配合 x64dbg / WinDbg）

本工具集捕获的是**运行至展开态后的物理内存完整镜像**，在以下少数细分场景中，交互式断点调试器依然不可替代：

- **按需解密、用完即擦除的代码块**（如极少数壳的函数级即时解密 / Nanomites，某一时刻内存中只解密当前执行的一小段）；
- **精确停在 OEP 并逐条修复被壳深度虚拟化/重定向的 IAT 表**；
- **需要在指令级实时修改寄存器或条件跳转标志，强行探索未触发的隐藏分支**。

**推荐实战定位**：默认使用本工具集完成主体脱壳还原、二阶段载荷与自删驱动截留、结构裁剪与静态/流量分析；仅当确实遇到“用完即焚代码段”或必须单步篡改执行流时，再在**隔离 VM 内部**按需补用 `x64dbg`（用户态）或切 `02_Clean_KD_Serial` 使用宿主机串口 `WinDbg`（内核态），无需再冒风险在实机上直接调试。

---

## 三、外部工具获取清单（按来源分类）

### 1. 公开免费 / 开源工具（从官网或 GitHub 获取）

| 工具 | 作用 | 获取要点 |
| :--- | :--- | :--- |
| **Python 3.12 (x64)** | 运行 MCP 与分析脚本 | 安装后建立独立 `venv`，执行 `pip install -r mcp/requirements.txt` |
| **Visual Studio 2022 Build Tools** | 编译 C/C++ 探针与扩展工具 | 安装时勾选“使用 C++ 的桌面开发”与 Windows 10/11 SDK |
| **Windows Debugging Tools (`windbg.exe` / `kd.exe`)** | 双机串口内核联调 | 安装 Windows SDK 时勾选 Debugging Tools for Windows |
| **Sysinternals Sysmon64** | 拦截自删文件与驱动加载 | 配合本包 `guest_tools/sysmon_config.xml` 部署在靶机内 |
| **Detect It Easy (`diec.exe`)** | 识别加壳、保护器与编译器 | 下载官方 Release，配置路径写入 `lab_config.json` |
| **MemProcFS** | 免 Dokany 驱动解析 `.vmem`/`.dmp` 内存镜像 | 下载官方 Windows x64 Release，路径写入 `lab_config.json` |
| **Wireshark（含 `tshark.exe` + Npcap）** | 宿主机带外抓包 | 安装时**必须勾选 Npcap**，否则无法监听 VMnet 网卡 |
| **Microsoft Edge WebView2 离线安装包** | 支撑内嵌 WebView2 前端的目标程序 | 微软官网下载 Evergreen Standalone Installer (x64) 备用于靶机 |
| **ida-pro-mcp 插件** | 向 AI 客户端暴露静态反汇编能力 | GitHub 获取对应插件并按 `streamable-http` 方式挂载 |
| **Git** | 工作区版本管理与回滚 | 官方安装，建议分析工程均纳入 Git 管理 |

可选补充工具：遇到未知强壳可备 `x64dbg + Scylla`；查看细粒度注册表/文件行为可备 `Process Monitor`；分析托管目标可备 `dnSpyEx` / `ILSpy`。

### 2. 读者自备组件（不随本工具集打包程序本体）

| 组件 | 说明 |
| :--- | :--- |
| **VMware Workstation 17.5.x** | 宿主机虚拟化平台（可从官网获取个人免费版）；配合本仓库 `vm-image/Win10-NoVM-Clean.vmx.example` 去虚拟化配置模板搭建靶机 |
| **IDA Pro 9.x** | 静态反汇编主工具（读者自备合法授权版本）；无 IDA 时可用开源 `Ghidra + GhidraMCP` 替代 |
| **AI 编程助手客户端** | 任意支持 MCP（`stdio` + `streamable-http`）的客户端即可 |

---

## 四、新电脑从零搭建实验室 5 步走

### 第 1 步：安装基础软件与 Python 虚拟环境

```powershell
# 假设工作根目录为 D:\Lab
mkdir D:\Lab\Tools, D:\Lab\Workspace
python -m venv D:\Lab\Tools\venv
D:\Lab\Tools\venv\Scripts\python.exe -m pip install -r D:\Lab\Docs\mcp\requirements.txt
```

将下载的 `DIE`、`MemProcFS` 解压至 `D:\Lab\Tools\`，并配置宿主机微软符号缓存环境变量：

```powershell
[Environment]::SetEnvironmentVariable("_NT_SYMBOL_PATH", "srv*D:\Lab\Symbols*https://msdl.microsoft.com/download/symbols", "User")
```

将 `D:\Lab\` 整体加入 Windows Defender 排除列表，避免分析样本或内存取证驱动被误杀。

### 第 2 步：配置隔离虚拟网络（Host-Only `VMnet1`）与防火墙

1. 打开 VMware Virtual Network Editor，将 `VMnet1` 设为 **仅主机模式（Host-Only）**，子网设为 `192.168.6.0/255.255.255.0`（宿主机接口默认 `192.168.6.1`）。
2. 在宿主机查询 `VMnet1` 的 NPF 设备名（复制输出中的 `\Device\NPF_{...}`）：
   ```powershell
   & "C:\Program Files\Wireshark\tshark.exe" -D
   ```
3. 以管理员权限添加入站防火墙阻断规则，防止靶机横向访问宿主机 SMB/RDP：
   ```powershell
   New-NetFirewallRule -DisplayName "VM-Lab-Block-Guest-SMB-RDP" -Direction Inbound -Action Block -Protocol TCP -LocalPort 445,139,3389 -RemoteAddress 192.168.6.128
   ```
4. 将靶机 IP 加入宿主机 WinRM 信任列表：
   ```powershell
   Set-Item WSMan:\localhost\Client\TrustedHosts -Value "192.168.6.128" -Force
   ```

### 第 3 步：构建或导入去虚拟化靶机并完成初始化

详见 [vm-image/README_VM.md](vm-image/README_VM.md)（若使用作者单独分享的配套镜像，内置默认管理员账户为 `Administrator`，默认密码 `123456`，首次登录后可按需修改）。核心顺序为：参考 `vm-image/Win10-NoVM-Clean.vmx.example` 创建或导入去虚拟化靶机 -> 确认网卡为 `VMnet1` 仅主机模式且禁用共享文件夹/剪贴板 -> 在系统内设置静态 IP `192.168.6.128/24`（网关与 DNS 指向 `192.168.6.1`）、开启 WinRM、配置 `Sysmon64` 与自动登录 -> 制作 `01_Clean_NoDebug` 和 `02_Clean_KD_Serial` 双快照。

### 第 4 步：填写 `mcp/lab_config.json`

复制 `mcp/lab_config.example.json` 为 `mcp/lab_config.json`，将全部路径、`\Device\NPF_{...}` 以及靶机管理员密码填入实际值（注意：`lab_config.json` 包含真实凭据，不要公开分享）。

### 第 5 步：挂载 MCP 并验证连通性

在 AI 客户端配置中注册两个 MCP 服务：

- `vm-forensics-lab`：command 指向 `D:\Lab\Tools\venv\Scripts\python.exe`，args 指向 `D:\Lab\Docs\mcp\vm_forensics_mcp.py`（`stdio`）。
- `ida-pro-mcp`：endpoint 指向 `http://127.0.0.1:13337/mcp`（`streamable-http`）。

启动 `Win10-NoVM-Clean` 后，执行 `vm_control("status")`、`guest_exec("hostname")` 与 `guest_hwid_audit("clean_baseline")` 确认全链路通畅。

---

## 五、编译 `guest_tools` 辅助工具

在靶机或宿主机上编译供 Session 1 交互与硬件探测使用的原生小程序：

```powershell
# C# 辅助工具（使用 Windows 自带 .NET 4.x 编译器，无需装完整 IDE）
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $csc /target:exe /out:Shot.exe      guest_tools\Shot.cs      /r:System.Drawing.dll /r:System.Windows.Forms.dll
& $csc /target:exe /out:TypeKeys.exe  guest_tools\TypeKeys.cs  /r:System.Windows.Forms.dll
& $csc /target:exe /out:StackWalk.exe guest_tools\StackWalk.cs

# C 语言 CPUID 探针（在 VS2022 x64 Native Tools Command Prompt 中执行）
cl /nologo /O2 /W4 guest_tools\cpuid_probe.c /Fe:cpuid_probe.exe
```

---

## 六、安全隔离与发布规范

1. 任何待测样本在宿主机上仅以加密压缩包留存，禁止直接在宿主机双击运行。
2. 靶机始终保持 **仅主机模式（Host-Only）** 与禁用 VMware 共享文件夹、拖放、剪贴板共享。
3. 模拟登录或表单交互测试时，一律使用虚构的金丝雀字符串（例如 `canary_user_001`），严禁输入任何真实账号凭据。
