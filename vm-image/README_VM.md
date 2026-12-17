# 去虚拟化 VMX 配置模板与靶机初始化指南

本目录提供开源的 **去虚拟化与 Host-Only 隔离 `.vmx` 参数配置模板（`Win10-NoVM-Clean.vmx.example`）**，用于自建无虚拟化特征 Windows 10 x64 分析靶机，或配合独立获取的纯净磁盘镜像使用。

---

## 一、`Win10-NoVM-Clean.vmx.example` 配置模板说明

- **用途**：直接作为 VMware Workstation 17.x+ Windows 10 x64 分析靶机的参考配置文件模板（复制为 `Win10-NoVM-Clean.vmx` 并放入同名 `.vmdk` 即可使用）。
- **已清理项**：不包含固定 `uuid.bios`、`vm.genid`、`vm.genidX` 及宿主机历史路径，首次启动时由 VMware 自动生成实例唯一标识。
- **核心去虚拟化与安全隔离参数**：
  - CPUID 掩码：`cpuid.1.ecx = "0--------------0----------------"`、`cpuid.1.edx = "-----------0---------0----------"`（抹除 `HYPERVISOR_BIT`）
  - 禁用 VMware 后门与 VMCI：`monitor_control.restrict_backdoor = "TRUE"`、`vmci0.present = "FALSE"`
  - 隔离共享通道：`isolation.tools.copy.disable = "TRUE"`、`isolation.tools.paste.disable = "TRUE"`、`isolation.tools.dnd.disable = "TRUE"`、`isolation.tools.hgfs.disable = "TRUE"`、`sharedFolder.maxNum = "0"`
  - 网络与调试口：`ethernet0.connectionType = "hostonly"`、`ethernet0.virtualDev = "e1000e"`、串口管道 `serial0.fileName = "\\.\pipe\com_1"`

---

## 二、若使用作者单独分享的纯净单盘镜像

本仓库仅托管上述 `.vmx` 参数配置模板，不包含 Windows 10 `.vmdk` 磁盘镜像或专有补丁二进制。如你通过作者单独获取了配套的纯净单盘镜像（`Win10-NoVM-Clean`），其默认内置管理员账户如下：

| 项目 | 默认值 | 说明 |
| :--- | :--- | :--- |
| **管理员用户名** | `Administrator` | 本地内置管理员账户 |
| **默认密码** | `123456` | 仅用于离线 Host-Only 实验环境，方便初始登录与 WinRM 连通 |

- 若需修改密码，可在首次登录靶机后以管理员打开命令行执行：
  ```bat
  net user Administrator <你的新密码>
  ```
- 修改后请同步更新宿主机 `mcp/lab_config.json` 中的 `guest_pass`，并重新运行 `guest_tools/enable_autologon.ps1 -Password "<你的新密码>"` 以保持重启自动登录与 WinRM 正常。

---

## 三、新机器导入与初始化清单

1. **导入或新建虚拟机**：若使用现成镜像，在 VMware Workstation 中打开 `.vmx` 并在首次开机弹出位置变更提示时选择 **“我已移动该虚拟机（I Moved It）”**；若从零装系统，直接基于 `Win10-NoVM-Clean.vmx.example` 创建配置并挂载你自己的 Windows 10 x64 `.vmdk`。
2. **核对网络隔离**：进入虚拟机设置确认仅 1 块网卡且连接模式为 **仅主机（Host-Only / `VMnet1`）**，未启用共享文件夹、拖放和剪贴板；**不要安装 VMware Tools**（以保留去虚拟化特征）。
3. **配置系统内网络与账户**：
   - 登录系统（配套镜像默认使用 `Administrator` / `123456`），按需改密并在宿主机同步填入 `mcp/lab_config.json`。
   - 核对网卡静态 IP 为 `192.168.6.128/24`，默认网关与 DNS 均指向 `192.168.6.1`。
   - 若需重启后自动进桌面会话（供 Session 1 交互工具与开机任务使用），以管理员运行 `guest_tools/enable_autologon.ps1 -Password "<你的密码>"`。
4. **确认取证基础服务**：
   - 检查 WinRM 监听：`winrm quickconfig` 或确认 `5985` 端口监听正常。
   - 检查系统配置：`powercfg /h off`（关闭休眠确保真冷关机）、`WaitToKillServiceTimeout=15000`。
   - 部署并启动 `Sysmon64.exe -accepteula -i sysmon_config.xml`（规则见 `guest_tools/sysmon_config.xml`，归档目录为 `C:\SysmonArchive`）。
5. **建立双标准快照与初始基线**：
   - **快照 1（`01_Clean_NoDebug`）**：确认 `bcdedit /debug off` 后关机或冷态拍摄，作为所有样本首轮动态运行与硬件对比的干净基线，并运行 `guest_hwid_audit("clean_baseline")` 留档。
   - **快照 2（`02_Clean_KD_Serial`）**：在靶机执行 `bcdedit /debug on` 与 `bcdedit /dbgsettings serial debugport:1 baudrate:115200` 重启后拍摄，专门用于串口 WinDbg 双机内核联调。
