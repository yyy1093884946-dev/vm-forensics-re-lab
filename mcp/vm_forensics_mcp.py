"""Local VM forensics, packet capture, static triage, Volatility, and remote KD MCP server."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from typing import Any

from mcp.server.mcpserver import MCPServer
import pefile


def _load_lab_config() -> dict[str, Any]:
    """Load lab configuration from VM_LAB_CONFIG, lab_config.json, or lab_config.example.json."""
    cfg_env = os.environ.get("VM_LAB_CONFIG", "").strip()
    here = Path(__file__).resolve().parent
    candidates = [Path(cfg_env)] if cfg_env else []
    candidates.extend([here / "lab_config.json", here / "lab_config.example.json"])
    for path in candidates:
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                pass
    return {}


_CFG = _load_lab_config()


def _cfg_str(env_key: str, cfg_key: str, default: str) -> str:
    val = os.environ.get(env_key)
    if val is not None and val.strip():
        return val.strip()
    cfg_val = _CFG.get(cfg_key)
    if isinstance(cfg_val, str) and cfg_val.strip():
        return cfg_val.strip()
    return default


VMRUN_EXE = Path(_cfg_str("VM_LAB_VMRUN_EXE", "vmrun_exe", r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"))
VMX_PATH = Path(_cfg_str("VM_LAB_VMX_PATH", "vmx_path", r"D:\Lab\Docs\vm-image\Win10-NoVM-Clean\Win10-NoVM-Clean.vmx"))
TSHARK_EXE = Path(_cfg_str("VM_LAB_TSHARK_EXE", "tshark_exe", r"C:\Program Files\Wireshark\tshark.exe"))
VMNET1_IFACE = _cfg_str("VM_LAB_VMNET_IFACE", "vmnet_iface", r"\Device\NPF_{REPLACE_WITH_YOUR_VMNET1_GUID}")
KD_EXE = Path(_cfg_str("VM_LAB_KD_EXE", "kd_exe", r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe"))
DIEC_EXE = Path(_cfg_str("VM_LAB_DIEC_EXE", "diec_exe", r"D:\Lab\Tools\DIE\diec.exe"))
VOL_EXE = Path(_cfg_str("VM_LAB_VOL_EXE", "vol_exe", r"D:\Lab\Tools\venv\Scripts\vol.exe"))
MEMPROCFS_DIR = Path(_cfg_str("VM_LAB_MEMPROCFS_DIR", "memprocfs_dir", r"D:\Lab\Tools\MemProcFS"))
VENV_PYTHON = Path(_cfg_str("VM_LAB_VENV_PYTHON", "venv_python", sys.executable))
NET_RESPONDER_SCRIPT = Path(_cfg_str("VM_LAB_RESPONDER_SCRIPT", "net_responder_script", str(Path(__file__).resolve().parent / "net_responder.py")))

WORKSPACE_DIR = Path(_cfg_str("VM_LAB_WORKSPACE", "workspace_dir", r"D:\Lab\Workspace"))
BASELINES_DIR = WORKSPACE_DIR / "baselines"
CAPTURES_DIR = WORKSPACE_DIR / "captures"
REPORTS_DIR = WORKSPACE_DIR / "reports"
GUEST_DROP_DIR = WORKSPACE_DIR / "guest_drop"
CAPTURE_STATE_FILE = CAPTURES_DIR / "capture_state.json"
RESPONDER_PID_FILE = CAPTURES_DIR / "net_responder.pid"
RESPONDER_LOG_FILE = CAPTURES_DIR / "net_responder.jsonl"

HOST_BIND_IP = _cfg_str("VM_LAB_HOST_BIND_IP", "host_bind_ip", "192.168.6.1")
GUEST_IP = _cfg_str("VM_LAB_GUEST_IP", "guest_ip", "192.168.6.128")
GUEST_USER = _cfg_str("VM_LAB_GUEST_USER", "guest_user", "Administrator")
GUEST_PASS = _cfg_str("VM_LAB_GUEST_PASS", "guest_pass", "CHANGE_ME")

mcp = MCPServer("vm-forensics-lab")


def _ps_encode(script: str) -> str:
    """Encode a PowerShell script as UTF-16LE base64 for -EncodedCommand."""
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _ps_quote(value: str) -> str:
    """Single-quote a string safely for PowerShell."""
    return "'" + value.replace("'", "''") + "'"


def _run_subprocess(
    args: list[str],
    timeout_sec: int = 60,
    stdin_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Run a host subprocess with bounded stdout/stderr output."""
    try:
        proc = subprocess.run(
            args,
            input=stdin_bytes,
            capture_output=True,
            timeout=max(5, timeout_sec),
        )
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        return {
            "returncode": proc.returncode,
            "stdout": stdout[:16384],
            "stderr": stderr[:8192],
            "truncated": len(stdout) > 16384 or len(stderr) > 8192,
        }
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"").decode("utf-8", errors="replace")[:8192]
        err = (exc.stderr or b"").decode("utf-8", errors="replace")[:4096]
        return {
            "returncode": -1,
            "error": f"Command timed out after {timeout_sec}s",
            "stdout": out,
            "stderr": err,
        }
    except Exception as exc:  # noqa: BLE001
        return {"returncode": -1, "error": str(exc), "stdout": "", "stderr": ""}


def _run_host_ps(script: str, timeout_sec: int = 60) -> dict[str, Any]:
    """Execute a PowerShell script on the Windows host."""
    return _run_subprocess(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            _ps_encode(script),
        ],
        timeout_sec=timeout_sec,
    )


def _guest_cred_preamble() -> str:
    return (
        f"$pw = ConvertTo-SecureString {_ps_quote(GUEST_PASS)} -AsPlainText -Force; "
        f"$cred = New-Object System.Management.Automation.PSCredential({_ps_quote(GUEST_USER)}, $pw); "
    )


def _is_pid_alive(pid: int) -> bool:
    res = _run_host_ps(f"(Get-Process -Id {int(pid)} -ErrorAction SilentlyContinue) -ne $null", timeout_sec=10)
    return res.get("returncode") == 0 and "True" in res.get("stdout", "")


def _kill_pid(pid: int) -> bool:
    res = _run_host_ps(
        f"Stop-Process -Id {int(pid)} -Force -ErrorAction SilentlyContinue; "
        f"(Get-Process -Id {int(pid)} -ErrorAction SilentlyContinue) -eq $null",
        timeout_sec=15,
    )
    return "True" in res.get("stdout", "")


def _sanitize_label(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", label.strip())
    return cleaned or "item"


def _release_offline_ui_lock_if_safe(vmrun: str, vmx: str) -> None:
    """Release idle Workstation GUI lock only when zero VMs are actively running."""
    chk = _run_subprocess([vmrun, "-T", "ws", "list"], timeout_sec=15)
    out = chk.get("stdout", "")
    if "Total running VMs: 0" not in out:
        return
    lck_path = Path(vmx + ".lck")
    if not lck_path.exists():
        return
    ps = (
        "if (-not (Get-Process vmware-vmx -ErrorAction SilentlyContinue)) { "
        "Get-Process vmware -ErrorAction SilentlyContinue | ForEach-Object { "
        "$_.CloseMainWindow() | Out-Null }; "
        "Start-Sleep -Seconds 3; "
        "if (-not (Get-Process vmware-vmx -ErrorAction SilentlyContinue)) { "
        "Get-Process vmware -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }; "
        f"if (-not (Get-Process vmware, vmware-vmx -ErrorAction SilentlyContinue)) {{ "
        f"Remove-Item -LiteralPath {_ps_quote(str(lck_path))} -Recurse -Force -ErrorAction SilentlyContinue }} "
        "}"
    )
    _run_host_ps(ps, timeout_sec=20)


@mcp.tool()
def vm_control(action: str, snapshot_name: str = "") -> str:
    """Control the isolated VMware Win10 VM via vmrun.exe (-T ws).

    action: status | list_snapshots | snapshot | revert | start | stop | suspend
    snapshot_name: required for snapshot and revert.
    """
    act = action.strip().lower()
    vmx = str(VMX_PATH)
    vmrun = str(VMRUN_EXE)

    if act == "status":
        running = _run_subprocess([vmrun, "-T", "ws", "list"], timeout_sec=20)
        snaps = _run_subprocess([vmrun, "-T", "ws", "listSnapshots", vmx], timeout_sec=20)
        is_running = vmx.lower() in running.get("stdout", "").lower()
        return json.dumps(
            {
                "vmx": vmx,
                "is_running": is_running,
                "running_vms": running.get("stdout", "").strip(),
                "snapshots": snaps.get("stdout", "").strip(),
            },
            ensure_ascii=False,
            indent=2,
        )
    if act == "list_snapshots":
        res = _run_subprocess([vmrun, "-T", "ws", "listSnapshots", vmx], timeout_sec=20)
    elif act == "snapshot":
        if not snapshot_name.strip():
            return json.dumps({"error": "snapshot_name is required for action='snapshot'"})
        _release_offline_ui_lock_if_safe(vmrun, vmx)
        res = _run_subprocess([vmrun, "-T", "ws", "snapshot", vmx, snapshot_name.strip()], timeout_sec=600)
    elif act == "revert":
        if not snapshot_name.strip():
            return json.dumps({"error": "snapshot_name is required for action='revert'"})
        _release_offline_ui_lock_if_safe(vmrun, vmx)
        res = _run_subprocess([vmrun, "-T", "ws", "revertToSnapshot", vmx, snapshot_name.strip()], timeout_sec=120)
    elif act == "start":
        running = _run_subprocess([vmrun, "-T", "ws", "list"], timeout_sec=20)
        if vmx.lower() in running.get("stdout", "").lower():
            res = {"returncode": 0, "stdout": "already_running", "stderr": ""}
        else:
            _release_offline_ui_lock_if_safe(vmrun, vmx)
            res = _run_subprocess([vmrun, "-T", "ws", "start", vmx, "gui"], timeout_sec=120)
    elif act == "stop":
        # VMware Tools is absent on this VM, so vmrun soft stop times out; shut down via WinRM first.
        graceful_ps = (
            _guest_cred_preamble()
            + f"Invoke-Command -ComputerName {_ps_quote(GUEST_IP)} -Credential $cred "
            + "-ScriptBlock { Stop-Computer -Force } -ErrorAction SilentlyContinue"
        )
        _run_host_ps(graceful_ps, timeout_sec=20)
        stopped = False
        for _ in range(12):
            time.sleep(3)
            chk = _run_subprocess([vmrun, "-T", "ws", "list"], timeout_sec=15)
            if vmx.lower() not in chk.get("stdout", "").lower():
                stopped = True
                break
        if stopped:
            res = {"returncode": 0, "stdout": "Guest shut down gracefully via WinRM.", "stderr": ""}
        else:
            res = _run_subprocess([vmrun, "-T", "ws", "stop", vmx, "hard"], timeout_sec=60)
    elif act == "suspend":
        res = _run_subprocess([vmrun, "-T", "ws", "suspend", vmx], timeout_sec=600)
    else:
        return json.dumps({"error": f"Unsupported action '{action}'."})

    return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool()
def guest_exec(command: str, timeout_sec: int = 60) -> str:
    """Execute a PowerShell command inside the configured guest VM via WinRM."""
    inner_b64 = _ps_encode(command)
    host_script = (
        _guest_cred_preamble()
        + f"$res = Invoke-Command -ComputerName {_ps_quote(GUEST_IP)} -Credential $cred -ScriptBlock {{ "
        + "param($b64) "
        + "$decoded = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64)); "
        + "$psi = New-Object System.Diagnostics.ProcessStartInfo; "
        + "$psi.FileName = 'powershell.exe'; "
        + "$psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + $b64; "
        + "$psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false; "
        + "$p = [System.Diagnostics.Process]::Start($psi); "
        + "$out = $p.StandardOutput.ReadToEnd(); $err = $p.StandardError.ReadToEnd(); $p.WaitForExit(); "
        + "[PSCustomObject]@{ returncode = $p.ExitCode; stdout = $out; stderr = $err } "
        + f"}} -ArgumentList {_ps_quote(inner_b64)}; "
        + "$res | ConvertTo-Json -Compress"
    )
    res = _run_host_ps(host_script, timeout_sec=timeout_sec + 15)
    if res.get("returncode") != 0:
        return json.dumps(res, ensure_ascii=False, indent=2)
    raw_out = res.get("stdout", "").strip()
    try:
        parsed = json.loads(raw_out)
        out_s = parsed.get("stdout", "")
        err_s = parsed.get("stderr", "")
        return json.dumps(
            {
                "returncode": parsed.get("returncode", -1),
                "stdout": out_s[:16384],
                "stderr": err_s[:8192],
                "truncated": len(out_s) > 16384 or len(err_s) > 8192,
            },
            ensure_ascii=False,
            indent=2,
        )
    except json.JSONDecodeError:
        return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool()
def guest_exec_interactive(
    executable_path: str,
    arguments: str = "",
    working_dir: str = "",
    via_explorer: bool = False,
    wait_seconds: int = 5,
) -> str:
    """Launch a GUI executable in the active interactive desktop session (Session 1) on the Win10 guest via Task Scheduler.

    Use this instead of guest_exec for GUI binaries that exit immediately in WinRM's non-interactive session.
    """
    exe = executable_path.strip()
    if not exe:
        return json.dumps({"error": "executable_path is required"})
    wd = working_dir.strip() or str(Path(exe).parent)
    stem = Path(exe).stem
    wait_s = max(0, min(int(wait_seconds), 60))
    task_name = f"LabGui_{int(time.time() * 1000) % 1000000}"

    if via_explorer:
        shell_ps = (
            "$sh = New-Object -ComObject Shell.Application; "
            f"$sh.ShellExecute({_ps_quote(exe)}, {_ps_quote(arguments)}, {_ps_quote(wd)}, 'open', 1)"
        )
        shell_b64 = _ps_encode(shell_ps)
        action_block = (
            "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
            "-Name 'ConsentPromptBehaviorAdmin' -Value 0 -Type DWord -Force; "
            f"$act = New-ScheduledTaskAction -Execute 'powershell.exe' "
            f"-Argument '-NoProfile -WindowStyle Hidden -EncodedCommand {shell_b64}'; "
        )
    else:
        arg_part = f"-Argument {_ps_quote(arguments)} " if arguments.strip() else ""
        action_block = (
            f"$act = New-ScheduledTaskAction -Execute {_ps_quote(exe)} "
            + arg_part
            + f"-WorkingDirectory {_ps_quote(wd)}; "
        )

    guest_script = (
        action_block
        + "$user = $env:USERNAME; "
        + "$prin = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest; "
        + f"Register-ScheduledTask -TaskName {_ps_quote(task_name)} -Action $act -Principal $prin -Force | Out-Null; "
        + "try { "
        + f"Start-ScheduledTask -TaskName {_ps_quote(task_name)}; "
        + f"Start-Sleep -Seconds {wait_s}; "
        + f"$procs = @(Get-Process -Name {_ps_quote(stem)} -ErrorAction SilentlyContinue | "
        + "Select-Object Id, ProcessName, SessionId, MainWindowTitle, @{N='MainWindowHandle';E={[int64]$_.MainWindowHandle}}); "
        + "$arch = @(Get-ChildItem -Path 'C:\\SysmonArchive' -Force -ErrorAction SilentlyContinue | "
        + "Sort-Object LastWriteTime -Descending | Select-Object -First 10 Name, Length, @{N='LastWriteTime';E={$_.LastWriteTime.ToString('o')}}); "
        + "[PSCustomObject]@{ launched = $true; task_name = "
        + _ps_quote(task_name)
        + "; via_explorer = "
        + ("$true" if via_explorer else "$false")
        + "; matching_processes = $procs; sysmon_archive_recent = $arch } | ConvertTo-Json -Depth 4 "
        + "} finally { "
        + f"Unregister-ScheduledTask -TaskName {_ps_quote(task_name)} -Confirm:$false -ErrorAction SilentlyContinue "
        + "}"
    )

    host_script = (
        _guest_cred_preamble()
        + f"Invoke-Command -ComputerName {_ps_quote(GUEST_IP)} -Credential $cred -ScriptBlock {{ "
        + guest_script
        + " }"
    )
    res = _run_host_ps(host_script, timeout_sec=wait_s + 45)
    if res.get("returncode") != 0:
        return json.dumps(res, ensure_ascii=False, indent=2)
    try:
        parsed = json.loads(res.get("stdout", "").strip())
        return json.dumps(parsed, ensure_ascii=False, indent=2)
    except json.JSONDecodeError:
        return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool()
def guest_file_transfer(direction: str, host_path: str, guest_path: str) -> str:
    """Transfer a file between Host and Guest over WinRM PSSession.

    direction: 'push' (host_path -> guest_path) or 'pull' (guest_path -> host_path).
    """
    d = direction.strip().lower()
    if d not in {"push", "pull"}:
        return json.dumps({"error": "direction must be 'push' or 'pull'"})

    if d == "push":
        if not Path(host_path).exists():
            return json.dumps({"error": f"Host path does not exist: {host_path}"})
        host_script = (
            _guest_cred_preamble()
            + f"$s = New-PSSession -ComputerName {_ps_quote(GUEST_IP)} -Credential $cred; "
            + "try { "
            + f"$gDir = Split-Path -Path {_ps_quote(guest_path)} -Parent; "
            + "if ($gDir) { Invoke-Command -Session $s -ScriptBlock { param($p) New-Item -ItemType Directory -Path $p -Force | Out-Null } -ArgumentList $gDir }; "
            + f"Copy-Item -LiteralPath {_ps_quote(host_path)} -Destination {_ps_quote(guest_path)} -ToSession $s -Force; "
            + "Write-Output 'TRANSFER_OK' "
            + "} finally { Remove-PSSession -Session $s -ErrorAction SilentlyContinue }"
        )
    else:
        Path(host_path).parent.mkdir(parents=True, exist_ok=True)
        host_script = (
            _guest_cred_preamble()
            + f"$s = New-PSSession -ComputerName {_ps_quote(GUEST_IP)} -Credential $cred; "
            + "try { "
            + f"Copy-Item -LiteralPath {_ps_quote(guest_path)} -Destination {_ps_quote(host_path)} -FromSession $s -Force; "
            + "Write-Output 'TRANSFER_OK' "
            + "} finally { Remove-PSSession -Session $s -ErrorAction SilentlyContinue }"
        )

    res = _run_host_ps(host_script, timeout_sec=120)
    res["direction"] = d
    res["host_path"] = host_path
    res["guest_path"] = guest_path
    return json.dumps(res, ensure_ascii=False, indent=2)


def collect_guest_hwid_audit(label: str) -> dict[str, Any]:
    """Collect hardware & OS identifier snapshot from Guest and diff against clean_baseline."""
    safe_label = _sanitize_label(label)
    guest_ps = r"""
$bios = Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SerialNumber, SMBIOSBIOSVersion, Version
$board = Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer, Product, SerialNumber, Version
$csp = Get-CimInstance Win32_ComputerSystemProduct | Select-Object Vendor, Name, IdentifyingNumber, UUID
$disks = @(Get-CimInstance Win32_DiskDrive | Select-Object DeviceID, Model, SerialNumber, InterfaceType, Size)
$nics = @(Get-NetAdapter | Select-Object Name, InterfaceDescription, MacAddress, Status)
$volC = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" | Select-Object DeviceID, VolumeName, VolumeSerialNumber
$machineGuid = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -ErrorAction SilentlyContinue).MachineGuid
$hostname = $env:COMPUTERNAME
[PSCustomObject]@{
  hostname = $hostname
  bios = $bios
  baseboard = $board
  computer_system_product = $csp
  disks = $disks
  nics = $nics
  volume_c = $volC
  machine_guid = $machineGuid
} | ConvertTo-Json -Depth 5
"""
    host_script = (
        _guest_cred_preamble()
        + f"Invoke-Command -ComputerName {_ps_quote(GUEST_IP)} -Credential $cred -ScriptBlock {{ "
        + guest_ps
        + " }"
    )
    res = _run_host_ps(host_script, timeout_sec=45)
    if res.get("returncode") != 0:
        return {"error": "Failed to query guest HWID", "detail": res}

    data = json.loads(res["stdout"])
    data["captured_at"] = datetime.now(timezone.utc).isoformat()
    data["label"] = safe_label

    BASELINES_DIR.mkdir(parents=True, exist_ok=True)
    out_file = BASELINES_DIR / f"{safe_label}.json"
    out_file.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    baseline_file = BASELINES_DIR / "clean_baseline.json"
    diffs: list[dict[str, Any]] = []
    if safe_label != "clean_baseline" and baseline_file.exists():
        base_data = json.loads(baseline_file.read_text(encoding="utf-8"))
        for key in ["hostname", "bios", "baseboard", "computer_system_product", "disks", "nics", "volume_c", "machine_guid"]:
            if base_data.get(key) != data.get(key):
                diffs.append({"field": key, "baseline": base_data.get(key), "current": data.get(key)})

    return {
        "saved_to": str(out_file),
        "data": data,
        "diff_against_clean_baseline": diffs if safe_label != "clean_baseline" else "N/A (is baseline)",
    }


@mcp.tool()
def guest_hwid_audit(label: str) -> str:
    """Collect Guest hardware/OS identifiers (BIOS, BaseBoard, Disk, UUID, MAC, VolumeSerial, MachineGuid), save JSON, and diff against clean_baseline.json."""
    return json.dumps(collect_guest_hwid_audit(label), ensure_ascii=False, indent=2)


@mcp.tool()
def pcap_capture(action: str, label: str = "capture", display_filter: str = "") -> str:
    """Manage out-of-band tshark packet capture on host VMnet1.

    action: start | stop | summary
    """
    act = action.strip().lower()
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    safe_label = _sanitize_label(label)

    if act == "start":
        if CAPTURE_STATE_FILE.exists():
            state = json.loads(CAPTURE_STATE_FILE.read_text(encoding="utf-8"))
            if state.get("pid") and _is_pid_alive(state["pid"]):
                return json.dumps({"error": "A tshark capture is already running", "state": state}, indent=2)

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        pcap_path = CAPTURES_DIR / f"{safe_label}_{ts}.pcapng"
        proc = subprocess.Popen(
            [str(TSHARK_EXE), "-i", VMNET1_IFACE, "-w", str(pcap_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        time.sleep(1.0)
        state = {
            "pid": proc.pid,
            "pcap_path": str(pcap_path),
            "started_at": datetime.now(timezone.utc).isoformat(),
            "running": _is_pid_alive(proc.pid),
        }
        CAPTURE_STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        return json.dumps(state, ensure_ascii=False, indent=2)

    if act == "stop":
        if not CAPTURE_STATE_FILE.exists():
            return json.dumps({"status": "no_active_capture"})
        state = json.loads(CAPTURE_STATE_FILE.read_text(encoding="utf-8"))
        pid = state.get("pid")
        killed = _kill_pid(pid) if pid else True
        state["running"] = False
        state["stopped_at"] = datetime.now(timezone.utc).isoformat()
        state["killed"] = killed
        CAPTURE_STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        return json.dumps(state, ensure_ascii=False, indent=2)

    if act == "summary":
        pcap_target: Path | None = None
        if CAPTURE_STATE_FILE.exists():
            state = json.loads(CAPTURE_STATE_FILE.read_text(encoding="utf-8"))
            p = Path(state.get("pcap_path", ""))
            if p.exists():
                pcap_target = p
        if pcap_target is None:
            files = sorted(CAPTURES_DIR.glob("*.pcap*"), key=lambda x: x.stat().st_mtime, reverse=True)
            if files:
                pcap_target = files[0]
        if pcap_target is None or not pcap_target.exists():
            return json.dumps({"error": "No pcapng capture file found in captures directory"})

        args = [str(TSHARK_EXE), "-r", str(pcap_target), "-c", "100"]
        if display_filter.strip():
            args.extend(["-Y", display_filter.strip()])
        res = _run_subprocess(args, timeout_sec=30)
        res["pcap_path"] = str(pcap_target)
        return json.dumps(res, ensure_ascii=False, indent=2)

    return json.dumps({"error": f"Unsupported action '{action}'"})


@mcp.tool()
def net_responder_control(action: str, tail_lines: int = 50) -> str:
    """Control the local Host-Only DNS + HTTP NCSI responder.

    action: start | stop | status | logs
    """
    act = action.strip().lower()
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)

    if act == "start":
        if RESPONDER_PID_FILE.exists():
            try:
                old_pid = int(RESPONDER_PID_FILE.read_text(encoding="utf-8").strip())
                if _is_pid_alive(old_pid):
                    return json.dumps({"status": "already_running", "pid": old_pid})
            except ValueError:
                pass
        proc = subprocess.Popen(
            [
                str(VENV_PYTHON),
                str(NET_RESPONDER_SCRIPT),
                "--bind",
                HOST_BIND_IP,
                "--log",
                str(RESPONDER_LOG_FILE),
                "--pid",
                str(RESPONDER_PID_FILE),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        time.sleep(1.0)
        alive = _is_pid_alive(proc.pid)
        return json.dumps({"status": "started" if alive else "failed", "pid": proc.pid, "log_file": str(RESPONDER_LOG_FILE)}, indent=2)

    if act == "stop":
        if not RESPONDER_PID_FILE.exists():
            return json.dumps({"status": "not_running"})
        try:
            pid = int(RESPONDER_PID_FILE.read_text(encoding="utf-8").strip())
        except ValueError:
            pid = 0
        killed = _kill_pid(pid) if pid else False
        if RESPONDER_PID_FILE.exists():
            RESPONDER_PID_FILE.unlink(missing_ok=True)
        return json.dumps({"status": "stopped" if killed else "not_found", "pid": pid})

    if act == "status":
        pid = None
        alive = False
        if RESPONDER_PID_FILE.exists():
            try:
                pid = int(RESPONDER_PID_FILE.read_text(encoding="utf-8").strip())
                alive = _is_pid_alive(pid)
            except ValueError:
                pass
        line_count = 0
        if RESPONDER_LOG_FILE.exists():
            with RESPONDER_LOG_FILE.open("r", encoding="utf-8", errors="replace") as f:
                line_count = sum(1 for _ in f)
        return json.dumps({"running": alive, "pid": pid, "log_file": str(RESPONDER_LOG_FILE), "log_lines": line_count}, indent=2)

    if act == "logs":
        if not RESPONDER_LOG_FILE.exists():
            return json.dumps({"logs": [], "message": "Log file does not exist yet"})
        n = max(1, min(int(tail_lines), 200))
        lines = RESPONDER_LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
        return json.dumps({"total_lines": len(lines), "tail": lines[-n:]}, ensure_ascii=False, indent=2)

    return json.dumps({"error": f"Unsupported action '{action}'"})


@mcp.tool()
def static_pe_triage(file_path: str) -> str:
    """Inspect a host-side PE file (hashes, DIE packer scan, sections, imports)."""
    target = Path(file_path)
    if not target.is_file():
        return json.dumps({"error": f"File not found: {file_path}"})

    raw = target.read_bytes()
    result: dict[str, Any] = {
        "file_path": str(target),
        "size_bytes": len(raw),
        "md5": hashlib.md5(raw).hexdigest(),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }

    if DIEC_EXE.exists():
        die_res = _run_subprocess([str(DIEC_EXE), str(target)], timeout_sec=30)
        result["diec"] = die_res.get("stdout", "").strip()

    try:
        pe = pefile.PE(data=raw, fast_load=False)
        sections = [
            {
                "name": sec.Name.rstrip(b"\x00").decode("ascii", errors="replace"),
                "virtual_address": hex(sec.VirtualAddress),
                "virtual_size": hex(sec.Misc_VirtualSize),
                "raw_size": hex(sec.SizeOfRawData),
                "entropy": round(sec.get_entropy(), 3),
            }
            for sec in pe.sections
        ]
        imports: dict[str, list[str]] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT[:30]:
                dll = entry.dll.decode("ascii", errors="replace")
                funcs = [
                    (imp.name.decode("ascii", errors="replace") if imp.name else f"ord_{imp.ordinal}")
                    for imp in entry.imports[:40]
                ]
                imports[dll] = funcs
        result["pe"] = {
            "machine": hex(pe.FILE_HEADER.Machine),
            "timestamp_utc": datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, tz=timezone.utc).isoformat(),
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "subsystem": pe.OPTIONAL_HEADER.Subsystem,
            "sections": sections,
            "imports_sample": imports,
        }
        pe.close()
    except Exception as exc:  # noqa: BLE001
        result["pe_error"] = str(exc)

    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def volatility_run(image_path: str, plugin: str, extra_args: str = "") -> str:
    """Run a Volatility 3 plugin against a .vmem/.dmp image, save full report, and return a 120-line preview."""
    img = Path(image_path)
    if not img.is_file():
        return json.dumps({"error": f"Image file not found: {image_path}"})
    if not VOL_EXE.exists():
        return json.dumps({"error": f"vol.exe not found at {VOL_EXE}"})

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    args = [str(VOL_EXE), "-f", str(img), plugin.strip()]
    if extra_args.strip():
        args.extend(shlex.split(extra_args, posix=False))

    res = _run_subprocess(args, timeout_sec=180)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_plug = _sanitize_label(plugin)
    report_path = REPORTS_DIR / f"{_sanitize_label(img.stem)}_{safe_plug}_{ts}.txt"
    full_text = res.get("stdout", "") + ("\n--- STDERR ---\n" + res.get("stderr", "") if res.get("stderr") else "")
    report_path.write_text(full_text, encoding="utf-8")

    preview_lines = full_text.splitlines()[:120]
    return json.dumps(
        {
            "returncode": res.get("returncode"),
            "report_path": str(report_path),
            "total_lines": len(full_text.splitlines()),
            "preview_first_120_lines": "\n".join(preview_lines),
        },
        ensure_ascii=False,
        indent=2,
    )


_MEMPROCFS_DLL_ADDED = False


def _open_vmm(image_path: str, enable_symbolserver: bool = False):
    """Open a MemProcFS Vmm instance without requiring any Dokany mount driver."""
    global _MEMPROCFS_DLL_ADDED
    if not MEMPROCFS_DIR.is_dir():
        raise FileNotFoundError(f"MemProcFS directory not found: {MEMPROCFS_DIR}")
    if not _MEMPROCFS_DLL_ADDED:
        os.add_dll_directory(str(MEMPROCFS_DIR))
        if str(MEMPROCFS_DIR) not in sys.path:
            sys.path.insert(0, str(MEMPROCFS_DIR))
        _MEMPROCFS_DLL_ADDED = True
    import memprocfs  # type: ignore[import-not-found]

    args = ["-device", str(image_path), "-disable-python"]
    if not enable_symbolserver:
        args.append("-disable-symbolserver")
    return memprocfs, memprocfs.Vmm(args)


def _vfs_read_bytes(vmm: Any, vfs_path: str, max_bytes: int) -> bytes:
    """Read a MemProcFS virtual file in 1 MB chunks using its VFS size metadata when available."""
    norm = "/" + vfs_path.strip().lstrip("/")
    parent, _, name = norm.rpartition("/")
    parent = parent or "/"
    target_size: int | None = None
    try:
        listing = vmm.vfs.list(parent)
        if name in listing and not listing[name].get("f_isdir", False):
            target_size = int(listing[name].get("size", 0))
    except Exception:  # noqa: BLE001
        target_size = None

    limit = min(target_size, max_bytes) if target_size is not None and target_size > 0 else max_bytes
    if target_size == 0:
        return b""

    buf = bytearray()
    offset = 0
    chunk_sz = 1024 * 1024
    while offset < limit:
        to_read = min(chunk_sz, limit - offset)
        chunk = vmm.vfs.read(norm, to_read, offset)
        if not chunk:
            break
        buf.extend(chunk)
        offset += len(chunk)
        if len(chunk) < to_read:
            break
    return bytes(buf)


@mcp.tool()
def memprocfs_inspect(
    image_path: str,
    action: str,
    target: str = "/",
    output_file: str = "",
    enable_symbolserver: bool = False,
) -> str:
    """Inspect .vmem/.dmp memory via MemProcFS native VFS & page-table translator (no Dokany driver needed).

    action:
      - pslist: list processes with pid/ppid/name/state/is_wow64
      - vfs_list: list VFS directory (e.g. '/', '/sys/drivers', '/pid/1234/modules', '/pid/1234/vadd')
      - vfs_read_text: read VFS text file (e.g. '/sys/drivers/driver_irp.txt'), save to reports/, return preview
      - vfs_extract: extract VFS binary file (e.g. '/pid/1234/modules/app.exe/pefile.dll') to guest_drop/
      - dump_module: dump reconstructed PE for '<pid_or_name>:<module>' or 'kernel:<driver.sys>'
    """
    img = Path(image_path)
    if not img.is_file():
        return json.dumps({"error": f"Image file not found: {image_path}"})

    act = action.strip().lower()
    vmm = None
    try:
        memprocfs, vmm = _open_vmm(str(img), enable_symbolserver=enable_symbolserver)

        if act == "pslist":
            procs = [
                {
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "name": p.name,
                    "fullname": p.fullname,
                    "state": p.state,
                    "is_wow64": p.is_wow64,
                }
                for p in vmm.process_list()
            ]
            return json.dumps({"count": len(procs), "processes": procs}, ensure_ascii=False, indent=2)

        if act == "vfs_list":
            vfs_path = "/" + target.strip().lstrip("/") if target.strip() else "/"
            listing = vmm.vfs.list(vfs_path)
            entries = sorted(
                [
                    {"name": k, "size": int(v.get("size", 0)), "f_isdir": bool(v.get("f_isdir", False))}
                    for k, v in listing.items()
                ],
                key=lambda x: (not x["f_isdir"], x["name"].lower()),
            )
            return json.dumps(
                {"path": vfs_path, "count": len(entries), "entries": entries[:300], "truncated": len(entries) > 300},
                ensure_ascii=False,
                indent=2,
            )

        if act == "vfs_read_text":
            raw = _vfs_read_bytes(vmm, target, max_bytes=8 * 1024 * 1024)
            text = raw.decode("utf-8", errors="replace")
            REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            out_path = (
                Path(output_file)
                if output_file.strip()
                else REPORTS_DIR / f"{_sanitize_label(img.stem)}_{_sanitize_label(Path(target).name)}_{ts}.txt"
            )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(text, encoding="utf-8")
            return json.dumps(
                {
                    "saved_to": str(out_path),
                    "total_bytes": len(raw),
                    "preview_16kb": text[:16384],
                    "truncated": len(text) > 16384,
                },
                ensure_ascii=False,
                indent=2,
            )

        if act == "vfs_extract":
            raw = _vfs_read_bytes(vmm, target, max_bytes=64 * 1024 * 1024)
            GUEST_DROP_DIR.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            out_path = (
                Path(output_file)
                if output_file.strip()
                else GUEST_DROP_DIR / f"{_sanitize_label(Path(target).name)}_{ts}.bin"
            )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(raw)
            return json.dumps(
                {
                    "saved_to": str(out_path),
                    "size_bytes": len(raw),
                    "md5": hashlib.md5(raw).hexdigest(),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "magic_hex": raw[:4].hex(),
                },
                ensure_ascii=False,
                indent=2,
            )

        if act == "dump_module":
            if ":" not in target:
                return json.dumps({"error": "target must be '<pid_or_procname>:<module_name>' or 'kernel:<driver_name>'"})
            proc_spec, mod_name = [part.strip() for part in target.split(":", 1)]
            if proc_spec.lower() == "kernel":
                proc = vmm.kernel.process
            elif proc_spec.isdigit():
                proc = vmm.process(int(proc_spec))
            else:
                proc = vmm.process(proc_spec)

            matched = next((m for m in proc.module_list() if m.name.lower() == mod_name.lower()), None)
            if matched is None:
                return json.dumps({"error": f"Module '{mod_name}' not found in '{proc.name}' (pid {proc.pid})"})

            raw = b""
            source_method = "memory.read"
            try:
                mod_dir = f"/pid/{proc.pid}/modules/{matched.name}"
                mod_entries = vmm.vfs.list(mod_dir)
                if "pefile.dll" in mod_entries and int(mod_entries["pefile.dll"].get("size", 0)) > 0:
                    raw = _vfs_read_bytes(vmm, f"{mod_dir}/pefile.dll", max_bytes=64 * 1024 * 1024)
                    source_method = "vfs.pefile.dll"
            except Exception:  # noqa: BLE001
                raw = b""

            if not raw:
                raw = proc.memory.read(matched.base, matched.image_size, memprocfs.FLAG_ZEROPAD_ON_FAIL)
                source_method = "memory.read"

            GUEST_DROP_DIR.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            out_path = (
                Path(output_file)
                if output_file.strip()
                else GUEST_DROP_DIR / f"{_sanitize_label(proc.name)}_{_sanitize_label(matched.name)}_{ts}.bin"
            )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(raw)
            return json.dumps(
                {
                    "saved_to": str(out_path),
                    "source_method": source_method,
                    "pid": proc.pid,
                    "process_name": proc.name,
                    "module": matched.name,
                    "base": hex(matched.base),
                    "image_size": matched.image_size,
                    "size_bytes": len(raw),
                    "md5": hashlib.md5(raw).hexdigest(),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "magic_hex": raw[:4].hex(),
                },
                ensure_ascii=False,
                indent=2,
            )

        return json.dumps({"error": f"Unsupported action '{action}'"})
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"error": str(exc)}, ensure_ascii=False, indent=2)
    finally:
        if vmm is not None:
            try:
                vmm.close()
            except Exception:  # noqa: BLE001
                pass


@mcp.tool()
def kd_remote_cmd(commands: str, remote: str = "tcp:server=127.0.0.1,port=5005", timeout_sec: int = 30) -> str:
    """Send commands to an active WinDbg -server session via kd.exe -remote and detach cleanly with Ctrl+B."""
    if not KD_EXE.exists():
        return json.dumps({"error": f"kd.exe not found at {KD_EXE}"})

    cmd_lines = [line.strip() for line in commands.splitlines() if line.strip()]
    # Send Ctrl+B (0x02) + newline to detach only this remote client without stopping the server
    payload = ("\r\n".join(cmd_lines) + "\r\n\x02\r\n").encode("utf-8")
    res = _run_subprocess([str(KD_EXE), "-remote", remote], timeout_sec=timeout_sec, stdin_bytes=payload)
    return json.dumps(res, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
