"""Silent install command lines for the package types the Update Catalog serves.

These are Microsoft's documented switches for each installer technology; the
product-specific variants (SQL Server, .NET, Office) are heuristics keyed on the
update title and should be confirmed against the KB article before use in
production. Exit-code notes follow reference/install-commands.md.
"""
from __future__ import annotations

import re
from typing import Any, Optional

WUSA_EXIT_CODES = {
    "0": "success", "3010": "success, restart required", "1641": "success, restart initiated",
    "2359302": "0x240006 WU_S_ALREADY_INSTALLED: update already installed",
    "-2145124329": "0x80240017 WU_E_NOT_APPLICABLE: update not applicable to this computer",
    "2149842967": "0x80240017 (unsigned form) not applicable",
    "1058": "Windows Update service disabled",
}
DISM_EXIT_CODES = {"0": "success", "3010": "success, restart required", "-2146498530": "0x800F081E package not applicable",
                   "87": "invalid parameter (check /PackagePath)"}
MSIEXEC_EXIT_CODES = {"0": "success", "3010": "success, restart required", "1641": "success, restart initiated",
                      "1603": "fatal error during installation", "1605": "product not installed (patch target missing)",
                      "1642": "patch not applicable (wrong product/version or already applied)"}


def install_command(file_name: str, title: str = "", *, allow_restart: bool = False,
                    log_path: Optional[str] = None) -> dict[str, Any]:
    name = file_name.rsplit("/", 1)[-1]
    ext = name.lower().rsplit(".", 1)[-1] if "." in name else ""
    t = title.lower()
    q = f'"{name}"'
    restart = "" if allow_restart else " /norestart"
    out: dict[str, Any] = {"file": name, "type": ext, "command": "", "alternatives": [], "notes": [], "exit_codes": {}}

    if ext == "msu":
        out["command"] = f"wusa.exe {q} /quiet{restart}"
        out["alternatives"] = [
            f'dism.exe /Online /Add-Package /PackagePath:{q} /Quiet{" /NoRestart" if not allow_restart else ""}'
            + (f' /LogPath:"{log_path}"' if log_path else ""),
        ]
        out["notes"] = [
            "wusa.exe runs asynchronously under some launchers; wait on the process and read its exit code.",
            "Combined SSU+LCU .msu packages for Windows 10 1809+ / Windows 11 install with either wusa or DISM; "
            "DISM is preferred in offline-servicing and WinPE scenarios.",
            "An expanded .cab inside the .msu can be applied with DISM /Add-Package when wusa is blocked by policy.",
        ]
        out["exit_codes"] = WUSA_EXIT_CODES
    elif ext == "cab":
        out["command"] = f'dism.exe /Online /Add-Package /PackagePath:{q} /Quiet{" /NoRestart" if not allow_restart else ""}'
        out["notes"] = ["Requires an elevated process. For Windows 11 24H2+ checkpoint cumulative updates, the "
                        "catalog .msu is self-contained; .cab is typically used for SSUs, language/feature packs and dynamic updates."]
        out["exit_codes"] = DISM_EXIT_CODES
    elif ext == "msp":
        out["command"] = f"msiexec.exe /p {q} /qn{restart} REBOOT=ReallySuppress" if not allow_restart else f"msiexec.exe /p {q} /qn"
        out["notes"] = ["Applies only when the target MSI product (same product code and lower version) is installed."]
        out["exit_codes"] = MSIEXEC_EXIT_CODES
    elif ext == "msi":
        out["command"] = f"msiexec.exe /i {q} /qn{restart}"
        out["exit_codes"] = MSIEXEC_EXIT_CODES
    elif ext == "exe":
        if "sql server" in t:
            out["command"] = f"{q} /quiet /IAcceptSQLServerLicenseTerms /Action=Patch /AllInstances"
            out["notes"] = ["SQL Server GDR/CU packages. Add /InstanceName=<name> instead of /AllInstances to target one instance.",
                            "Exit code 3010 means a restart is pending; a SQL service restart happens during patching."]
        elif ".net framework" in t or "dotnet" in t or ".net " in t:
            out["command"] = f"{q} /q{restart}"
            out["alternatives"] = [f"{q} /quiet{restart}"]
            out["notes"] = [".NET Framework rollups accept /q or /quiet; .NET (Core) runtime installers accept /install /quiet /norestart."]
        elif any(k in t for k in ("office", "excel", "word", "outlook", "powerpoint", "visio", "project", "sharepoint", "skype", "onenote", "access ", "publisher")):
            out["command"] = f"{q} /quiet{restart}"
            out["alternatives"] = [f"{q} /passive{restart}", f"{q} /extract:<dir>  (then msiexec /p <extracted>.msp /qn)"]
            out["notes"] = ["Office MSI-based security updates are self-extracting .msp wrappers; /quiet /norestart is the documented silent form.",
                            "Click-to-Run (Microsoft 365 Apps) is not serviced by catalog packages; use the Office Deployment Tool or the C2R update channel."]
        elif "exchange" in t:
            out["command"] = f"{q} /quiet /norestart" if not allow_restart else f"{q} /quiet"
            out["notes"] = ["Run from an elevated prompt; Exchange SUs installed from a non-elevated shell can leave services disabled."]
        else:
            out["command"] = f"{q} /quiet{restart}"
            out["alternatives"] = [f"{q} /q{restart}", f"{q} /s", f"{q} /? (list the switches supported by this package)"]
            out["notes"] = ["Generic .exe: confirm the silent switch in the KB article before relying on it."]
        out["exit_codes"] = {"0": "success", "3010": "success, restart required", "other": "see the KB article / installer log"}
    else:
        out["command"] = ""
        out["notes"] = [f"No known silent-install pattern for '.{ext}' files."]
    return out


def kb_from_name(name: str) -> Optional[str]:
    m = re.search(r"kb(\d{6,8})", name, re.I)
    return m.group(1) if m else None
