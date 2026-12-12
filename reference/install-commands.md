# Silent installation of catalog packages

`msrc install-command <file> [--title "..."]` and the `install` block in `msrc downloads`
apply these rules. Everything must run elevated. Replace `<file>` with the full path.

| Package | Command | Notes |
| --- | --- | --- |
| `.msu` (Windows cumulative, security-only, SSU, .NET on Win10+) | `wusa.exe "<file>" /quiet /norestart` | Alternative: `dism.exe /Online /Add-Package /PackagePath:"<file>" /Quiet /NoRestart`. DISM is preferred for offline images, WinPE, and where `wusa` is blocked by policy. Combined SSU+LCU packages install with either. |
| `.cab` (SSU, feature on demand, dynamic update) | `dism.exe /Online /Add-Package /PackagePath:"<file>" /Quiet /NoRestart` | Add `/LogPath:"<log>"` to capture CBS output. |
| `.msp` (Office MSI, SQL tools, other MSI products) | `msiexec.exe /p "<file>" /qn /norestart REBOOT=ReallySuppress` | Applies only if the target product is installed. |
| `.msi` | `msiexec.exe /i "<file>" /qn /norestart` | |
| Office 2016/2019/LTSC MSI security update `.exe` | `"<file>" /quiet /norestart` | Self-extracting `.msp` wrapper. `/extract:<dir>` yields the `.msp`. Click-to-Run builds are **not** serviced this way. |
| .NET Framework rollup `.exe` | `"<file>" /q /norestart` | `/quiet` also accepted. .NET (Core/5+) runtime installers: `/install /quiet /norestart`. |
| SQL Server GDR/CU `.exe` | `"<file>" /quiet /IAcceptSQLServerLicenseTerms /Action=Patch /AllInstances` | `/InstanceName=<name>` to target one instance. |
| Exchange Server SU `.exe` | `"<file>" /quiet /norestart` | Run from an elevated prompt (not UAC-prompted from Explorer). |
| Other `.exe` | `"<file>" /quiet /norestart` | Confirm with `"<file>" /?` or the KB article. |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 3010 | success, restart required |
| 1641 | success, restart initiated |
| 2359302 (0x240006) | `WU_S_ALREADY_INSTALLED` (wusa) |
| -2145124329 / 2149842967 (0x80240017) | `WU_E_NOT_APPLICABLE`: wrong SKU/arch/build, prerequisite missing, or superseded (wusa) |
| 1058 | Windows Update service disabled (wusa needs it) |
| -2146498530 (0x800F081E) | `CBS_E_NOT_APPLICABLE` (DISM) |
| 1603 / 1605 / 1642 | msiexec fatal error / product not installed / patch not applicable |

`wusa.exe` writes to the `Setup` event log and `%windir%\Logs\CBS\CBS.log`; DISM to
`%windir%\Logs\DISM\dism.log`; msiexec with `/l*v <log>`.

## Applicability hints from MSRC data

- `fixed_builds` in the CVRF remediation (`10.0.26100.7171`) is the OS build after the
  update; a device at or above that build does not need it.
- `restart_required` from CVRF (`Yes`/`No`/`Maybe`) and `restart_behavior` from the
  catalog ("Can request restart") agree for Windows cumulative updates.
- `supersedence` names the KB this one replaces; the catalog's `superseded_by` lists the
  newer ones. For monthly cumulative updates, always prefer the newest non-preview package
  for the product line.

Sources: Microsoft Learn, "Windows Update Stand-alone Installer (Wusa.exe)";
"DISM Operating System Package Servicing Command-Line Options"; "Standard Installer
Command-Line Options" (msiexec); "Install SQL Server from the Command Prompt";
"Install SQL Server servicing updates"; Office "Command-line switches for Microsoft
Self-Extractor packages".
