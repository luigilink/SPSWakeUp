# Usage

All the commands run in an **elevated** Windows PowerShell 5.1, from the folder that holds `SPSWakeUP.ps1` and `SPSWakeUp-pwsh.ps1`.

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Action` | `Install`, `Uninstall`, `Default`, `AdminSitesOnly` | `Default` | What the script does. See the table below. |
| `-InstallAccount` | `PSCredential` | none | Account of the scheduled task. Required with `-Action Install`. |
| `-Transcript` | `Boolean` | `$false` | Writes a PowerShell transcript in the script folder. |
| `-LoopbackMode` | `BackConnectionHostNames`, `DisableLoopbackCheck` | `BackConnectionHostNames` | How the loopback check is handled. See [How it works](How-it-works#loopback-check). |
| `-RemoveDisableLoopbackCheck` | `Boolean` | `$false` | Removes `DisableLoopbackCheck` once all the host names are in `BackConnectionHostNames`. |
| `-InformationAction` | `Continue`, `SilentlyContinue` | `Continue` | Common parameter. The progress messages use the information stream and are shown by default. Use `-InformationAction SilentlyContinue` to hide them. The warnings and errors are not affected. |

| Action | Effect |
|---|---|
| `Default` | Warms up Central Administration, the web applications and all the site collections. |
| `AdminSitesOnly` | Warms up Central Administration only. |
| `Install` | Creates the scheduled task and the `SPSWakeUP Account` user policy. |
| `Uninstall` | Removes the scheduled task. |

`SPSWakeUp-pwsh.ps1` is started by `SPSWakeUP.ps1`. You do not need to run it yourself.

## Examples

### Warm up all the sites

```powershell
.\SPSWakeUP.ps1
```

### Warm up Central Administration only

```powershell
.\SPSWakeUP.ps1 -Action AdminSitesOnly
```

### Install the scheduled task

```powershell
.\SPSWakeUP.ps1 -Action Install -InstallAccount (Get-Credential)
```

### Remove the scheduled task

```powershell
.\SPSWakeUP.ps1 -Action Uninstall
```

The `SPSWakeUP Account` policy on the web applications stays in place. Remove it from Central Administration (**Manage web applications**, **User Policy**) if you do not need it any more.

### Write a transcript

```powershell
.\SPSWakeUP.ps1 -Transcript $true
```

The file `SPSWakeUP_script_<yyyy-MM-dd_H-mm>.log` is created in the script folder.

### Keep the previous loopback behavior

```powershell
.\SPSWakeUP.ps1 -LoopbackMode DisableLoopbackCheck
```

### Replace DisableLoopbackCheck with BackConnectionHostNames

```powershell
.\SPSWakeUP.ps1 -RemoveDisableLoopbackCheck $true
```

The value is removed only when all the host names are in `BackConnectionHostNames`. It is kept when the URL discovery failed, and with `-Action AdminSitesOnly`.

### Preview the loopback change

```powershell
.\SPSWakeUP.ps1 -RemoveDisableLoopbackCheck $true -WhatIf
```

The registry changes are listed but not applied, and the warm-up is skipped.

The scheduled task runs the script without parameter. To use these parameters in the task, add them to the arguments of its action.

## Output

For each URL, the script writes the URL, the time in seconds and the HTTP status. A summary follows with the number of URLs, the duration, the PowerShell version used, and the memory of each `w3wp.exe` process with its application pool. The same summary goes to the `SPSWakeUp` event log. See [Troubleshooting](Troubleshooting).

If a URL does not answer, the script logs the error and goes on with the next URL (90 seconds timeout for each request).

## Notes

- Test the script in a non-production farm before the first install.
- To update, replace the two scripts. The task keeps the same path, so no reinstall is needed if the folder does not change.
- Without PowerShell 7, the script still works through the PowerShell 5.1 flow.
