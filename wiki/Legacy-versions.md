# Legacy versions

## SharePoint Server 2016 and 2019

SharePoint Server 2016 and 2019 reached end of support on **14 July 2026**. SPSWakeUp **5.0.0** and later support SharePoint Server Subscription Edition only.

For a farm on 2016 or 2019, stay on [**v4.2.4**](https://github.com/luigilink/SPSWakeUp/releases/tag/v4.2.4), the last version with the PSSnapin path. Its documentation is in the `wiki` folder of that tag.

## Versions 4.x

The 4.x versions use the `-Action` parameter (`Install`, `Uninstall`, `Default`, `AdminSitesOnly`):

```powershell
.\SPSWakeUP.ps1 -Action Install -InstallAccount (Get-Credential)
```

From 4.2.0, the warm-up runs in a PowerShell 7 worker (`SPSWakeUp-pwsh.ps1`) when `pwsh` is installed, with a PowerShell 5.1 fallback. See the [change log](https://github.com/luigilink/SPSWakeUp/blob/main/CHANGELOG.md) for each change.

## Versions 3.x

The 3.x versions do not have the `-Action` parameter. They use switches:

| Parameter | Description |
|---|---|
| `-Install` | Adds the script in the Task Scheduler. Needs `-InstallAccount`. |
| `-Uninstall` | Removes the script from the Task Scheduler. |
| `-InstallAccount` | Account of the scheduled task. |
| `-AllSites` | Warms up the site collections. |
| `-AdminSites` | Warms up Central Administration. |
| `-Transcript` | Starts the PowerShell transcript. |

```powershell
.\SPSWakeUp.ps1 -Install -InstallAccount (Get-Credential)
.\SPSWakeUp.ps1 -AllSites:$true
.\SPSWakeUp.ps1 -AdminSites:$true
.\SPSWakeUp.ps1 -Uninstall
```

The 3.x script was published to the PowerShell Gallery as `SPSWakeUP`. These versions are no longer maintained.
