# Troubleshooting

## Where to look

| Source | What it holds |
|---|---|
| Transcripts `SPSWakeUP_script_<date>.log` and `SPSWakeUP-pwsh_<date>.log` | The output of a run started with `-Transcript $true`: the first log is the launcher (Windows PowerShell 5.1), the second one the PowerShell 7 worker, which has its own transcript. Written in the script folder. |
| Event log `SPSWakeUp` | One entry for each error and one summary for each run. The **source** tells the step (`SPSWakeUP`, `Invoke-SPSAllSite`, `Invoke-SPSAdminSite`, `Invoke-SPSAdminWarmUp`, `Invoke-SPSWebRequest`, `Add-SPSSheduledTask`, `Remove-SPSSheduledTask`, `Initialize Module`, `Server MinRole`). |
| Task Scheduler | `SharePoint` folder, task `SPSWakeUP`: last run time and last result. |
| `SPSWakeUp_urls.json` | The URLs collected by the last run (phase 1). |
| HOSTS file | The `127.0.0.1` entries added, and the `.copy` backups next to it. |

To read the event log:

```powershell
Get-WinEvent -LogName SPSWakeUp -MaxEvents 20 | Format-List TimeCreated, ProviderName, LevelDisplayName, Message
```

## The script stops at once

| Message | Cause |
|---|---|
| `Administrator rights are required` | The console is not elevated. Run PowerShell as administrator. |
| `The SharePointServer module is not available` | The server is not SharePoint Server Subscription Edition, or the module is missing. For 2016 and 2019, see [Legacy versions](Legacy-versions). |
| `You run this script on server with Search MinRole` | Search servers are not supported. Install on a WFE server. |

## 503 Server Unavailable on one URL

Some service application endpoints answer only on some MinRoles (for example the Topology service is on Application and Search servers, not on a WFE). The topology URL is not warmed up since 4.0.1 (issue #20). A 503 on another URL means the service behind it is not started on this server.

## No Central Admin service instance on the server

The PowerShell 5.1 path warms up Central Administration only if the `WSS_Administration` service instance (Central Administration) runs on the server. The check does not depend on the language of the server since 4.0.1 (issue #22). Check the service instance:

```powershell
Get-SPServiceInstance -Server $env:COMPUTERNAME | Where-Object { $_.Name -eq 'WSS_Administration' }
```

## Internet Explorer first-run wizard

The wizard blocks `Invoke-WebRequest` when it is not completed for the account. SPSWakeUp sets `DisableFirstRunCustomize` for the account at each run since 4.1.0 (issue #32). If a Group Policy overwrites the value, set it with the policy too.

## `Login failed for user 'NT AUTHORITY\ANONYMOUS LOGON'`

It appears when the task runs and SQL Server cannot authenticate the account with **Kerberos** (double hop). Check the SPN of the SQL Server service account (`setspn -L <account>`) and register the missing one. The script works interactively but fails as a task in this case (issue #41).

## 401 Unauthorized on the sites

- The account of the task has no read access. Install again, or add the `SPSWakeUP Account` policy by hand.
- The loopback check is active and the host name is not in `BackConnectionHostNames`. SPSWakeUp adds it at each run. If the value was just added, restart the `IISAdmin` service or the server. A Group Policy may reset the value. See [How it works](How-it-works#loopback-check).
- The host name is not in the HOSTS file. Only the ports 80 and 443 are supported. A web application on another port is not added to the file and a warning is written.

## Nothing is warmed up with SSL offloading

SPSWakeUp reads the IIS bindings of the Default zone to choose HTTP or HTTPS. If the site answers only on one of them, check the bindings in IIS and in **Alternate Access Mappings**. See [How it works](How-it-works#url-scheme-and-ssl-offloading).

## The task does not run

- The folder of the script was moved after the install: install again.
- The password of the account changed: install again with the new password.
- Check **Last Run Result** in the Task Scheduler and the `SPSWakeUp` event log.

## Report a problem

Open an [issue](https://github.com/luigilink/SPSWakeUp/issues/new/choose) with the version, the version of PowerShell, and the transcript log with the server names removed.
