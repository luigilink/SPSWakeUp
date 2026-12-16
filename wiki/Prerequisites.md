# Prerequisites

## Server

- **SharePoint Server Subscription Edition**. The `SharePointServer` PowerShell module must be available on the server.
- A **Web Front End** server. SPSWakeUp stops with a warning when it runs on a server with the **Search MinRole**, and writes a warning in the event log.
- **Windows PowerShell 5.1** (required). The entry script always starts in it.
- **PowerShell 7.x** (optional, recommended). With it the web requests run in parallel in a faster worker. See [Install PowerShell on Windows](https://learn.microsoft.com/en-us/powershell/scripting/install/install-powershell-on-windows).
- The two scripts in the same folder.

SharePoint Server 2016 and 2019 are not supported since 5.0.0. See [Legacy versions](Legacy-versions).

## The account

The account given to `-InstallAccount` runs the scheduled task. It needs:

| Where | Right |
|---|---|
| The server | Member of the local Administrators group. The script runs elevated and stops otherwise. |
| Active Directory | A valid account. The password is checked at install time. |
| SharePoint | Read access to every web application. `-Action Install` adds the `SPSWakeUP Account` Full Read policy for it (claims-aware). |
| SharePoint farm | Able to read the farm configuration with the `SharePointServer` module (the farm account does). |

The password is stored by the Task Scheduler. SPSWakeUp does not keep it anywhere else.

## What SPSWakeUp changes on the server

SPSWakeUp is not read-only. Every run:

- sets the Windows **power plan to High Performance**;
- creates the `SPSWakeUp` **Windows event log** on first use;
- backs up, disables and restores the **proxy settings** of the account while it runs;
- adds the host names of the warm-up to the **BackConnectionHostNames** registry value, so that the requests to the local server are authenticated (or sets **DisableLoopbackCheck** to 1 with `-LoopbackMode DisableLoopbackCheck`);
- sets **DisableFirstRunCustomize** for Internet Explorer in the profile of the account, so that the first-run wizard does not block `Invoke-WebRequest`;
- adds `127.0.0.1` entries to the **HOSTS** file for the web applications and the host-named site collections, after a backup of the file.

See [How it works](How-it-works) for each of them.
