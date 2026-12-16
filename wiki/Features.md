# Features

## Warm-up

- **Site collections**: opens every site collection of every web application, with parallel `Invoke-WebRequest` calls.
- **Web applications and HSNC**: opens the web applications and the host-named site collections.
- **Central Administration**: opens the home page, the main administration pages (health reports, servers, web applications, service applications, monitoring, backup, security, upgrade and migration, apps, general settings) and the management page of each service application.
- **Authentication**: Windows authentication (Claims, NTLM, Kerberos) and forms-based authentication (FBA). The first request opens a web session that the next requests reuse.
- **Output cache**: warming the pages fills the output cache of the publishing sites.
- **SSL offloading**: the scheme (HTTP or HTTPS) comes from the real IIS bindings of the zone, not from the public URL. See [How it works](How-it-works#url-scheme-and-ssl-offloading).

## Execution

- **Two execution paths**: `SPSWakeUp-pwsh.ps1` (PowerShell 7) when `pwsh` is installed, the PowerShell 5.1 flow of `SPSWakeUP.ps1` otherwise.
- **Throttling**: the number of parallel requests follows the CPU count of the server (10 threads from 8 logical CPUs, otherwise twice the CPU count).
- **Admin rights check**: the script stops when it does not run elevated.
- **MinRole check**: the script stops on a server with the Search MinRole.

## Scheduled task

- Installed and removed by the script (`-Action Install` and `-Action Uninstall`).
- Triggers: daily, at startup and after an IIS reset. See [How it works](How-it-works#scheduled-task).
- The account gets a Full Read user policy on the web applications.

## Server settings

- HOSTS entries to `127.0.0.1` for the web applications and HSNC, with a backup of the file and a cleanup of the old backups (the 10 most recent are kept).
- Loopback check: the host names of the warm-up are added to `BackConnectionHostNames`, or `DisableLoopbackCheck` is set with `-LoopbackMode DisableLoopbackCheck`.
- Internet Explorer first-run wizard disabled for the account.
- Proxy settings disabled during the run, then restored.
- Windows power plan set to High Performance.

See [Prerequisites](Prerequisites#what-spswakeup-changes-on-the-server) for the full list.

## Reporting and logs

- **Event log**: a dedicated `SPSWakeUp` Windows event log, with a source for each step.
- **Memory report**: after the warm-up, the memory used by each `w3wp.exe` process is reported with its application pool name.
- **Transcript**: optional PowerShell transcript in the script folder (one log for the launcher, one for the PowerShell 7 worker). The `.log` files older than 30 days are deleted at the end of a transcript run.

See [Troubleshooting](Troubleshooting).
