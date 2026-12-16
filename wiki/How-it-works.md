# How it works

SPSWakeUp works in two phases. The first one collects the URLs in Windows PowerShell 5.1, because the SharePoint cmdlets run there. The second one sends the web requests, in PowerShell 7 when it is installed.

```
 SPSWakeUP.ps1  --  phase 1 (PowerShell 5.1)
   - loads the SharePointServer module
   - checks the server is not a Search MinRole
   - collects the URLs
   - writes SPSWakeUp_urls.json
        |
        |  phase 2
        +--> pwsh found       : SPSWakeUp-pwsh.ps1 (PowerShell 7, parallel requests)
        +--> pwsh not found   : PowerShell 5.1 flow (Invoke-SPSAdminSite, Invoke-SPSAllSite)
```

## Phase 1: collect the URLs

The main script, in PowerShell 5.1:

1. Starts as administrator, sets the High Performance power plan and starts the transcript when `-Transcript $true` is used.
2. Loads the `SharePointServer` module and stops on a server with the Search MinRole.
3. Collects the URLs:
   - **Central Administration**: the home page, the usual administration pages and the management link of each service application.
   - **Web applications**: the URL of the Default zone of each web application, and the host-named site collections (HSNC). A URL whose host name is the name of a farm server, or its FQDN, is not added to the HOSTS file.
   - **Site collections**: the URL of each site collection.
4. Writes them to `SPSWakeUp_urls.json` in the script folder.
5. Configures the loopback check, once, for the host names of Central Administration, the web applications and the HSNC. See [Loopback check](#loopback-check).

### URL scheme and SSL offloading

With SSL offloading, the public URL of a web application is HTTPS, but the server only listens in HTTP. The script reads the IIS bindings of the zone: if there is an HTTP binding, the warm-up uses HTTP, otherwise HTTPS. The host header and the path of the public URL are kept.

### The JSON file

`SPSWakeUp_urls.json` is the hand-off between the two phases. It holds:

| Property | Content |
|---|---|
| `Action` | `Default` or `AdminSitesOnly` |
| `GeneratedAt` | Date of the file |
| `ThrottleLimit` | Number of parallel requests |
| `AdminUrls` | URLs of Central Administration |
| `SiteUrls` | URLs of the site collections |
| `WebAppUrls` | URLs of the web applications |
| `HostEntries` | Host names to add to the HOSTS file |
| `AuthUrl` | URL used to open the web session |

## Phase 2: warm-up

The main script looks for `pwsh` (in the `PATH`, then in `C:\Program Files\PowerShell\7\pwsh.exe`) and for `SPSWakeUp-pwsh.ps1` in its own folder.

- **Both found**: it runs `pwsh -ExecutionPolicy Bypass -File SPSWakeUp-pwsh.ps1 -Action <action> -InputJsonPath <json>` and waits for it. The worker reads the JSON file and sends the requests with `ForEach-Object -Parallel`.
- **Otherwise**: it backs up and disables the proxy settings, runs the warm-up itself with runspaces, then restores the proxy settings.

For `-Action Default`, in both paths:

1. Configure the loopback check. See [Loopback check](#loopback-check).
2. Disable the Internet Explorer first-run wizard (`DisableFirstRunCustomize = 1` in the profile of the account).
3. Add the web applications and the HSNC to the HOSTS file with `127.0.0.1`. The file is first copied to `HOSTS.<date>.copy`. Only ports 80 and 443 are supported.
4. Warm up Central Administration.
5. Open the web session with `AuthUrl`, then warm up the site collections in parallel.
6. Report the time and the status of each URL, then the memory of each `w3wp.exe` process, and write them to the event log.
7. Keep the 10 most recent HOSTS copies and delete the others.

For `-Action AdminSitesOnly`, only Central Administration is warmed up. In the PowerShell 5.1 path, it needs a running `Central Administration` service instance on the server.

The throttle limit is 10 from 8 logical CPUs, otherwise twice the CPU count.

## Loopback check

When a request to the local server uses a host name that is not the name of the server, Windows answers 401 (loopback check). SPSWakeUp handles it before the warm-up, with `-LoopbackMode`:

| Mode | Registry | Effect |
|---|---|---|
| `BackConnectionHostNames` (default) | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\BackConnectionHostNames` (multi-string) | Only the host names of the warm-up are allowed. |
| `DisableLoopbackCheck` | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\DisableLoopbackCheck = 1` | The loopback check is disabled for all the host names (previous behavior). |

With `BackConnectionHostNames`:

- The names come from Central Administration, the web applications and the HSNC, without the port.
- The name of the server and its FQDN are skipped. Central Administration is often `http://<server name>:5555`.
- Only the missing names are added. The existing ones are kept.
- When names are added, a warning is written to the console and to the event log. Microsoft documents a restart of the `IISAdmin` service (KB896861) or of the server (KB926642) after the change. The script does not restart anything.
- If `DisableLoopbackCheck` is already set to 1, the script writes a warning and leaves it. With `-RemoveDisableLoopbackCheck $true`, the value is removed only when all the names are in `BackConnectionHostNames`. It is kept when the URL discovery failed, and with `-Action AdminSitesOnly`. Use `-WhatIf` to preview the change.

## Scheduled task

`-Action Install` creates the task `SPSWakeUP` in the `SharePoint` folder of the Task Scheduler:

| Setting | Value |
|---|---|
| Run as | The `-InstallAccount`, with the highest privileges |
| Program | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Arguments | `-ExecutionPolicy Bypass -File "<path>\SPSWakeUP.ps1"` |
| Trigger 1 | Every day at 06:00 |
| Trigger 2 | 10 minutes after the server starts |
| Trigger 3 | 20 seconds after an IIS reset (System event 3201) |

It also adds the Full Read policy `SPSWakeUP Account` on the web applications. `-Action Uninstall` removes the task and leaves the policy in place.

The task starts the script from its folder. Do not move the folder after the install, or install again.

## Logs and cleanup

- Transcript files `SPSWakeUP_script_<date>.log` (launcher) and `SPSWakeUP-pwsh_<date>.log` (PowerShell 7 worker, which has its own transcript) are written in the script folder when `-Transcript $true` is used. At the end of such a run, the `.log` files of the folder older than 30 days are deleted.
- The proxy settings are saved in `SPSWakeUP_proxy_backup.json` during the run.
- Events go to the `SPSWakeUp` event log.
