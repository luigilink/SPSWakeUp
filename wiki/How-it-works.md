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
   - **Web applications**: the URL of the Default zone of each web application, and the host-named site collections (HSNC).
   - **Site collections**: the URL of each site collection.
4. Writes them to `SPSWakeUp_urls.json` in the script folder.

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

1. Disable the loopback check (`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\DisableLoopbackCheck = 1`).
2. Disable the Internet Explorer first-run wizard (`DisableFirstRunCustomize = 1` in the profile of the account).
3. Add the web applications and the HSNC to the HOSTS file with `127.0.0.1`. The file is first copied to `HOSTS.<date>.copy`. Only ports 80 and 443 are supported.
4. Warm up Central Administration.
5. Open the web session with `AuthUrl`, then warm up the site collections in parallel.
6. Report the time and the status of each URL, then the memory of each `w3wp.exe` process, and write them to the event log.
7. Keep the 10 most recent HOSTS copies and delete the others.

For `-Action AdminSitesOnly`, only Central Administration is warmed up. In the PowerShell 5.1 path, it needs a running `Central Administration` service instance on the server.

The throttle limit is 10 from 8 logical CPUs, otherwise twice the CPU count.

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

- Transcript files `SPSWakeUP_script_<date>.log` are written in the script folder when `-Transcript $true` is used. At the end of such a run, the `.log` files of the folder older than 30 days are deleted.
- The proxy settings are saved in `SPSWakeUP_proxy_backup.json` during the run.
- Events go to the `SPSWakeUp` event log.
