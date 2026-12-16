# SPSWakeUp Wiki

**SPSWakeUp** is a PowerShell tool that warms up a SharePoint Server farm. It opens the Central Administration pages and the site collections with web requests, so that the first user does not wait for the application pools to compile their pages.

It is compatible with **SharePoint Server Subscription Edition**.

> SharePoint Server 2016 and 2019 reached end of support on **14 July 2026**.
> Customers still running SharePoint Server 2016 or 2019 must stay on
> [SPSWakeUp v4.2.4](https://github.com/luigilink/SPSWakeUp/releases/tag/v4.2.4).
> See [Legacy versions](Legacy-versions).

> **Important:** install and run SPSWakeUp on the Web Front End (WFE) servers only.
> Do not run it on a server with the Search MinRole.

## Key features

- Warm-up of Central Administration, web applications, host-named site collections (HSNC) and all site collections
- Windows authentication (Claims, NTLM, Kerberos) and forms-based authentication (FBA)
- Parallel web requests: PowerShell 7 when it is installed, PowerShell 5.1 otherwise
- Scheduled task created by the script (daily, at startup and after an IIS reset)
- Works behind SSL offloading (the scheme comes from the IIS bindings)
- Windows Event Log (`SPSWakeUp`) and optional transcript

## Architecture overview

```
 SPSWakeUP.ps1    (entry point, scheduled task)
      |  phase 1: collects the URLs
      v
 SPSWakeUp_urls.json
      |  phase 2: sends the web requests
      +--> SPSWakeUp-pwsh.ps1    (PowerShell 7 worker)
      +--> PowerShell 5.1 flow   (fallback, inside SPSWakeUP.ps1)
```

See [How it works](How-it-works) for the details.

## Pages

- [Getting Started](Getting-Started): download, install, first run
- [Prerequisites](Prerequisites): server role, PowerShell versions, account rights
- [Features](Features): what SPSWakeUp does
- [How it works](How-it-works): the two phases and what is changed on the server
- [Usage](Usage): parameters and examples
- [Troubleshooting](Troubleshooting): logs, event log, usual errors
- [Install without Internet access](Install-without-Internet): offline servers
- [Repository and Build](Repository-and-Build): layout, build, script or module
- [Release Process](Release-Process): how a version is published
- [Legacy versions](Legacy-versions): 3.x and 4.x

## Change log

A full list of changes in each version can be found in the [change log](https://github.com/luigilink/SPSWakeUp/blob/main/CHANGELOG.md).
