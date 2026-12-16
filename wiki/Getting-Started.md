# Getting Started

This page installs SPSWakeUp on a Web Front End server and registers the scheduled task. Read [Prerequisites](Prerequisites) first.

## Download

Two ways:

- **GitHub release**: [download the ZIP of the latest release](https://github.com/luigilink/SPSWakeUp/releases/latest) and extract it in a folder of the server, for example `E:\SCRIPT\SPSWakeUp\`. Use this way on a server without Internet access (see [Install without Internet access](Install-without-Internet)).
- **PowerShell Gallery**: install the two scripts.

```powershell
Install-Script -Name SPSWakeUP -Verbose
Install-Script -Name SPSWakeUp-pwsh -Verbose
```

Both scripts must be in the **same folder**:

- `SPSWakeUP.ps1`
- `SPSWakeUp-pwsh.ps1`

`SPSWakeUP.ps1` is the entry point. If PowerShell 7 is installed, it hands the web requests to `SPSWakeUp-pwsh.ps1`. Otherwise it uses its own PowerShell 5.1 flow.

## Install the scheduled task

Open **Windows PowerShell 5.1 as administrator** on a WFE server and run:

```powershell
.\SPSWakeUP.ps1 -Action Install -InstallAccount (Get-Credential)
```

The account is validated against Active Directory. Then the script:

- creates the scheduled task `SPSWakeUP` in the `SharePoint` folder of the Task Scheduler;
- adds a **Full Read** user policy named `SPSWakeUP Account` on every web application except Central Administration, so that the account can open the sites.

The task runs with the highest privileges and has three triggers: every day at 06:00, 10 minutes after the server starts, and 20 seconds after an IIS reset (event 3201). See [How it works](How-it-works#scheduled-task).

## First run

Start the task from the Task Scheduler, or run the script in an elevated Management Shell:

```powershell
.\SPSWakeUP.ps1 -Transcript:$true
```

Then check the result in the transcript log and in the `SPSWakeUp` event log (see [Troubleshooting](Troubleshooting)).

## Next step

Go to the [Usage](Usage) page for all the parameters.
