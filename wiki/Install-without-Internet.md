# Install without Internet access

For SharePoint servers that cannot reach the Internet or the PowerShell Gallery. Everything needed is in the ZIP of the release.

## What you need

- The ZIP `SPSWakeUp-vX.Y.Z.zip` of the [latest release](https://github.com/luigilink/SPSWakeUp/releases/latest), downloaded on another computer.
- Administrator rights on the WFE server, and the credentials of the account of the task (see [Prerequisites](Prerequisites)).
- Optional: the PowerShell 7 MSI package from Microsoft, to speed up the warm-up. Without it, the PowerShell 5.1 flow is used.

## Steps

1. Copy the ZIP to the server and extract it in a local folder, for example `E:\SCRIPT\SPSWakeUp\`. The folder must hold `SPSWakeUP.ps1` and `SPSWakeUp-pwsh.ps1`. The ZIP also holds this documentation: open `README.html` in a browser to read it offline.
2. If Windows blocks the files downloaded from the Internet, unblock them:

   ```powershell
   Get-ChildItem E:\SCRIPT\SPSWakeUp\*.ps1 | Unblock-File
   ```

3. Open Windows PowerShell as administrator and install the task:

   ```powershell
   E:\SCRIPT\SPSWakeUp\SPSWakeUP.ps1 -Action Install -InstallAccount (Get-Credential)
   ```

4. Check the task `SPSWakeUP` in the `SharePoint` folder of the Task Scheduler.
5. Start the task, then read the `SPSWakeUp` event log (see [Troubleshooting](Troubleshooting)).

## Update

Replace the two scripts in the same folder. The task keeps the same path, so you do not need to install it again. Replace `README.html` and the `docs\` folder as well, to keep the offline documentation in line with the version.

## Remove

```powershell
E:\SCRIPT\SPSWakeUp\SPSWakeUP.ps1 -Action Uninstall
```
