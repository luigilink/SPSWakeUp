#Requires -Version 7.0
<#PSScriptInfo
    .VERSION {{Version}}

    .GUID 3cd095b3-7b4e-5a2f-ad8e-4f6a2b9c1d5e

    .AUTHOR luigilink (Jean-Cyril DROUHIN)

    .COPYRIGHT

    .TAGS
    script powershell sharepoint warmup

    .LICENSEURI
    https://github.com/luigilink/SPSWakeUp/blob/main/LICENSE

    .PROJECTURI
    https://github.com/luigilink/SPSWakeUp

    .ICONURI

    .EXTERNALMODULEDEPENDENCIES

    .REQUIREDSCRIPTS

    .EXTERNALSCRIPTDEPENDENCIES

    .RELEASENOTES

    .PRIVATEDATA
#>

<#
    .SYNOPSIS
    SPSWakeUP PS7 runner script (PowerShell 7.x only)

    .DESCRIPTION
    Reads the URL JSON file produced by SPSWakeUP.ps1 and warms up all
    SharePoint site collections using parallel Invoke-WebRequest calls
    (ForEach-Object -Parallel, available in PowerShell 7+).
    The script will exit immediately if the JSON file does not exist.

    .PARAMETER InputJsonPath
    Full path to the JSON file written by SPSWakeUP.ps1.
    Defaults to SPSWakeUp_urls.json in the script folder.

    .PARAMETER Action
    Default        : Warm up admin pages + all site collections
    AdminSitesOnly : Warm up central administration pages only

    .PARAMETER Transcript
    Set to $true to enable transcript logging.

    .EXAMPLE
    pwsh -File SPSWakeUp-pwsh.ps1
    pwsh -File SPSWakeUp-pwsh.ps1 -Action AdminSitesOnly
    pwsh -File SPSWakeUp-pwsh.ps1 -InputJsonPath C:\Temp\urls.json

    .NOTES
    FileName:   SPSWakeUp-pwsh.ps1
    Authors:    luigilink (Jean-Cyril DROUHIN)

    Date:       September 01, 2026
    Version:    {{Version}}
    Licence:    MIT License

    .LINK
    https://spjc.fr/
    https://github.com/luigilink/spswakeup
#>
[CmdletBinding()]
param
(
    [Parameter(Position = 1)]
    [System.String]
    $InputJsonPath,

    [Parameter(Position = 2)]
    [ValidateSet('Default', 'AdminSitesOnly', IgnoreCase = $true)]
    [System.String]
    $Action = 'Default',

    [Parameter(Position = 3)]
    [System.Boolean]
    $Transcript = $false
)

#region Initialization
$spsWakeupVersion = '{{Version}}'

# Progress messages use the information stream: shown unless -InformationAction says otherwise
if (-not $PSBoundParameters.ContainsKey('InformationAction')) {
    $InformationPreference = 'Continue'
}

Clear-Host

if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] 'Administrator')) {
    Throw 'Administrator rights are required. Please re-run this script as an Administrator.'
}

if ([string]::IsNullOrEmpty($InputJsonPath)) {
    $InputJsonPath = Join-Path -Path $PSScriptRoot -ChildPath 'SPSWakeUp_urls.json'
}

# Exit immediately if the JSON file does not exist
if (-not (Test-Path -Path $InputJsonPath)) {
    Write-Warning "JSON file not found: $InputJsonPath"
    Write-Warning 'Run SPSWakeUP.ps1 first to generate the URL data file.'
    Exit 1
}

if ($Transcript) {
    $pathLogFile = Join-Path -Path $PSScriptRoot -ChildPath ('SPSWakeUP-pwsh_' + (Get-Date -Format yyyy-MM-dd_H-mm) + '.log')
    Start-Transcript -Path $pathLogFile -IncludeInvocationHeader
}
#endregion

#region SPSWakeUp.Common
Import-Module -Name (Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'SPSWakeUp.Common\SPSWakeUp.Common.psd1') -Force
# A module does not see the preference variables of the script: pass the value on
& (Get-Module -Name SPSWakeUp.Common) { param($Preference) Set-Variable -Name InformationPreference -Value $Preference -Scope 1 } $InformationPreference
#endregion

#region main
Write-Information '======================================================'
Write-Information "SPSWakeUp-WarmUp v$spsWakeupVersion - SharePoint warm-up"
Write-Information "Action     : $Action"
Write-Information "Input JSON : $InputJsonPath"
Write-Information '======================================================'

# Read and validate JSON
try {
    $jsonData = Get-Content -Path $InputJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Write-Information "JSON generated at : $($jsonData.GeneratedAt)"
    Write-Information "JSON action       : $($jsonData.Action)"
}
catch {
    Write-Error "Failed to read JSON file: $InputJsonPath. Exception: $($_.Exception.Message)"
    Exit 1
}

# Validate the Admin URLs before changing the proxy settings
if ($Action -eq 'AdminSitesOnly' -and @($jsonData.AdminUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -eq 0) {
    Write-Warning 'No Admin URLs found in JSON file. Exiting.'
    Exit 1
}

# Backup and disable proxy settings
Set-SPSProxySetting -Action 'Backup' -BackupFile "$PSScriptRoot\SPSWakeUP_proxy_backup.json"
Set-SPSProxySetting -Action 'Disable'

# Disable IE First Run
Disable-IEFirstRun

switch ($Action) {
    'AdminSitesOnly' {
        $adminUrls = @($jsonData.AdminUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

        Invoke-SPSAdminWarmUp -AdminUrls $adminUrls
    }

    Default {
        $hostsFile     = "$env:windir\System32\drivers\etc\HOSTS"
        $hostsFileCopy = $hostsFile + '.' + (Get-Date -UFormat '%y%m%d%H%M%S').ToString() + '.copy'

        $adminUrls   = @($jsonData.AdminUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $siteUrls    = @($jsonData.SiteUrls  | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $hostEntries = @($jsonData.HostEntries | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
        $invalidHostEntries = @($hostEntries | Where-Object { $_ -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d+)?$' })
        foreach ($invalidHostEntry in $invalidHostEntries) {
            Write-Warning "Invalid host name ignored in JSON file: $invalidHostEntry"
        }
        $hostEntries = @($hostEntries | Where-Object { $_ -notin $invalidHostEntries })
        $authUrl     = $jsonData.AuthUrl
        $throttle    = if ($jsonData.ThrottleLimit -gt 0) { [int]$jsonData.ThrottleLimit } else { 4 }

        # Update HOSTS file for web apps / HNSCs
        if ($hostEntries.Count -gt 0) {
            $hostIPV4Addr      = '127.0.0.1'
            $hostFileNeedsBackup = $true

            Write-Information '--------------------------------------------------------------'
            Write-Information 'Adding Web Application / HSNC entries to HOSTS file ...'

            foreach ($hostEntry in $hostEntries) {
                $hostEntryIsPresent = Select-String -Path $hostsFile -Pattern ([regex]::Escape($hostEntry)) -Quiet
                if (-not $hostEntryIsPresent) {
                    if ($hostFileNeedsBackup) {
                        Write-Verbose "Backing up $hostsFile to: $hostsFileCopy"
                        Copy-Item -Path $hostsFile -Destination $hostsFileCopy -Force
                        $hostFileNeedsBackup = $false
                    }
                    if ($hostEntry.Contains(':')) {
                        Write-Warning "$hostEntry cannot be added to HOSTS file - only standard port (80/443) web applications are supported."
                    }
                    else {
                        Write-Information "Adding $hostEntry to HOSTS file"
                        Add-Content -Path $hostsFile -Value "$hostIPV4Addr `t $hostEntry"
                    }
                }
            }
        }

        # Warm up Central Admin
        if ($adminUrls.Count -gt 0) {
            Invoke-SPSAdminWarmUp -AdminUrls $adminUrls
        }
        else {
            Write-Warning 'No Admin URLs in JSON - skipping Central Admin warm-up.'
        }

        # Warm up all site collections
        if ($siteUrls.Count -gt 0) {
            Write-Information '--------------------------------------------------------------'
            Write-Information "Opening $($siteUrls.Count) site collection URL(s) with Invoke-WebRequest (ThrottleLimit: $throttle), Please Wait..."

            # Establish a web session via the authentication URL
            $webSession  = $null
            $psUserAgent = [Microsoft.PowerShell.Commands.PSUserAgent]::Chrome

            if (-not [string]::IsNullOrWhiteSpace($authUrl)) {
                try {
                    Write-Information "Getting web session from: $authUrl"
                    $webSession = Get-SPSAuthWebSession -AuthUrl $authUrl -UserAgent $psUserAgent
                }
                catch {
                    Write-Warning "Could not establish web session from auth URL: $_"
                    $webSession = $null
                }
            }

            $DateStarted = Get-Date
            $invokeResults = Invoke-SPSWebRequestParallel -Urls $siteUrls -ThrottleLimit $throttle -WebSession $webSession

            foreach ($result in $invokeResults) {
                if ($null -ne $result.Url) {
                    Write-Information '-----------------------------------'
                    Write-Information "| Url    : $($result.Url)"
                    Write-Information "| Time   : $($result.'Time(s)') seconds"
                    Write-Information "| Status : $($result.Status)"
                }
            }

            $DateEnded    = Get-Date
            $totalUrls    = $siteUrls.Count
            $totalDuration = ($DateEnded - $DateStarted).TotalSeconds

            $outputMessage = @"
-------------------------------------
| SPSWakeUp Script - WarmUp complete
| PowerShell Version : $($PSVersionTable.PSVersion)
| Started on  : $DateStarted
| Completed on: $DateEnded
| Warmed up $totalUrls URL(s) in $totalDuration seconds
--------------------------------------------------------------
| REPORTING: Memory Usage for each worker process (W3WP.EXE)
| Process Creation Date | Memory | Application Pool Name
--------------------------------------------------------------
"@
            $w3wpProcess = Get-CimInstance Win32_Process -Filter "name = 'w3wp.exe'" |
                Select-Object WorkingSetSize, CommandLine, CreationDate |
                Sort-Object CommandLine

            foreach ($w3wpProc in $w3wpProcess) {
                $w3wpProcCmdLine = $w3wpProc.CommandLine.Replace('c:\windows\system32\inetsrv\w3wp.exe -ap "', '')
                $pos         = $w3wpProcCmdLine.IndexOf('"')
                $appPoolName = $w3wpProcCmdLine.Substring(0, $pos)
                $memMB       = [Math]::Round($w3wpProc.WorkingSetSize / 1MB)
                $outputMessage += ("`r`n" + "| $($w3wpProc.CreationDate) | $memMB MB | $appPoolName")
            }

            Write-Information $outputMessage
            Add-SPSWakeUpEvent -Message $outputMessage -Source 'Invoke-SPSAllSite' -EntryType 'Information'
        }
        else {
            Write-Warning 'No site collection URLs found in JSON - skipping site warm-up.'
            Add-SPSWakeUpEvent -Message 'SPSWakeUp-WarmUp: No site URLs found in JSON file.' -Source 'Invoke-SPSAllSite' -EntryType 'Warning'
        }

        # Clean up old HOSTS backup copies
        Clear-HostsFileCopy -hostsFilePath $hostsFile
    }
}

# Restore proxy settings
Set-SPSProxySetting -Action 'Restore' -BackupFile "$PSScriptRoot\SPSWakeUP_proxy_backup.json"

if ($Transcript) {
    Stop-Transcript
}

Exit 0
#endregion
