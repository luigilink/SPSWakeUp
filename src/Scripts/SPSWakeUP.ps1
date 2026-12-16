<#PSScriptInfo
    .VERSION {{Version}}

    .GUID 1fc873b1-5854-46cb-8632-29cee879bb55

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
    SPSWakeUP script for SharePoint OnPremises

    .DESCRIPTION
    SPSWakeUp is a PowerShell script tool to warm up all site collection in your SharePoint environment.
    It's compatible with SharePoint Server Subscription Edition.
    Use WebRequest object in multi-thread to download JS, CSS and Pictures files.
    Log script results in log file, Configure automatically prerequisites for a best warm-up.

    .PARAMETER Action
    Use the Action parameter equal to Install if you want to add the warmup script in taskscheduler
    InstallAccount parameter need to be set
    PS D:\> E:\SCRIPT\SPSWakeUP.ps1 -Action Install -InstallAccount (Get-Credential)

    Use the Action parameter equal to Uninstall if you want to remove the warmup script from taskscheduler
    PS D:\> E:\SCRIPT\SPSWakeUP.ps1 -Action Uninstall

    Use the Action parameter equal to AdminSitesOnly if you want to warmup the Central Administration Site collection
    PS D:\> E:\SCRIPT\SPSWakeUP.ps1 -Action AdminSitesOnly

    .PARAMETER InstallAccount
    Need parameter InstallAccount whent you use the Action parameter equal to Install
    PS D:\> E:\SCRIPT\SPSWakeUP.ps1 -Install -InstallAccount (Get-Credential)

    .PARAMETER Transcript
    Use the boolean Transcript parameter if you want to start Transcrit PowerShell Feature.
    PS D:\> E:\SCRIPT\SPSWakeUP.ps1 -Transcript:$True

    .PARAMETER LoopbackMode
    Use the LoopbackMode parameter to choose how the loopback check is handled.
    BackConnectionHostNames (default) adds only the host names used by the warm-up in BackConnectionHostNames.
    DisableLoopbackCheck sets DisableLoopbackCheck to 1 (previous behavior).
    PS D:\> E:\SCRIPT\SPSWakeUP.ps1 -LoopbackMode DisableLoopbackCheck

    .PARAMETER RemoveDisableLoopbackCheck
    Use the boolean RemoveDisableLoopbackCheck parameter to remove DisableLoopbackCheck once all the
    host names are present in BackConnectionHostNames. Ignored with LoopbackMode DisableLoopbackCheck
    and with Action AdminSitesOnly.
    PS D:\> E:\SCRIPT\SPSWakeUP.ps1 -RemoveDisableLoopbackCheck $true

    .EXAMPLE
    SPSWakeUP.ps1 -Action Install -InstallAccount (Get-Credential)
    SPSWakeUP.ps1 -Action Uninstall
    SPSWakeUP.ps1 -Action AdminSitesOnly
    SPSWakeUP.ps1 -Transcript:$True
    SPSWakeUP.ps1 -LoopbackMode DisableLoopbackCheck
    SPSWakeUP.ps1 -RemoveDisableLoopbackCheck $true

    .NOTES
    FileName:	SPSWakeUP.ps1
    Authors:	luigilink (Jean-Cyril DROUHIN)
                Nutsoft (Des Finkenzeller)
                bed428 (Brian D.)

    Date:		September 01, 2026
    Version:	{{Version}}
    Licence:	MIT License

    .LINK
    https://spjc.fr/
    https://github.com/luigilink/spswakeup
#>
[CmdletBinding(SupportsShouldProcess)]
param
(
    [Parameter(Position = 1)]
    [validateSet('Install', 'Uninstall', 'Default', 'AdminSitesOnly', IgnoreCase = $true)]
    [System.String]
    $Action = 'Default',

    [Parameter(Position = 2)]
    [System.Management.Automation.PSCredential]
    $InstallAccount,

    [Parameter(Position = 3)]
    [System.Boolean]
    $Transcript = $false,

    [Parameter(Position = 4)]
    [validateSet('BackConnectionHostNames', 'DisableLoopbackCheck', IgnoreCase = $true)]
    [System.String]
    $LoopbackMode = 'BackConnectionHostNames',

    [Parameter(Position = 5)]
    [System.Boolean]
    $RemoveDisableLoopbackCheck = $false
)

#region Initialization
# Define variables
$script:spsWakeupVersion = '{{Version}}'

# Progress messages use the information stream: shown unless -InformationAction says otherwise
$informationArgs = ''
if ($PSBoundParameters.ContainsKey('InformationAction')) {
    $informationArgs = " -InformationAction $($PSBoundParameters['InformationAction'])"
}
else {
    $InformationPreference = 'Continue'
}

# The transcript of this process does not record the child process: the worker writes its own
if ($Transcript) {
    $informationArgs += ' -Transcript:$true'
}

# Clear the host console
Clear-Host

# Ensure the script is running with administrator privileges
if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] 'Administrator')) {
    Throw "Administrator rights are required. Please re-run this script as an Administrator."
}

# Setting power management plan to High Performance"
if ($PSCmdlet.ShouldProcess('Power plan', 'Set High Performance')) {
    Start-Process -FilePath "$env:SystemRoot\system32\powercfg.exe" -ArgumentList '/s 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' -NoNewWindow
}

# Start Transcript parameter is equal to True
if ($Transcript) {
    # Initialize the log file full path
    $pathLogFile = Join-Path -Path $PSScriptRoot -ChildPath ('SPSWakeUP_script_' + (Get-Date -Format yyyy-MM-dd_H-mm) + '.log')
    # Start Transcript with the log file
    Start-Transcript -Path $pathLogFile -IncludeInvocationHeader
}
#endregion

#region SPSWakeUp.Common
Import-Module -Name (Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'SPSWakeUp.Common\SPSWakeUp.Common.psd1') -Force
# A module does not see the preference variables of the script: pass the value on
& (Get-Module -Name SPSWakeUp.Common) { param($Preference) Set-Variable -Name InformationPreference -Value $Preference -Scope 1 } $InformationPreference
#endregion

#region initialize SharePoint Context
# Load the SharePointServer module for all actions that need SharePoint cmdlets.
# SharePoint Server Subscription Edition is the only supported version.
if ($Action -in @('Install', 'Uninstall', 'Default', 'AdminSitesOnly')) {
    try {
        if (-not (Get-Module -ListAvailable -Name SharePointServer)) {
            throw 'The SharePointServer module is not available on this server. SPSWakeUp requires SharePoint Server Subscription Edition.'
        }
        if (-not (Get-Module SharePointServer)) {
            Import-Module SharePointServer -Verbose:$false -WarningAction SilentlyContinue -DisableNameChecking
        }
    }
    catch {
        $catchMessage = @"
Failed to load SharePoint module on $($env:COMPUTERNAME)
Exception: $($_.Exception.Message)
"@
        Write-Error -Message $catchMessage
        Add-SPSWakeUpEvent -Message $catchMessage -Source 'Initialize Module' -EntryType 'Error'
    }
    try {
        $currentSPServer = Get-SPServer | Where-Object -FilterScript { $_.Address -eq $env:COMPUTERNAME }
        if ($null -ne $currentSPServer) {
            if ($currentSPServer.Role -eq 'Search') {
                Write-Warning -Message 'You run this script on server with Search MinRole'
                Add-SPSWakeUpEvent -Message 'Search MinRole is not supported in SPSWakeUp' -Source 'Server MinRole' -EntryType 'Warning'
                Exit
            }
        }
    }
    catch {
        Write-Error -Message @"
An error occurred while checking the SharePoint Server Role
Exception: $($_.Exception.Message)
"@
    }
}
#endregion

#region main
switch ($Action) {
    'Uninstall' {
        # Remove SPSWakeup script from scheduled Task
        Remove-SPSSheduledTask -TaskName 'SPSWakeUP' -WhatIf:$WhatIfPreference
    }
    'Install' {
        if ($null -eq $InstallAccount) {
            Write-Warning -Message ('SPSWakeUp: Install parameter is set. Please set also InstallAccount ' + `
                    "parameter. `nSee https://github.com/luigilink/SPSWakeUp/wiki for details.")
            Exit
        }
        else {
            # Initialize variables
            $scriptFullPath = Join-Path -Path $PSScriptRoot -ChildPath 'SPSWakeUP.ps1'
            # Add SPSWakeup script in a new scheduled Task
            Install-SPSWakeUP -Path $scriptFullPath -InstallAccount $InstallAccount -WhatIf:$WhatIfPreference
        }
    }
    'AdminSitesOnly' {
        # Phase 1: collect SharePoint URLs in current process (PS 5.1 compatible)
        $jsonPath      = Join-Path -Path $PSScriptRoot -ChildPath 'SPSWakeUp_urls.json'
        $warmupScript  = Join-Path -Path $PSScriptRoot -ChildPath 'SPSWakeUp-pwsh.ps1'

        Write-Information '--------------------------------------------------------------'
        Write-Information 'Phase 1: Collecting URLs in current PowerShell process ...'

        Reset-SPSUrlDiscoveryState
        $adminUrls = Get-SPSAdminUrl
        $payload = [ordered]@{
            Action        = 'AdminSitesOnly'
            GeneratedAt   = (Get-Date -Format 'o')
            ThrottleLimit = (Get-SPSThrottleLimit)
            AdminUrls     = @($adminUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            SiteUrls      = @()
            WebAppUrls    = @()
            HostEntries   = @()
            AuthUrl       = ''
        }

        $payload | ConvertTo-Json -Depth 5 | Out-File -FilePath $jsonPath -Encoding UTF8 -Force

        # Configure the loopback check for the Central Administration host name
        Set-SPSLoopbackCheck -Mode $LoopbackMode -HostName @($adminUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { Get-SPSHostName -Url $_ }) -RemoveDisableLoopbackCheck $false -WhatIf:$WhatIfPreference

        # Phase 2: warm up via PS 7.x if available, otherwise fallback to PS 5.1.
        if (-not $WhatIfPreference -and (Test-Path -Path $jsonPath)) {
            $pwshCmd = Get-Command pwsh -ErrorAction SilentlyContinue
            $pwshPath = if ($null -ne $pwshCmd) { $pwshCmd.Source } else { $null }
            if ([string]::IsNullOrEmpty($pwshPath)) { $pwshPath = 'C:\Program Files\PowerShell\7\pwsh.exe' }

            if ((Test-Path -Path $pwshPath) -and (Test-Path -Path $warmupScript)) {
                Write-Information '--------------------------------------------------------------'
                Write-Information 'Phase 2: Warming up with PowerShell 7.x ...'
                $warmupArgs = "-ExecutionPolicy Bypass -File `"$warmupScript`" -Action AdminSitesOnly -InputJsonPath `"$jsonPath`"$informationArgs"
                Start-Process -FilePath $pwshPath -ArgumentList $warmupArgs -Wait -NoNewWindow
            }
            else {
                Write-Warning 'PowerShell 7.x not found. Falling back to Windows PowerShell 5.1 warm-up flow.'
                Set-SPSProxySetting -Action 'Backup' -BackupFile "$PSScriptRoot\SPSWakeUP_proxy_backup.json" -WhatIf:$WhatIfPreference
                Set-SPSProxySetting -Action 'Disable' -WhatIf:$WhatIfPreference
                Invoke-SPSAdminSite
                Set-SPSProxySetting -Action 'Restore' -BackupFile "$PSScriptRoot\SPSWakeUP_proxy_backup.json" -WhatIf:$WhatIfPreference
            }
        }
        else {
            Write-Warning "JSON file not found after collect phase: $jsonPath"
        }
    }
    Default {
        # Phase 1: collect SharePoint URLs in current process (PS 5.1 compatible)
        $jsonPath      = Join-Path -Path $PSScriptRoot -ChildPath 'SPSWakeUp_urls.json'
        $warmupScript  = Join-Path -Path $PSScriptRoot -ChildPath 'SPSWakeUp-pwsh.ps1'

        Write-Information '--------------------------------------------------------------'
        Write-Information 'Phase 1: Collecting URLs in current PowerShell process ...'

        Reset-SPSUrlDiscoveryState
        $adminUrls = Get-SPSAdminUrl
        $webAppUrls = Get-SPSWebAppUrl
        $siteUrls = Get-SPSSitesUrl

        $authUrl = ''
        try {
            $firstWebApp = Get-SPWebApplication | Select-Object -First 1
            if ($null -ne $firstWebApp) {
                # Use the scheme that IIS actually listens on locally (SSL offloading aware)
                $authBaseUrl = Get-SPSPreferredUrl -WebApplication $firstWebApp -Zone 'Default' -OriginalUrl $firstWebApp.GetResponseUri('Default').AbsoluteUri
                $authUrl = "$($authBaseUrl)_windows/default.aspx?ReturnUrl=/_layouts/15/Authenticate.aspx?Source=%2f"
            }
        }
        catch {
            Write-Warning "Could not determine authentication URL: $($_.Exception.Message)"
        }

        $hostEntries = Get-SPSHostEntry
        $payload = [ordered]@{
            Action        = 'Default'
            GeneratedAt   = (Get-Date -Format 'o')
            ThrottleLimit = (Get-SPSThrottleLimit)
            AdminUrls     = @($adminUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            SiteUrls      = @($siteUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            WebAppUrls    = @($webAppUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            HostEntries   = @($hostEntries | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
            AuthUrl       = $authUrl
        }

        $payload | ConvertTo-Json -Depth 5 | Out-File -FilePath $jsonPath -Encoding UTF8 -Force

        # Configure the loopback check for the Central Administration, Web Applications and HSNC host names
        $loopbackHostNames = @($adminUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { Get-SPSHostName -Url $_ }) + @($hostEntries)
        $removeLoopbackCheck = $RemoveDisableLoopbackCheck
        if ($removeLoopbackCheck -and (Test-SPSUrlDiscoveryFailed)) {
            Write-Warning -Message 'URL discovery failed: DisableLoopbackCheck is kept.'
            $removeLoopbackCheck = $false
        }
        Set-SPSLoopbackCheck -Mode $LoopbackMode -HostName $loopbackHostNames -RemoveDisableLoopbackCheck $removeLoopbackCheck -WhatIf:$WhatIfPreference

        # Phase 2: warm up via PS 7.x if available, otherwise fallback to PS 5.1.
        if (-not $WhatIfPreference -and (Test-Path -Path $jsonPath)) {
            $pwshCmd = Get-Command pwsh -ErrorAction SilentlyContinue
            $pwshPath = if ($null -ne $pwshCmd) { $pwshCmd.Source } else { $null }
            if ([string]::IsNullOrEmpty($pwshPath)) { $pwshPath = 'C:\Program Files\PowerShell\7\pwsh.exe' }

            if ((Test-Path -Path $pwshPath) -and (Test-Path -Path $warmupScript)) {
                Write-Information '--------------------------------------------------------------'
                Write-Information 'Phase 2: Warming up with PowerShell 7.x ...'
                $warmupArgs = "-ExecutionPolicy Bypass -File `"$warmupScript`" -Action Default -InputJsonPath `"$jsonPath`"$informationArgs"
                Start-Process -FilePath $pwshPath -ArgumentList $warmupArgs -Wait -NoNewWindow
            }
            else {
                Write-Warning 'PowerShell 7.x not found. Falling back to Windows PowerShell 5.1 warm-up flow.'
                Set-SPSProxySetting -Action 'Backup' -BackupFile "$PSScriptRoot\SPSWakeUP_proxy_backup.json" -WhatIf:$WhatIfPreference
                Set-SPSProxySetting -Action 'Disable' -WhatIf:$WhatIfPreference
                Invoke-SPSAdminSite
                Invoke-SPSAllSite
                Set-SPSProxySetting -Action 'Restore' -BackupFile "$PSScriptRoot\SPSWakeUP_proxy_backup.json" -WhatIf:$WhatIfPreference
            }
        }
        else {
            Write-Warning "JSON file not found after collect phase: $jsonPath"
        }
    }
}

# Stop Transcript parameter is equal to True
if ($Transcript) {
    Stop-Transcript
    # Clean the folder of log files
    Clear-SPSLog -path $PSScriptRoot
}
Exit
#endregion
