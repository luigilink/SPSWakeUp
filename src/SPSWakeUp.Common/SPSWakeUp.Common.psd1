@{
    RootModule        = 'SPSWakeUp.Common.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '4cafc15e-4a02-4035-a619-6301e5d304ef'
    Author            = 'Jean-Cyril DROUHIN'
    CompanyName       = 'luigilink'
    Copyright         = '(c) Jean-Cyril DROUHIN. All rights reserved.'
    Description       = 'Shared functions for the SPSWakeUp toolkit (SharePoint Server warm-up: URL discovery, HOSTS file, loopback check, proxy and parallel warm-up).'

    PowerShellVersion = '5.1'

    FunctionsToExport = @(
        'Add-SPSWakeUpEvent'
        'Clear-HostsFileCopy'
        'Clear-SPSLog'
        'Disable-IEFirstRun'
        'Get-SPSAdminUrl'
        'Get-SPSAuthWebSession'
        'Get-SPSHostEntry'
        'Get-SPSHostName'
        'Get-SPSPreferredUrl'
        'Get-SPSSitesUrl'
        'Get-SPSThrottleLimit'
        'Get-SPSWebAppUrl'
        'Install-SPSWakeUP'
        'Invoke-SPSAdminSite'
        'Invoke-SPSAdminWarmUp'
        'Invoke-SPSAllSite'
        'Invoke-SPSWebRequestParallel'
        'Remove-SPSSheduledTask'
        'Reset-SPSUrlDiscoveryState'
        'Set-SPSLoopbackCheck'
        'Set-SPSProxySetting'
        'Test-SPSUrlDiscoveryFailed'
    )

    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Prerelease   = 'preview'
            Tags         = @('SharePoint', 'SharePointServer', 'WarmUp', 'IIS', 'Automation')
            LicenseUri   = 'https://github.com/luigilink/SPSWakeUp/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/luigilink/SPSWakeUp'
            ReleaseNotes = 'https://github.com/luigilink/SPSWakeUp/blob/main/RELEASE-NOTES-MODULE.md'
        }
    }
}
