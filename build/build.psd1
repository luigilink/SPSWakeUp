@{
    # Version written in the generated scripts. The module has its own version
    # (ModuleVersion in src\SPSWakeUp.Common\SPSWakeUp.Common.psd1).
    ScriptVersion = '5.1.0'

    # Functions embedded in each generated script (private dependencies included).
    # build\build.ps1 fails if a call to a module function is missing from the list.
    Scripts = @{
        'SPSWakeUP.ps1'      = @(
            'Add-SPSBackConnectionHostName'
            'Add-SPSHostEntry'
            'Add-SPSSheduledTask'
            'Add-SPSUserPolicy'
            'Add-SPSWakeUpEvent'
            'Clear-HostsFileCopy'
            'Clear-SPSLog'
            'Disable-IEFirstRun'
            'Disable-LoopbackCheck'
            'Get-SPSAdminUrl'
            'Get-SPSBackConnectionHostName'
            'Get-SPSHostEntry'
            'Get-SPSHostName'
            'Get-SPSPreferredUrl'
            'Get-SPSSitesUrl'
            'Get-SPSThrottleLimit'
            'Get-SPSWebAppUrl'
            'Install-SPSWakeUP'
            'Invoke-SPSAdminSite'
            'Invoke-SPSAllSite'
            'Invoke-SPSWebRequest'
            'Remove-SPSDisableLoopbackCheck'
            'Remove-SPSSheduledTask'
            'Reset-SPSUrlDiscoveryState'
            'Set-SPSLoopbackCheck'
            'Set-SPSProxySetting'
            'Test-SPSServerHostName'
            'Test-SPSUrlDiscoveryFailed'
        )
        'SPSWakeUp-pwsh.ps1' = @(
            'Add-SPSWakeUpEvent'
            'Clear-HostsFileCopy'
            'Disable-IEFirstRun'
            'Get-SPSAuthWebSession'
            'Invoke-SPSAdminWarmUp'
            'Invoke-SPSWebRequestParallel'
            'Set-SPSProxySetting'
        )
    }
}
