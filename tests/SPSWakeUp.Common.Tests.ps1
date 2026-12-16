BeforeAll {
    $script:ModuleManifest = Join-Path -Path $PSScriptRoot -ChildPath '..\src\SPSWakeUp.Common\SPSWakeUp.Common.psd1'
    Import-Module -Name $script:ModuleManifest -Force
}

AfterAll {
    Remove-Module -Name SPSWakeUp.Common -Force -ErrorAction SilentlyContinue
}

Describe 'SPSWakeUp.Common module' {
    It 'Has a valid manifest' {
        { Test-ModuleManifest -Path $script:ModuleManifest -ErrorAction Stop } | Should -Not -Throw
    }

    It 'Exports exactly the functions listed in the manifest' {
        $manifest = Import-PowerShellDataFile -Path $script:ModuleManifest
        $exported = (Get-Command -Module SPSWakeUp.Common).Name
        $exported | Sort-Object | Should -Be ($manifest.FunctionsToExport | Sort-Object)
    }

    It 'Keeps helper functions private' {
        Get-Command -Module SPSWakeUp.Common -Name 'Add-SPSHostEntry', 'Invoke-SPSWebRequest' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }

    It 'Takes its version from the manifest' {
        $manifest = Import-PowerShellDataFile -Path $script:ModuleManifest
        $version = & (Get-Module -Name SPSWakeUp.Common) { $script:spsWakeupVersion }
        $version | Should -Be $manifest.ModuleVersion
    }
}

Describe 'URL discovery state' {
    BeforeEach {
        Reset-SPSUrlDiscoveryState
    }

    It 'Starts clean after a reset' {
        Test-SPSUrlDiscoveryFailed | Should -BeFalse
        @(Get-SPSHostEntry).Count | Should -Be 0
    }

    It 'Collects host names added by the module' {
        & (Get-Module -Name SPSWakeUp.Common) { Add-SPSHostEntry -Url 'https://portal.contoso.com/sites/a' }
        Get-SPSHostEntry | Should -Be 'portal.contoso.com'
    }

    It 'Reports a failure when no web application can be read' {
        InModuleScope SPSWakeUp.Common {
            function Get-SPWebApplication { $null }
            Get-SPSWebAppUrl | Should -BeNullOrEmpty
            Test-SPSUrlDiscoveryFailed | Should -BeTrue
            Remove-Item -Path Function:\Get-SPWebApplication
        }
    }
}

Describe 'Output streams' {
    It 'Does not use Write-Output for progress messages' {
        $sources = Get-ChildItem -Path (Join-Path $PSScriptRoot '..\src\SPSWakeUp.Common') -Recurse -Filter '*.ps1'
        $sources | Select-String -Pattern 'Write-Output|Write-Host' | Should -BeNullOrEmpty
    }

    It 'Lets the caller silence <Name> with -InformationAction' -ForEach @(
        @{ Name = 'Clear-SPSLog' }
        @{ Name = 'Clear-HostsFileCopy' }
        @{ Name = 'Invoke-SPSAdminWarmUp' }
        @{ Name = 'Invoke-SPSAdminSite' }
        @{ Name = 'Invoke-SPSAllSite' }
    ) {
        (Get-Command -Name $Name).Parameters.ContainsKey('InformationAction') | Should -BeTrue
    }
}

Describe 'Safe defaults' {
    It 'Supports -WhatIf on <Name>' -ForEach @(
        @{ Name = 'Disable-IEFirstRun' }
        @{ Name = 'Invoke-SPSAdminSite' }
        @{ Name = 'Invoke-SPSAllSite' }
    ) {
        (Get-Command -Name $Name).Parameters.ContainsKey('WhatIf') | Should -BeTrue
    }

    It 'Requires a backup file to back up or restore the proxy settings' -ForEach @(
        @{ Action = 'Backup' }
        @{ Action = 'Restore' }
    ) {
        { Set-SPSProxySetting -Action $Action -ErrorAction Stop } | Should -Throw '*BackupFile*'
    }

    It 'Does not remove DisableLoopbackCheck when no host was discovered' {
        InModuleScope SPSWakeUp.Common {
            Mock Add-SPSBackConnectionHostName {}
            Mock Remove-SPSDisableLoopbackCheck {}
            Set-SPSLoopbackCheck -Mode BackConnectionHostNames -HostName @() -RemoveDisableLoopbackCheck $true -WarningAction SilentlyContinue
            Should -Invoke Remove-SPSDisableLoopbackCheck -Times 0
        }
    }

    It 'Does not remove DisableLoopbackCheck when the URL discovery failed' {
        InModuleScope SPSWakeUp.Common {
            Mock Add-SPSBackConnectionHostName {}
            Mock Remove-SPSDisableLoopbackCheck {}
            Mock Test-SPSServerHostName { $false }
            $script:SPSUrlDiscoveryFailed = $true
            Set-SPSLoopbackCheck -Mode BackConnectionHostNames -HostName 'portal.contoso.com' -RemoveDisableLoopbackCheck $true -WarningAction SilentlyContinue
            Should -Invoke Remove-SPSDisableLoopbackCheck -Times 0
            $script:SPSUrlDiscoveryFailed = $false
        }
    }
}
