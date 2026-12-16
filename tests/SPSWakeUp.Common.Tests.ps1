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
