BeforeAll {
    $script:ModuleManifest = Join-Path -Path $PSScriptRoot -ChildPath '..\src\SPSWakeUp.Common\SPSWakeUp.Common.psd1'
    $script:ModuleSource = Join-Path -Path $PSScriptRoot -ChildPath '..\src\SPSWakeUp.Common'
    Import-Module -Name $script:ModuleManifest -Force

    # Stubs for the cmdlets that only exist on a SharePoint server or on Windows.
    # They live in the module scope so that the module functions can be mocked.
    & (Get-Module -Name SPSWakeUp.Common) {
        foreach ($name in 'Get-SPWebApplication', 'Get-CimInstance') {
            if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) {
                Set-Item -Path "Function:\script:$name" -Value { }
                $script:spsTestStubs += @($name)
            }
        }
    }

    function script:Get-ModuleSource {
        param([string] $Name)
        Get-Content -Path (Get-ChildItem -Path $script:ModuleSource -Recurse -Filter "$Name.ps1").FullName -Raw
    }
}

AfterAll {
    & (Get-Module -Name SPSWakeUp.Common) {
        foreach ($name in $script:spsTestStubs) {
            Remove-Item -Path "Function:\$name" -ErrorAction SilentlyContinue
        }
    }
    Remove-Module -Name SPSWakeUp.Common -Force -ErrorAction SilentlyContinue
}

Describe 'Get-SPSThrottleLimit' {
    It 'Returns 10 with 8 or more logical CPUs' {
        Mock Get-CimInstance { @([PSCustomObject]@{ NumberOfLogicalProcessors = 8 }) } -ModuleName SPSWakeUp.Common
        Get-SPSThrottleLimit | Should -Be 10
    }

    It 'Returns twice the CPU count with fewer than 8 logical CPUs' {
        Mock Get-CimInstance { @([PSCustomObject]@{ NumberOfLogicalProcessors = 2 }) } -ModuleName SPSWakeUp.Common
        Get-SPSThrottleLimit | Should -Be 4
    }

    It 'Counts every socket' {
        Mock Get-CimInstance {
            @([PSCustomObject]@{ NumberOfLogicalProcessors = 4 }, [PSCustomObject]@{ NumberOfLogicalProcessors = 4 })
        } -ModuleName SPSWakeUp.Common
        Get-SPSThrottleLimit | Should -Be 10
    }
}

Describe 'Clear-SPSLog' {
    It 'Does not fail when the path does not exist' {
        { Clear-SPSLog -path (Join-Path $TestDrive 'missing') -days 30 } | Should -Not -Throw
    }

    It 'Deletes only the log files older than the retention' {
        $oldLog = Join-Path -Path $TestDrive -ChildPath 'old.log'
        $newLog = Join-Path -Path $TestDrive -ChildPath 'new.log'
        $otherFile = Join-Path -Path $TestDrive -ChildPath 'old.txt'
        foreach ($file in $oldLog, $newLog, $otherFile) {
            Set-Content -Path $file -Value 'x'
        }
        (Get-Item $oldLog).LastWriteTime = (Get-Date).AddDays(-31)
        (Get-Item $otherFile).LastWriteTime = (Get-Date).AddDays(-31)

        Clear-SPSLog -path $TestDrive -days 30 | Out-Null

        $oldLog | Should -Not -Exist
        $newLog | Should -Exist
        $otherFile | Should -Exist
    }

    It 'Reports its progress on the information stream, not on the output' {
        $logPath = Join-Path -Path $TestDrive -ChildPath 'progress'
        $null = New-Item -Path $logPath -ItemType Directory
        $oldLog = Join-Path -Path $logPath -ChildPath 'old.log'
        Set-Content -Path $oldLog -Value 'x'
        (Get-Item $oldLog).LastWriteTime = (Get-Date).AddDays(-31)

        $output = Clear-SPSLog -path $logPath -days 30 -InformationAction SilentlyContinue 6>&1
        $output | Should -BeOfType System.Management.Automation.InformationRecord
        @($output.MessageData -match 'Deleting file .*old\.log \.\.\.').Count | Should -Be 1
    }
}

Describe 'Get-SPSHostName' {
    It 'Extracts the host name of <Url>' -ForEach @(
        @{ Url = 'https://sharepoint.contoso.com/sites/test'; Expected = 'sharepoint.contoso.com' }
        @{ Url = 'http://sharepoint.contoso.com/sites/test'; Expected = 'sharepoint.contoso.com' }
        @{ Url = 'https://sharepoint.contoso.com:8080/sites/test'; Expected = 'sharepoint.contoso.com:8080' }
    ) {
        Get-SPSHostName -Url $Url | Should -Be $Expected
    }
}

Describe 'Test-SPSServerHostName' {
    It 'Matches <HostName> against <ServerName>: <Expected>' -ForEach @(
        @{ HostName = 'SP01'; ServerName = @('SP01', 'SP02'); Expected = $true }
        @{ HostName = 'sp01:5555'; ServerName = @('SP01'); Expected = $true }
        @{ HostName = 'SP01'; ServerName = @('SP01.contoso.com'); Expected = $true }
        @{ HostName = 'sp01-alias.contoso.com'; ServerName = @('SP01'); Expected = $false }
        @{ HostName = 'portal.contoso.com'; ServerName = @('SP', 'TAL'); Expected = $false }
    ) {
        InModuleScope SPSWakeUp.Common -Parameters @{ HostName = $HostName; ServerName = $ServerName; Expected = $Expected } {
            Test-SPSServerHostName -HostName $HostName -ServerName $ServerName | Should -Be $Expected
        }
    }
}

Describe 'BackConnectionHostNames' {
    BeforeAll {
        $module = 'SPSWakeUp.Common'
        Mock Add-SPSWakeUpEvent { } -ModuleName $module
        Mock Write-Warning { } -ModuleName $module
        Mock Write-Information { } -ModuleName $module
        Mock New-ItemProperty { } -ModuleName $module
        Mock Remove-ItemProperty { } -ModuleName $module
    }

    Context 'Add-SPSBackConnectionHostName' {
        It 'Keeps the existing names and adds only the missing ones' {
            Mock Get-SPSBackConnectionHostName { @('Existing.contoso.com') } -ModuleName $module
            InModuleScope SPSWakeUp.Common {
                Add-SPSBackConnectionHostName -HostName 'existing.contoso.com', 'new.contoso.com'
            }
            Should -Invoke New-ItemProperty -ModuleName $module -Times 1 -Exactly -ParameterFilter {
                $Name -eq 'BackConnectionHostNames' -and $PropertyType -eq 'MultiString' -and
                $Value.Count -eq 2 -and $Value -contains 'Existing.contoso.com' -and $Value -contains 'new.contoso.com'
            }
        }

        It 'Does not write the registry when all the names are present' {
            Mock Get-SPSBackConnectionHostName { @('sharepoint.contoso.com') } -ModuleName $module
            InModuleScope SPSWakeUp.Common {
                Add-SPSBackConnectionHostName -HostName 'SharePoint.contoso.com'
            }
            Should -Invoke New-ItemProperty -ModuleName $module -Times 0 -Exactly
        }
    }

    Context 'Remove-SPSDisableLoopbackCheck' {
        BeforeAll {
            Mock Get-ItemProperty { [PSCustomObject]@{ DisableLoopbackCheck = 1 } } -ModuleName $module
        }

        It 'Keeps DisableLoopbackCheck when a name is missing' {
            Mock Get-SPSBackConnectionHostName { @('a.contoso.com') } -ModuleName $module
            InModuleScope SPSWakeUp.Common {
                Remove-SPSDisableLoopbackCheck -HostName 'a.contoso.com', 'b.contoso.com'
            }
            Should -Invoke Remove-ItemProperty -ModuleName $module -Times 0 -Exactly
        }

        It 'Removes DisableLoopbackCheck when all the names are present' {
            Mock Get-SPSBackConnectionHostName { @('a.contoso.com', 'b.contoso.com') } -ModuleName $module
            InModuleScope SPSWakeUp.Common {
                Remove-SPSDisableLoopbackCheck -HostName 'a.contoso.com', 'b.contoso.com'
            }
            Should -Invoke Remove-ItemProperty -ModuleName $module -Times 1 -Exactly -ParameterFilter { $Name -eq 'DisableLoopbackCheck' }
        }
    }

    Context 'Set-SPSLoopbackCheck' {
        BeforeAll {
            Mock Disable-LoopbackCheck { } -ModuleName $module
            Mock Add-SPSBackConnectionHostName { } -ModuleName $module
            Mock Remove-SPSDisableLoopbackCheck { } -ModuleName $module
            Mock Get-ItemProperty { [PSCustomObject]@{ DisableLoopbackCheck = 0 } } -ModuleName $module
        }

        BeforeEach {
            Reset-SPSUrlDiscoveryState
            $script:savedComputerName = $env:COMPUTERNAME
            $env:COMPUTERNAME = 'SP01'
        }

        AfterEach {
            $env:COMPUTERNAME = $script:savedComputerName
        }

        It 'Does not change the registry with -WhatIf' {
            Set-SPSLoopbackCheck -Mode 'BackConnectionHostNames' -HostName 'a.contoso.com' -WhatIf
            Should -Invoke Add-SPSBackConnectionHostName -ModuleName $module -Times 0 -Exactly
        }

        It 'Only disables the loopback check with the DisableLoopbackCheck mode' {
            Set-SPSLoopbackCheck -Mode 'DisableLoopbackCheck' -HostName 'a.contoso.com'
            Should -Invoke Disable-LoopbackCheck -ModuleName $module -Times 1 -Exactly
            Should -Invoke Add-SPSBackConnectionHostName -ModuleName $module -Times 0 -Exactly
        }

        It 'Strips ports, local names and duplicates with the BackConnectionHostNames mode' {
            Set-SPSLoopbackCheck -Mode 'BackConnectionHostNames' -HostName 'a.contoso.com:8080', 'A.contoso.com', 'sp01', ''
            Should -Invoke Add-SPSBackConnectionHostName -ModuleName $module -Times 1 -Exactly -ParameterFilter {
                @($HostName).Count -eq 1 -and $HostName[0] -eq 'a.contoso.com'
            }
            Should -Invoke Disable-LoopbackCheck -ModuleName $module -Times 0 -Exactly
        }

        It 'Removes DisableLoopbackCheck only when requested' {
            Set-SPSLoopbackCheck -Mode 'BackConnectionHostNames' -HostName 'a.contoso.com'
            Should -Invoke Remove-SPSDisableLoopbackCheck -ModuleName $module -Times 0 -Exactly
            Set-SPSLoopbackCheck -Mode 'BackConnectionHostNames' -HostName 'a.contoso.com' -RemoveDisableLoopbackCheck $true
            Should -Invoke Remove-SPSDisableLoopbackCheck -ModuleName $module -Times 1 -Exactly
        }
    }
}

Describe 'Get-SPSSitesUrl' {
    BeforeAll {
        function script:New-TestSite {
            param([string] $Url)
            $site = [PSCustomObject]@{ RootWeb = [PSCustomObject]@{ Url = $Url } }
            $site | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this | Add-Member -NotePropertyName Disposed -NotePropertyValue $true -Force }
            $site
        }
        Mock Get-SPSPreferredUrl { $OriginalUrl } -ModuleName SPSWakeUp.Common
    }

    It 'Returns the URL of every site collection' {
        $sites = @((New-TestSite -Url 'http://a.contoso.com'), (New-TestSite -Url 'http://b.contoso.com'))
        Mock Get-SPWebApplication { @([PSCustomObject]@{ Sites = $sites }) }.GetNewClosure() -ModuleName SPSWakeUp.Common
        Get-SPSSitesUrl | Should -Be 'http://a.contoso.com', 'http://b.contoso.com'
    }

    It 'Filters out the sitemaster sites' {
        $sites = @((New-TestSite -Url 'http://sitemaster-contoso.com'), (New-TestSite -Url 'http://sharepoint.contoso.com'))
        Mock Get-SPWebApplication { @([PSCustomObject]@{ Sites = $sites }) }.GetNewClosure() -ModuleName SPSWakeUp.Common
        $result = Get-SPSSitesUrl
        $result | Should -Not -Contain 'http://sitemaster-contoso.com'
        $result | Should -Contain 'http://sharepoint.contoso.com'
    }

    It 'Returns nothing when there is no web application' {
        Mock Get-SPWebApplication { $null } -ModuleName SPSWakeUp.Common
        Get-SPSSitesUrl | Should -BeNullOrEmpty
    }

    It 'Disposes every site object' {
        $sites = @((New-TestSite -Url 'http://a.contoso.com'), (New-TestSite -Url 'http://sitemaster-b.contoso.com'))
        Mock Get-SPWebApplication { @([PSCustomObject]@{ Sites = $sites }) }.GetNewClosure() -ModuleName SPSWakeUp.Common
        Get-SPSSitesUrl | Out-Null
        $sites.Disposed | Should -Be @($true, $true)
    }
}

Describe 'Get-SPSPreferredUrl' {
    BeforeAll {
        function script:New-TestBinding {
            param([string] $HostHeader, [int] $Port)
            [PSCustomObject]@{ HostHeader = $HostHeader; Port = $Port }
        }
        function script:New-TestWebApp {
            param($ServerBindings, $SecureBindings)
            $iis = [PSCustomObject]@{ ServerBindings = $ServerBindings; SecureBindings = $SecureBindings }
            [PSCustomObject]@{ IisSettings = @{ 'Default' = $iis } }
        }
    }

    It 'Downgrades an HTTPS public URL to HTTP when IIS only has an HTTP binding (SSL offloading)' {
        $webApp = New-TestWebApp -ServerBindings @((New-TestBinding -HostHeader 'doc' -Port 80)) -SecureBindings @()
        Get-SPSPreferredUrl -WebApplication $webApp -Zone 'Default' -OriginalUrl 'https://doc/sites/team/subsite/Pages/default.aspx' |
            Should -Be 'http://doc/sites/team/subsite/Pages/default.aspx'
    }

    It 'Keeps HTTPS when the zone only exposes a secure binding' {
        $webApp = New-TestWebApp -ServerBindings @() -SecureBindings @((New-TestBinding -HostHeader 'doc' -Port 443))
        Get-SPSPreferredUrl -WebApplication $webApp -Zone 'Default' -OriginalUrl 'https://doc/sites/team' |
            Should -Be 'https://doc/sites/team'
    }

    It 'Keeps HTTP unchanged' {
        $webApp = New-TestWebApp -ServerBindings @((New-TestBinding -HostHeader 'rhcbs' -Port 80)) -SecureBindings @()
        Get-SPSPreferredUrl -WebApplication $webApp -Zone 'Default' -OriginalUrl 'http://rhcbs' | Should -Be 'http://rhcbs/'
    }

    It 'Keeps a non-standard port from the matching binding' {
        $webApp = New-TestWebApp -ServerBindings @((New-TestBinding -HostHeader 'app' -Port 8080)) -SecureBindings @()
        Get-SPSPreferredUrl -WebApplication $webApp -Zone 'Default' -OriginalUrl 'https://app/sites/x' |
            Should -Be 'http://app:8080/sites/x'
    }

    It 'Returns the original URL when the IIS settings are unavailable' {
        $webApp = [PSCustomObject]@{ Name = 'legacy' }
        Get-SPSPreferredUrl -WebApplication $webApp -Zone 'Default' -OriginalUrl 'https://legacy/sites/x' |
            Should -Be 'https://legacy/sites/x'
    }
}

Describe 'Set-SPSProxySetting' {
    BeforeAll {
        $module = 'SPSWakeUp.Common'
        Mock Get-ItemProperty {
            [PSCustomObject]@{ AutoConfigURL = 'http://wpad/wpad.dat'; ProxyEnable = 1; ProxyServer = 'proxy:8080'; ProxyOverride = '<local>' }
        } -ModuleName $module
        Mock Set-ItemProperty { } -ModuleName $module
        Mock Remove-ItemProperty { } -ModuleName $module
    }

    It 'Rejects an unknown action' {
        { Set-SPSProxySetting -Action 'Invalid' } | Should -Throw
    }

    It 'Backs up the proxy settings to a JSON file' {
        $file = Join-Path -Path $TestDrive -ChildPath 'proxy.json'
        Set-SPSProxySetting -Action 'Backup' -BackupFile $file | Out-Null
        $saved = Get-Content -Path $file -Raw | ConvertFrom-Json
        $saved.ProxyServer | Should -Be 'proxy:8080'
        $saved.ProxyEnable | Should -Be 1
    }

    It 'Disables the proxy without touching the registry with -WhatIf' {
        Set-SPSProxySetting -Action 'Disable' -WhatIf
        Should -Invoke Set-ItemProperty -ModuleName $module -Times 0 -Exactly
        Should -Invoke Remove-ItemProperty -ModuleName $module -Times 0 -Exactly
    }

    It 'Disables the proxy' {
        Set-SPSProxySetting -Action 'Disable' | Out-Null
        Should -Invoke Set-ItemProperty -ModuleName $module -Times 1 -Exactly -ParameterFilter { $Name -eq 'ProxyEnable' -and $Value -eq 0 }
        Should -Invoke Remove-ItemProperty -ModuleName $module -Times 3 -Exactly
    }

    It 'Restores the proxy settings from the backup and removes the ones that were not set' {
        $file = Join-Path -Path $TestDrive -ChildPath 'restore.json'
        [PSCustomObject]@{ ProxyEnable = 1; ProxyServer = 'proxy:8080'; AutoConfigURL = $null; ProxyOverride = $null } |
            ConvertTo-Json | Set-Content -Path $file
        Set-SPSProxySetting -Action 'Restore' -BackupFile $file | Out-Null
        Should -Invoke Set-ItemProperty -ModuleName $module -Times 1 -Exactly -ParameterFilter { $Name -eq 'ProxyServer' -and $Value -eq 'proxy:8080' }
        Should -Invoke Remove-ItemProperty -ModuleName $module -Times 1 -Exactly -ParameterFilter { $Name -eq 'AutoConfigURL' }
        Should -Invoke Remove-ItemProperty -ModuleName $module -Times 1 -Exactly -ParameterFilter { $Name -eq 'ProxyOverride' }
    }

    It 'Reports a missing backup file' {
        $info = Set-SPSProxySetting -Action 'Restore' -BackupFile (Join-Path $TestDrive 'missing.json') -InformationAction SilentlyContinue 6>&1
        $info.MessageData | Should -Match 'not found'
    }
}

Describe 'Resource management' {
    It 'Releases the COM objects in <Name>' -ForEach @(
        @{ Name = 'Add-SPSSheduledTask' }
        @{ Name = 'Remove-SPSSheduledTask' }
    ) {
        Get-ModuleSource -Name $Name | Should -Match 'ReleaseComObject\(\$TaskSvc\)'
    }

    It 'Removes the password variables in <Name>' -ForEach @(
        @{ Name = 'Add-SPSSheduledTask' }
        @{ Name = 'Install-SPSWakeUP' }
    ) {
        Get-ModuleSource -Name $Name | Should -Match 'Remove-Variable.*Password'
    }

    It 'Disposes the runspace pool and the job pipes' {
        $source = Get-ModuleSource -Name 'Invoke-SPSWebRequest'
        $source | Should -Match '\$Pool\.Dispose\(\)'
        $source | Should -Match '\$Job\.Pipe\.Dispose\(\)'
    }
}

Describe 'Install-SPSWakeUP' {
    It 'Quotes the script path in the scheduled task arguments' {
        Get-ModuleSource -Name 'Install-SPSWakeUP' | Should -Match '\$ActionArguments\s*=\s*"-ExecutionPolicy Bypass -File `"\$escapedScriptPath`""'
    }

    It 'Uses a PSCredential for the install account' {
        (Get-Command -Name Install-SPSWakeUP).Parameters['InstallAccount'].ParameterType | Should -Be ([System.Management.Automation.PSCredential])
    }
}
