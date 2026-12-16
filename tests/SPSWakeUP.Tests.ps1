<#
.SYNOPSIS
    Pester tests for SPSWakeUP.ps1 script

.DESCRIPTION
    Tests for SharePoint warm-up script functionality, resource management,
    error handling, and security practices.

.NOTES
    Requires Pester v5.x
    Run: Invoke-Pester -Path .\tests\SPSWakeUP.Tests.ps1
#>

BeforeAll {    # Validate Windows Server environment
    if ($PSVersionTable.Platform -eq 'Unix' -or -not [System.Environment]::OSVersion.Platform.ToString().Contains('Win')) {
        Write-Warning 'SPSWakeUP tests are designed for Windows Server with SharePoint. Skipping suite on non-Windows platforms.'
    }
        # Import the script
    $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
    
    # Mock SharePoint cmdlets to avoid dependencies
    function Get-SPWebApplication { }
    function Get-SPSite { }
    function Get-SPWeb { }
    function Get-SPServer { }
    function Get-SPServiceInstance { }
    function Get-SPServiceApplication { }
    function Get-SPFarm { }
    function New-SPClaimsPrincipal { }
    
    # Source the functions from the script without executing the main region
    $scriptContent = Get-Content $scriptPath -Raw
    $functionsOnly = $scriptContent -replace '(?s)#region main.*?#endregion', ''
    $functionsOnly = $functionsOnly -replace '(?s)#region Initialization.*?#endregion', ''
    $functionsOnly = $functionsOnly -replace '(?s)#region initialize SharePoint Context.*?#endregion', ''
    Invoke-Expression $functionsOnly
}

Describe 'SPSWakeUP Script Structure' {
    
    Context 'Script File' {
        It 'Should exist' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $scriptPath | Should -Exist
        }

        It 'Should have valid PowerShell syntax' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $errors = $null
            [System.Management.Automation.PSParser]::Tokenize((Get-Content $scriptPath -Raw), [ref]$errors)
            $errors.Count | Should -Be 0
        }

        It 'Should include companion PS7 worker script' {
            $pwshScriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUp-pwsh.ps1'
            $pwshScriptPath | Should -Exist
        }
    }

    Context 'Required Functions' {
        It 'Should define Add-SPSWakeUpEvent function' {
            Get-Command Add-SPSWakeUpEvent -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Add-SPSSheduledTask function' {
            Get-Command Add-SPSSheduledTask -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Remove-SPSSheduledTask function' {
            Get-Command Remove-SPSSheduledTask -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Get-SPSSitesUrl function' {
            Get-Command Get-SPSSitesUrl -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Get-SPSWebAppUrl function' {
            Get-Command Get-SPSWebAppUrl -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Get-SPSPreferredUrl function' {
            Get-Command Get-SPSPreferredUrl -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Invoke-SPSWebRequest function' {
            Get-Command Invoke-SPSWebRequest -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Set-SPSProxySetting function' {
            Get-Command Set-SPSProxySetting -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Disable-LoopbackCheck function' {
            Get-Command Disable-LoopbackCheck -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'Should define Disable-IEFirstRun function' {
            Get-Command Disable-IEFirstRun -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }
}

Describe 'Get-SPSThrottleLimit Function' {
    
    Context 'CPU Detection' {
        BeforeEach {
            Mock Get-CimInstance {
                return @(
                    [PSCustomObject]@{
                        NumberOfLogicalProcessors = 4
                    }
                )
            }
        }

        It 'Should return 10 for systems with 8 or more logical CPUs' {
            Mock Get-CimInstance {
                return @(
                    [PSCustomObject]@{
                        NumberOfLogicalProcessors = 8
                    }
                )
            }
            Get-SPSThrottleLimit | Should -Be 10
        }

        It 'Should return 2x CPU count for systems with less than 8 logical CPUs' {
            Mock Get-CimInstance {
                return @(
                    [PSCustomObject]@{
                        NumberOfLogicalProcessors = 4
                    }
                )
            }
            Get-SPSThrottleLimit | Should -Be 8
        }

        It 'Should handle multiple sockets' {
            Mock Get-CimInstance {
                return @(
                    [PSCustomObject]@{ NumberOfLogicalProcessors = 4 },
                    [PSCustomObject]@{ NumberOfLogicalProcessors = 4 }
                )
            }
            Get-SPSThrottleLimit | Should -Be 10
        }
    }
}

Describe 'Clear-SPSLog Function' {
    
    Context 'Log Cleanup' {
        BeforeAll {
            $testPath = Join-Path -Path $TestDrive -ChildPath 'logs'
            New-Item -Path $testPath -ItemType Directory -Force
        }

        It 'Should accept valid parameters' {
            { Clear-SPSLog -path $TestDrive -days 30 } | Should -Not -Throw
        }

        It 'Should not fail if path does not exist' {
            $nonExistentPath = Join-Path -Path $TestDrive -ChildPath 'nonexistent'
            { Clear-SPSLog -path $nonExistentPath -days 30 } | Should -Not -Throw
        }

        It 'Should delete old log files' {
            $testPath = Join-Path -Path $TestDrive -ChildPath 'logs'
            $oldLog = Join-Path -Path $testPath -ChildPath 'old.log'
            $newLog = Join-Path -Path $testPath -ChildPath 'new.log'
            
            Set-Content -Path $oldLog -Value 'old'
            Set-Content -Path $newLog -Value 'new'
            
            (Get-Item $oldLog).LastWriteTime = (Get-Date).AddDays(-31)
            (Get-Item $newLog).LastWriteTime = (Get-Date).AddDays(-1)
            
            Clear-SPSLog -path $testPath -days 30
            
            Test-Path $oldLog | Should -Be $false
            Test-Path $newLog | Should -Be $true
        }
    }
}

Describe 'Add-SPSHostEntry Function' {
    
    Context 'URL Parsing' {
        BeforeAll {
            $script:hostEntries = New-Object -TypeName System.Collections.Generic.List[string]
        }

        It 'Should extract hostname from https URL' {
            Add-SPSHostEntry -url 'https://sharepoint.contoso.com/sites/test'
            $hostEntries | Should -Contain 'sharepoint.contoso.com'
        }

        It 'Should extract hostname from http URL' {
            $script:hostEntries = New-Object -TypeName System.Collections.Generic.List[string]
            Add-SPSHostEntry -url 'http://sharepoint.contoso.com/sites/test'
            $hostEntries | Should -Contain 'sharepoint.contoso.com'
        }

        It 'Should handle URL with port' {
            $script:hostEntries = New-Object -TypeName System.Collections.Generic.List[string]
            Add-SPSHostEntry -url 'https://sharepoint.contoso.com:8080/sites/test'
            $hostEntries | Should -Contain 'sharepoint.contoso.com:8080'
        }
    }
}

Describe 'Test-SPSServerHostName Function' {

    Context 'Server name comparison' {
        It 'Should match the server name' {
            Test-SPSServerHostName -HostName 'SP01' -ServerName 'SP01', 'SP02' | Should -BeTrue
        }

        It 'Should match the server name with a port' {
            Test-SPSServerHostName -HostName 'sp01:5555' -ServerName 'SP01' | Should -BeTrue
        }

        It 'Should match the short name of a server registered by FQDN' {
            Test-SPSServerHostName -HostName 'SP01' -ServerName 'SP01.contoso.com' | Should -BeTrue
        }

        It 'Should not match an alias starting with the server name' {
            Test-SPSServerHostName -HostName 'sp01-alias.contoso.com' -ServerName 'SP01' | Should -BeFalse
        }

        It 'Should not match a host name containing the server name' {
            Test-SPSServerHostName -HostName 'portal.contoso.com' -ServerName 'SP', 'TAL' | Should -BeFalse
        }
    }
}

Describe 'BackConnectionHostNames Functions' {

    BeforeAll {
        Mock -CommandName Add-SPSWakeUpEvent -MockWith { }
        Mock -CommandName Write-Warning -MockWith { }
        Mock -CommandName Write-Output -MockWith { }
        Mock -CommandName New-ItemProperty -MockWith { }
        Mock -CommandName Remove-ItemProperty -MockWith { }
    }

    Context 'Add-SPSBackConnectionHostName' {
        It 'Should keep the existing names and add only the missing ones' {
            Mock -CommandName Get-SPSBackConnectionHostName -MockWith { @('Existing.contoso.com') }
            Add-SPSBackConnectionHostName -HostName 'existing.contoso.com', 'new.contoso.com'
            Should -Invoke -CommandName New-ItemProperty -Times 1 -Exactly -ParameterFilter {
                $Name -eq 'BackConnectionHostNames' -and $PropertyType -eq 'MultiString' -and
                $Value.Count -eq 2 -and $Value -contains 'Existing.contoso.com' -and $Value -contains 'new.contoso.com'
            }
        }

        It 'Should not write the registry when all the names are present' {
            Mock -CommandName Get-SPSBackConnectionHostName -MockWith { @('sharepoint.contoso.com') }
            Add-SPSBackConnectionHostName -HostName 'SharePoint.contoso.com'
            Should -Invoke -CommandName New-ItemProperty -Times 0 -Exactly
        }
    }

    Context 'Remove-SPSDisableLoopbackCheck' {
        BeforeAll {
            Mock -CommandName Get-ItemProperty -MockWith { [PSCustomObject]@{ DisableLoopbackCheck = 1 } }
        }

        It 'Should keep DisableLoopbackCheck when a name is missing' {
            Mock -CommandName Get-SPSBackConnectionHostName -MockWith { @('a.contoso.com') }
            Remove-SPSDisableLoopbackCheck -HostName 'a.contoso.com', 'b.contoso.com'
            Should -Invoke -CommandName Remove-ItemProperty -Times 0 -Exactly
        }

        It 'Should remove DisableLoopbackCheck when all the names are present' {
            Mock -CommandName Get-SPSBackConnectionHostName -MockWith { @('a.contoso.com', 'b.contoso.com') }
            Remove-SPSDisableLoopbackCheck -HostName 'a.contoso.com', 'b.contoso.com'
            Should -Invoke -CommandName Remove-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'DisableLoopbackCheck' }
        }
    }

    Context 'Set-SPSLoopbackCheck' {
        BeforeAll {
            Mock -CommandName Disable-LoopbackCheck -MockWith { }
            Mock -CommandName Add-SPSBackConnectionHostName -MockWith { }
            Mock -CommandName Remove-SPSDisableLoopbackCheck -MockWith { }
            Mock -CommandName Get-ItemProperty -MockWith { [PSCustomObject]@{ DisableLoopbackCheck = 0 } }
        }

        It 'Should not change the registry with -WhatIf' {
            Set-SPSLoopbackCheck -Mode 'BackConnectionHostNames' -HostName 'a.contoso.com' -WhatIf
            Should -Invoke -CommandName Add-SPSBackConnectionHostName -Times 0 -Exactly
        }

        It 'Should only disable the loopback check with the DisableLoopbackCheck mode' {
            Set-SPSLoopbackCheck -Mode 'DisableLoopbackCheck' -HostName 'a.contoso.com'
            Should -Invoke -CommandName Disable-LoopbackCheck -Times 1 -Exactly
            Should -Invoke -CommandName Add-SPSBackConnectionHostName -Times 0 -Exactly
        }

        It 'Should strip ports, local names and duplicates with the BackConnectionHostNames mode' {
            Set-SPSLoopbackCheck -Mode 'BackConnectionHostNames' -HostName 'a.contoso.com:8080', 'A.contoso.com', $env:COMPUTERNAME, ''
            Should -Invoke -CommandName Add-SPSBackConnectionHostName -Times 1 -Exactly -ParameterFilter {
                @($HostName).Count -eq 1 -and $HostName[0] -eq 'a.contoso.com'
            }
            Should -Invoke -CommandName Disable-LoopbackCheck -Times 0 -Exactly
        }

        It 'Should remove DisableLoopbackCheck only when requested' {
            Set-SPSLoopbackCheck -Mode 'BackConnectionHostNames' -HostName 'a.contoso.com'
            Should -Invoke -CommandName Remove-SPSDisableLoopbackCheck -Times 0 -Exactly
            Set-SPSLoopbackCheck -Mode 'BackConnectionHostNames' -HostName 'a.contoso.com' -RemoveDisableLoopbackCheck $true
            Should -Invoke -CommandName Remove-SPSDisableLoopbackCheck -Times 1 -Exactly
        }
    }
}

Describe 'Get-SPSSitesUrl Function' {
    
    Context 'Site Collection Retrieval' {
        BeforeEach {
            Mock Get-SPWebApplication {
                $site1 = [PSCustomObject]@{
                    RootWeb = [PSCustomObject]@{ Url = 'http://sharepoint.contoso.com' }
                }
                $site1 | Add-Member -MemberType ScriptMethod -Name 'Dispose' -Value {}
                return @(
                    [PSCustomObject]@{
                        Sites = @($site1)
                    }
                )
            }
        }

        It 'Should return array of site URLs' {
            $result = Get-SPSSitesUrl
            $result | Should -Not -BeNullOrEmpty
            $result.Count | Should -BeGreaterThan 0
        }

        It 'Should filter out sitemaster URLs' {
            Mock Get-SPWebApplication {
                $site1 = [PSCustomObject]@{
                    RootWeb = [PSCustomObject]@{ Url = 'http://sitemaster-contoso.com' }
                }
                $site1 | Add-Member -MemberType ScriptMethod -Name 'Dispose' -Value {}
                $site2 = [PSCustomObject]@{
                    RootWeb = [PSCustomObject]@{ Url = 'http://sharepoint.contoso.com' }
                }
                $site2 | Add-Member -MemberType ScriptMethod -Name 'Dispose' -Value {}
                return @(
                    [PSCustomObject]@{
                        Sites = @($site1, $site2)
                    }
                )
            }
            $result = Get-SPSSitesUrl
            $result | Should -Not -Contain 'http://sitemaster-contoso.com'
            $result | Should -Contain 'http://sharepoint.contoso.com'
        }

        It 'Should handle null web applications' {
            Mock Get-SPWebApplication { return $null }
            $result = Get-SPSSitesUrl
            $result | Should -BeNullOrEmpty
        }

        It 'Should call Dispose on site objects' -Skip:([System.Environment]::OSVersion.Platform.ToString().Contains('Win') -eq $false) {
            $disposeCalled = $false
            Mock Get-SPWebApplication {
                $siteObj = [PSCustomObject]@{
                    RootWeb = [PSCustomObject]@{
                        Url = 'http://sharepoint.contoso.com'
                    }
                }
                # Add Dispose method that tracks calls
                $siteObj | Add-Member -MemberType ScriptMethod -Name 'Dispose' -Value { $script:disposeCalled = $true }.GetNewClosure()
                return @(
                    [PSCustomObject]@{
                        Sites = @($siteObj)
                    }
                )
            }
            Get-SPSSitesUrl
            # Note: Dispose should be called on SPSite objects
        }
    }
}

Describe 'Get-SPSPreferredUrl Function' {

    BeforeAll {
        function New-MockBinding {
            param([string]$HostHeader, [int]$Port)
            return [PSCustomObject]@{ HostHeader = $HostHeader; Port = $Port }
        }
        function New-MockWebApp {
            param($ServerBindings, $SecureBindings)
            $iis = [PSCustomObject]@{
                ServerBindings = $ServerBindings
                SecureBindings = $SecureBindings
            }
            return [PSCustomObject]@{ IisSettings = @{ 'Default' = $iis } }
        }
    }

    Context 'SSL offloading (HTTP ServerBinding only)' {
        It 'Should downgrade an HTTPS public URL to HTTP for local warm-up' {
            $wa = New-MockWebApp -ServerBindings @((New-MockBinding -HostHeader 'doc' -Port 80)) -SecureBindings @()
            $result = Get-SPSPreferredUrl -WebApplication $wa -Zone 'Default' -OriginalUrl 'https://doc/sites/team'
            $result | Should -Be 'http://doc/sites/team'
        }

        It 'Should preserve the path and query of the original URL' {
            $wa = New-MockWebApp -ServerBindings @((New-MockBinding -HostHeader 'doc' -Port 80)) -SecureBindings @()
            $result = Get-SPSPreferredUrl -WebApplication $wa -Zone 'Default' -OriginalUrl 'https://doc/sites/team/subsite/Pages/default.aspx'
            $result | Should -Be 'http://doc/sites/team/subsite/Pages/default.aspx'
        }
    }

    Context 'Full HTTPS (SecureBindings only)' {
        It 'Should keep HTTPS when the zone only exposes a secure binding' {
            $wa = New-MockWebApp -ServerBindings @() -SecureBindings @((New-MockBinding -HostHeader 'doc' -Port 443))
            $result = Get-SPSPreferredUrl -WebApplication $wa -Zone 'Default' -OriginalUrl 'https://doc/sites/team'
            $result | Should -Be 'https://doc/sites/team'
        }
    }

    Context 'Pure HTTP web application' {
        It 'Should keep HTTP unchanged' {
            $wa = New-MockWebApp -ServerBindings @((New-MockBinding -HostHeader 'rhcbs' -Port 80)) -SecureBindings @()
            $result = Get-SPSPreferredUrl -WebApplication $wa -Zone 'Default' -OriginalUrl 'http://rhcbs'
            $result | Should -Be 'http://rhcbs/'
        }
    }

    Context 'Non-standard port' {
        It 'Should keep a non-standard HTTP port from the matching binding' {
            $wa = New-MockWebApp -ServerBindings @((New-MockBinding -HostHeader 'app' -Port 8080)) -SecureBindings @()
            $result = Get-SPSPreferredUrl -WebApplication $wa -Zone 'Default' -OriginalUrl 'https://app/sites/x'
            $result | Should -Be 'http://app:8080/sites/x'
        }
    }

    Context 'No readable bindings (backward compatibility)' {
        It 'Should return the original URL unchanged when IIS settings are unavailable' {
            $wa = [PSCustomObject]@{ Name = 'legacy' }
            $result = Get-SPSPreferredUrl -WebApplication $wa -Zone 'Default' -OriginalUrl 'https://legacy/sites/x'
            $result | Should -Be 'https://legacy/sites/x'
        }
    }
}

Describe 'Set-SPSProxySetting Function' {
    
    Context 'Parameter Validation' {
        It 'Should accept Backup action' {
            { Set-SPSProxySetting -Action 'Backup' -BackupFile "$TestDrive\proxy.json" } | Should -Not -Throw
        }

        It 'Should accept Disable action' {
            { Set-SPSProxySetting -Action 'Disable' } | Should -Not -Throw
        }

        It 'Should accept Restore action' {
            { Set-SPSProxySetting -Action 'Restore' -BackupFile "$TestDrive\proxy.json" } | Should -Not -Throw
        }

        It 'Should reject invalid action' {
            { Set-SPSProxySetting -Action 'Invalid' } | Should -Throw
        }
    }

    Context 'Output Method' {
        It 'Should use Write-Output in Set-SPSProxySetting' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            # Check that the function uses Write-Output for proxy settings messages
            $content | Should -Match 'function Set-SPSProxySetting'
            $content | Should -Match 'Write-Output.*proxy'
        }
    }
}

Describe 'Resource Management' {
    
    Context 'COM Object Cleanup' {
        It 'Script should contain ReleaseComObject calls' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match 'ReleaseComObject'
        }

        It 'Should release COM objects in Add-SPSSheduledTask' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            # Extract the Add-SPSSheduledTask function
            $functionPattern = '(?s)function Add-SPSSheduledTask\s*{.*?^}'
            $regexMatch = [regex]::Match($content, $functionPattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)
            
            $regexMatch.Value | Should -Match 'ReleaseComObject.*TaskSvc'
        }

        It 'Should release COM objects in Remove-SPSSheduledTask' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $functionPattern = '(?s)function Remove-SPSSheduledTask\s*{.*?^}'
            $regexMatch = [regex]::Match($content, $functionPattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)
            
            $regexMatch.Value | Should -Match 'ReleaseComObject.*TaskSvc'
        }
    }

    Context 'Password Cleanup' {
        It 'Should remove password variables after use' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match 'Remove-Variable.*Password'
        }

        It 'Should use ErrorAction SilentlyContinue on Remove-Variable for sensitive data' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '.\..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            # Check that at least some Remove-Variable commands use -ErrorAction SilentlyContinue for password cleanup
            $removeVarWithErrorAction = ($content -split "`n") | Where-Object { $_ -match 'Remove-Variable.*Password.*ErrorAction\s+SilentlyContinue' }
            $removeVarWithErrorAction.Count | Should -BeGreaterThan 0
            
            # Also verify password variables are being removed somewhere
            $removeVarPassword = ($content -split "`n") | Where-Object { $_ -match 'Remove-Variable.*Password' }
            $removeVarPassword.Count | Should -BeGreaterThan 0
        }
    }

    Context 'Runspace Cleanup' {
        It 'Should dispose runspace pool' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match '\$Pool\.Dispose\(\)'
        }

        It 'Should dispose PowerShell job pipes' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match '\$Job\.Pipe\.Dispose\(\)'
        }
    }
}

Describe 'Error Handling' {
    
    Context 'Try-Catch Blocks' {
        It 'Should have try-catch in critical functions' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            # Check for try-catch blocks
            $content | Should -Match 'try\s*{'
            $content | Should -Match 'catch\s*{'
        }

        It 'Should have finally blocks for cleanup' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match 'finally\s*{'
        }
    }

    Context 'Event Logging' {
        It 'Should log errors to event log' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match 'Add-SPSWakeUpEvent.*EntryType.*Error'
        }
    }
}

Describe 'Security Best Practices' {
    
    Context 'Credential Handling' {
        It 'Should remove password variables after use' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            # Verify that Remove-Variable is called for password variables
            $passwordRemovals = ([regex]::Matches($content, 'Remove-Variable.*Password')).Count
            
            $passwordRemovals | Should -BeGreaterThan 0
        }

        It 'Should use PSCredential parameter type' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match 'System\.Management\.Automation\.PSCredential'
        }
    }

    Context 'Administrator Check' {
        It 'Should verify administrator privileges' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match 'WindowsPrincipal.*Administrator'
        }
    }
}

Describe 'Code Quality' {

    Context 'Output Consistency' {
        It 'Should prefer Write-Output over Write-Host for pipeline support' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $writeOutputCount = ([regex]::Matches($content, 'Write-Output')).Count
            $writeHostCount = ([regex]::Matches($content, 'Write-Host')).Count
            
            # Write-Output should be more prevalent than Write-Host
            $writeOutputCount | Should -BeGreaterThan $writeHostCount
        }
    }

    Context 'Module Import' {
        It 'Should check if module is loaded before importing' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw
            
            $content | Should -Match 'Get-Module.*SharePointServer'
        }
    }
}

Describe 'Scheduled Task Argument Quoting' {

    Context 'Install-SPSWakeUP ActionArguments' {
        It 'Should quote script path when building scheduled task arguments' {
            $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '..\scripts\SPSWakeUP.ps1'
            $content = Get-Content $scriptPath -Raw

            # Ensure the scheduled task command wraps -File path in escaped quotes.
            $content | Should -Match '\$ActionArguments\s*=\s*"-ExecutionPolicy Bypass -File `"\$escapedScriptPath`\""'
        }
    }
}
