BeforeAll {
    $script:repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:distPath = Join-Path -Path $TestDrive -ChildPath 'dist'
    $script:templatePath = Join-Path -Path $repoRoot -ChildPath 'src\Scripts'
    & (Join-Path -Path $repoRoot -ChildPath 'build/build.ps1') -OutputPath $distPath | Out-Null

    function script:Get-ScriptAst {
        param([string] $Path)
        [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref] $null, [ref] $null)
    }
}

Describe 'Generated scripts' -ForEach @(
    @{ Name = 'SPSWakeUP.ps1' }
    @{ Name = 'SPSWakeUp-pwsh.ps1' }
) {
    BeforeAll {
        $script:generated = Join-Path -Path $distPath -ChildPath $Name
        $script:template = Join-Path -Path $templatePath -ChildPath $Name
        $script:content = Get-Content -Path $generated -Raw
    }

    It 'Has valid PowerShell syntax' {
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($generated, [ref] $null, [ref] $errors)
        $errors | Should -BeNullOrEmpty
    }

    It 'Has the same parameter declarations as the template' {
        $declarations = {
            param($Path)
            (Get-ScriptAst -Path $Path).ParamBlock.Parameters | ForEach-Object { $_.Extent.Text -replace '\s+', ' ' }
        }
        @(& $declarations $generated) | Should -Be @(& $declarations $template)
    }

    It 'Only calls functions it defines, PowerShell commands and the known SharePoint cmdlets' {
        $externalCommands = @(
            'Get-CimInstance'
            'Get-SPServer'
            'Get-SPServiceApplication'
            'Get-SPServiceInstance'
            'Get-SPWebApplication'
            'New-SPClaimsPrincipal'
        )
        $ast = Get-ScriptAst -Path $generated
        $defined = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true).Name
        $called = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique
        $unknown = $called | Where-Object {
            $_ -notin $defined -and $_ -notin $externalCommands -and -not (Get-Command -Name $_ -ErrorAction SilentlyContinue)
        }
        $unknown | Should -BeNullOrEmpty
    }

    It 'Does not leave the dev-mode module import behind' {
        $content | Should -Not -Match 'SPSWakeUp\.Common'
    }

    It 'Reports progress with Write-Information and shows it by default' {
        $content | Should -Not -Match 'Write-Output'
        $content | Should -Match "ContainsKey\('InformationAction'\)"
        $content | Should -Match "\`$InformationPreference = 'Continue'"
    }
}

Describe 'SPSWakeUP.ps1' {
    BeforeAll {
        $script:content = Get-Content -Path (Join-Path $distPath 'SPSWakeUP.ps1') -Raw
    }

    It 'Verifies the administrator privileges' {
        $content | Should -Match 'WindowsPrincipal.*Administrator'
    }

    It 'Loads the SharePointServer module only when needed' {
        $content | Should -Match 'Get-Module.*SharePointServer'
    }

    It 'Takes a PSCredential for the install account' {
        $content | Should -Match 'System\.Management\.Automation\.PSCredential'
    }

    It 'Logs the errors in the event log and cleans up in finally blocks' {
        $content | Should -Match 'Add-SPSWakeUpEvent.*EntryType.*Error'
        $content | Should -Match 'finally\s*{'
    }

    It 'Passes -InformationAction on to the warm-up script' {
        $content | Should -Match '-InformationAction \$\(\$PSBoundParameters\[.InformationAction.\]\)'
        ([regex]::Matches($content, '-InputJsonPath `\"\$jsonPath`\"\$informationArgs')).Count | Should -Be 2
    }

    It 'Passes -Transcript on to the warm-up script' {
        $content | Should -Match '(?s)if \(\$Transcript\)\s*{\s*\$informationArgs \+= .\s*-Transcript:\$true.'
    }

    It 'Honors -WhatIf for the power plan change' {
        $content | Should -Match 'ShouldProcess\([^)]*\)\)\s*{\s*Start-Process[^\r\n]*powercfg'
    }
}

Describe 'SPSWakeUp-pwsh.ps1' {
    BeforeAll {
        $script:content = Get-Content -Path (Join-Path $distPath 'SPSWakeUp-pwsh.ps1') -Raw
    }

    It 'Requires PowerShell 7' {
        $content | Should -Match '#Requires\s+-Version\s+7\.0'
    }

    It 'Supports the common parameters such as -InformationAction' {
        (Get-ScriptAst -Path (Join-Path $distPath 'SPSWakeUp-pwsh.ps1')).ParamBlock.Attributes.TypeName.Name | Should -Contain 'CmdletBinding'
    }

    It 'Warms up in parallel with the throttle limit' {
        $content | Should -Match 'ForEach-Object\s+-ThrottleLimit\s+\$ThrottleLimit\s+-Parallel'
    }

    It 'Skips the certificate check and allows default credentials over HTTP' {
        $content | Should -Match 'SkipCertificateCheck'
        $content | Should -Match 'AllowUnencryptedAuthentication'
    }

    It 'Reports the PowerShell version in the summary' {
        $content | Should -Match 'PowerShell Version\s*:\s*\$\(\$PSVersionTable\.PSVersion\)'
    }
}
