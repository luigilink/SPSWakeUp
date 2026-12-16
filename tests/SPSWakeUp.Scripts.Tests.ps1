BeforeAll {
    $script:repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:distPath = Join-Path -Path $TestDrive -ChildPath 'dist'
    $script:templatePath = Join-Path -Path $repoRoot -ChildPath 'src\Scripts'
    & (Join-Path -Path $repoRoot -ChildPath 'build.ps1') -OutputPath $distPath | Out-Null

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

    It 'Has the same parameters as the template' {
        $names = {
            param($Path)
            (Get-ScriptAst -Path $Path).ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
        }
        @(& $names $generated) | Should -Be @(& $names $template)
    }

    It 'Defines every module function it calls' {
        $moduleFunctions = Get-ChildItem -Path (Join-Path $repoRoot 'src\SPSWakeUp.Common') -Recurse -Filter '*.ps1' | ForEach-Object BaseName
        $ast = Get-ScriptAst -Path $generated
        $defined = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true).Name
        $called = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -in $moduleFunctions } | Sort-Object -Unique
        $missing = $called | Where-Object { $_ -notin $defined }
        $missing | Should -BeNullOrEmpty
    }

    It 'Does not leave the dev-mode module import behind' {
        $content | Should -Not -Match 'SPSWakeUp\.Common'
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
