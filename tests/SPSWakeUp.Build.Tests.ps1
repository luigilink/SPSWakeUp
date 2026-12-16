BeforeAll {
    $script:repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:outputPath = Join-Path -Path $TestDrive -ChildPath 'dist'
    $script:version = (Import-PowerShellDataFile -Path (Join-Path $repoRoot 'build/build.psd1')).ScriptVersion
    $script:buildScript = Join-Path -Path $repoRoot -ChildPath 'build/build.ps1'
    & $buildScript -OutputPath $outputPath | Out-Null
}

Describe 'build.ps1' {
    It 'generates the two scripts' {
        Join-Path $outputPath 'SPSWakeUP.ps1' | Should -Exist
        Join-Path $outputPath 'SPSWakeUp-pwsh.ps1' | Should -Exist
    }

    It 'accepts a relative output path' {
        Push-Location -Path $TestDrive
        try {
            & $buildScript -OutputPath '.\relative' | Out-Null
            Join-Path $TestDrive 'relative\SPSWakeUP.ps1' | Should -Exist
        }
        finally {
            Pop-Location
        }
    }

    It 'writes UTF-8 with BOM and CRLF' {
        foreach ($name in 'SPSWakeUP.ps1', 'SPSWakeUp-pwsh.ps1') {
            $bytes = [System.IO.File]::ReadAllBytes((Join-Path $outputPath $name))
            $bytes[0..2] | Should -Be @(0xEF, 0xBB, 0xBF)
            [System.Text.Encoding]::UTF8.GetString($bytes) | Should -Not -Match '(?<!\r)\n'
        }
    }

    It 'sets the script version everywhere in <Name>' -ForEach @(
        @{ Name = 'SPSWakeUP.ps1' }
        @{ Name = 'SPSWakeUp-pwsh.ps1' }
    ) {
        $path = Join-Path $outputPath $Name
        $content = Get-Content -Path $path -Raw
        $content | Should -Not -Match '\{\{Version\}\}'
        $content | Should -Match "(?m)^\s+\.VERSION $([regex]::Escape($version))\s*$"
        $content | Should -Match "(?m)^\s+Version:\s+$([regex]::Escape($version))\s*$"
        $content | Should -Match ('(?m)^\$(script:)?spsWakeupVersion = ''' + [regex]::Escape($version) + '''')
        (Test-ScriptFileInfo -Path $path).Version.ToString() | Should -Be $version
    }

    It 'does not import the module in <Name>' -ForEach @(
        @{ Name = 'SPSWakeUP.ps1' }
        @{ Name = 'SPSWakeUp-pwsh.ps1' }
    ) {
        Get-Content -Path (Join-Path $outputPath $Name) -Raw | Should -Not -Match 'SPSWakeUp\.Common'
    }

    It 'defines every function listed in build.psd1 in <Name>' -ForEach @(
        @{ Name = 'SPSWakeUP.ps1' }
        @{ Name = 'SPSWakeUp-pwsh.ps1' }
    ) {
        $config = Import-PowerShellDataFile -Path (Join-Path $repoRoot 'build/build.psd1')
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $outputPath $Name), [ref] $null, [ref] $null)
        $defined = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true).Name
        $defined | Sort-Object | Should -Be ($config.Scripts[$Name] | Sort-Object)
    }

    It 'fails when a called module function is not listed' {
        $fakeRoot = Join-Path -Path $TestDrive -ChildPath 'repo'
        Copy-Item -Path (Join-Path $repoRoot 'src') -Destination (Join-Path $fakeRoot 'src') -Recurse
        New-Item -Path (Join-Path $fakeRoot 'build') -ItemType Directory | Out-Null
        Copy-Item -Path $buildScript -Destination (Join-Path $fakeRoot 'build')
        $config = Get-Content -Path (Join-Path $repoRoot 'build/build.psd1') -Raw
        Set-Content -Path (Join-Path $fakeRoot 'build/build.psd1') -Value ($config -replace "(?m)^\s+'Clear-SPSLog'\r?\n", '')
        { & (Join-Path $fakeRoot 'build/build.ps1') -OutputPath (Join-Path $fakeRoot 'dist') } | Should -Throw '*Clear-SPSLog*'
    }
}

Describe 'stage-module.ps1' {
    BeforeAll {
        $script:stageScript = Join-Path -Path $repoRoot -ChildPath '.github\scripts\stage-module.ps1'
        $script:staged = & $stageScript -Destination (Join-Path $TestDrive 'stage')
        $script:sourceManifest = Import-PowerShellDataFile -Path (Join-Path $repoRoot 'src\SPSWakeUp.Common\SPSWakeUp.Common.psd1')
    }

    AfterAll {
        Remove-Module -Name 'SPSWakeUp-Module' -Force -ErrorAction SilentlyContinue
    }

    It 'names the folder, the manifest and the root module SPSWakeUp-Module' {
        Split-Path -Path $staged -Leaf | Should -Be 'SPSWakeUp-Module'
        Join-Path $staged 'SPSWakeUp-Module.psd1' | Should -Exist
        Join-Path $staged 'SPSWakeUp-Module.psm1' | Should -Exist
        (Import-PowerShellDataFile -Path (Join-Path $staged 'SPSWakeUp-Module.psd1')).RootModule | Should -Be 'SPSWakeUp-Module.psm1'
    }

    It 'rejects a name outside the staging folder' {
        { & $stageScript -Destination (Join-Path $TestDrive 'stage2') -Name '..\keep' } | Should -Throw '*Invalid module name*'
    }

    It 'does not delete the source module' {
        { & $stageScript -Destination (Join-Path $repoRoot 'src') -Name 'SPSWakeUp.Common' } | Should -Throw '*must not be*'
        Join-Path $repoRoot 'src\SPSWakeUp.Common\SPSWakeUp.Common.psd1' | Should -Exist
    }

    It 'accepts a relative destination' {
        Push-Location -Path $TestDrive
        try {
            $relative = & $stageScript -Destination 'rel'
        }
        finally {
            Pop-Location
        }
        Join-Path $TestDrive 'rel\SPSWakeUp-Module\SPSWakeUp-Module.psd1' | Should -Exist
    }

    It 'imports with the version and the functions of the source module' {
        $module = Import-Module -Name (Join-Path $staged 'SPSWakeUp-Module.psd1') -Force -PassThru
        $module.Version.ToString() | Should -Be $sourceManifest.ModuleVersion
        $module.ExportedFunctions.Keys | Sort-Object | Should -Be ($sourceManifest.FunctionsToExport | Sort-Object)
        & $module { $script:spsWakeupVersion } | Should -Be $sourceManifest.ModuleVersion
    }
}
