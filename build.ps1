[CmdletBinding()]
param
(
    [Parameter()]
    [System.String]
    $OutputPath = (Join-Path -Path $PSScriptRoot -ChildPath 'dist')
)

$ErrorActionPreference = 'Stop'

$moduleRoot = Join-Path -Path $PSScriptRoot -ChildPath 'src\SPSWakeUp.Common'
$templateRoot = Join-Path -Path $PSScriptRoot -ChildPath 'src\Scripts'
$version = (Import-PowerShellDataFile -Path (Join-Path -Path $moduleRoot -ChildPath 'SPSWakeUp.Common.psd1')).ModuleVersion
$config = Import-PowerShellDataFile -Path (Join-Path -Path $PSScriptRoot -ChildPath 'build.psd1')

$functionFile = @{}
foreach ($file in Get-ChildItem -Path $moduleRoot -Filter '*.ps1' -Recurse) {
    $functionFile[$file.BaseName] = $file.FullName
}

function Get-ModuleCall {
    param ([System.Management.Automation.Language.Ast] $Ast)
    $Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true) |
        ForEach-Object { $_.GetCommandName() } |
        Where-Object { $_ -and $functionFile.ContainsKey($_) } |
        Sort-Object -Unique
}

function ConvertTo-Text {
    param ([System.String] $Path)
    [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF).Replace("`r`n", "`n")
}

if (-not (Test-Path -Path $OutputPath)) {
    New-Item -Path $OutputPath -ItemType Directory | Out-Null
}
$OutputPath = (Resolve-Path -Path $OutputPath).ProviderPath

$utf8Bom = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true

foreach ($scriptName in $config.Scripts.Keys) {
    $names = @($config.Scripts[$scriptName])
    $missing = @($names | Where-Object { -not $functionFile.ContainsKey($_) })
    if ($missing) {
        throw "$scriptName : unknown function(s) in build.psd1: $($missing -join ', ')"
    }

    $bodies = foreach ($name in ($names | Sort-Object -Unique)) {
        (ConvertTo-Text -Path $functionFile[$name]).Trim()
    }
    $functionRegion = "#region functions`n" + ($bodies -join "`n`n") + "`n#endregion"

    $template = ConvertTo-Text -Path (Join-Path -Path $templateRoot -ChildPath $scriptName)
    $pattern = '(?s)#region SPSWakeUp\.Common\n.*?\n#endregion'
    if ($template -notmatch $pattern) {
        throw "$scriptName : '#region SPSWakeUp.Common' marker not found in the template."
    }
    $content = [regex]::Replace($template, $pattern, [System.Text.RegularExpressions.MatchEvaluator] { $functionRegion })
    $content = $content.Replace('{{Version}}', $version)

    $target = Join-Path -Path $OutputPath -ChildPath $scriptName
    [System.IO.File]::WriteAllText($target, $content.Replace("`n", "`r`n"), $utf8Bom)

    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($target, [ref] $tokens, [ref] $errors)
    if ($errors) {
        throw "$scriptName : parse error: $($errors[0].Message) (line $($errors[0].Extent.StartLineNumber))"
    }

    $notEmbedded = @(Get-ModuleCall -Ast $ast | Where-Object { $_ -notin $names })
    if ($notEmbedded) {
        throw "$scriptName : calls module function(s) missing from build.psd1: $($notEmbedded -join ', ')"
    }
    $unused = @($names | Where-Object { $_ -notin (Get-ModuleCall -Ast $ast) })
    if ($unused) {
        Write-Warning "$scriptName : embedded but never called: $($unused -join ', ')"
    }

    Write-Output "$scriptName v$version : $($names.Count) functions -> $target"
}
