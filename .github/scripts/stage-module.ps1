[CmdletBinding()]
param
(
    [Parameter(Mandatory = $true)]
    [System.String]
    $Destination,

    [Parameter()]
    [System.String]
    $Name = 'SPSWakeUp-Module'
)

# Copies src/SPSWakeUp.Common to <Destination>/<Name> and renames the folder, the manifest
# and the root module, because Publish-Module needs the three to carry the published name.
$ErrorActionPreference = 'Stop'

if ($Name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$' -or $Name -match '\.\.') {
    throw "Invalid module name '$Name': use a single name without path separators."
}

# Absolute paths, so that the .NET calls and the cmdlets agree whatever the current location
$source = [System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\..\src\SPSWakeUp.Common'))
if (-not [System.IO.Path]::IsPathRooted($Destination)) {
    $Destination = Join-Path -Path (Get-Location -PSProvider FileSystem).ProviderPath -ChildPath $Destination
}
$Destination = [System.IO.Path]::GetFullPath($Destination)
$target = Join-Path -Path $Destination -ChildPath $Name

$separator = [System.IO.Path]::DirectorySeparatorChar
$sourcePrefix = $source.TrimEnd($separator) + $separator
$targetPrefix = $target.TrimEnd($separator) + $separator
if ($sourcePrefix.StartsWith($targetPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or $targetPrefix.StartsWith($sourcePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "The staging folder '$target' must not be, contain or be inside the source module '$source'."
}

if (Test-Path -Path $target) {
    Remove-Item -Path $target -Recurse -Force
}
New-Item -Path $Destination -ItemType Directory -Force | Out-Null
Copy-Item -Path $source -Destination $target -Recurse

Rename-Item -Path (Join-Path -Path $target -ChildPath 'SPSWakeUp.Common.psm1') -NewName "$Name.psm1"
Rename-Item -Path (Join-Path -Path $target -ChildPath 'SPSWakeUp.Common.psd1') -NewName "$Name.psd1"

$manifest = Join-Path -Path $target -ChildPath "$Name.psd1"
$text = [System.IO.File]::ReadAllText($manifest)
$staged = $text -replace "RootModule\s*=\s*'SPSWakeUp\.Common\.psm1'", "RootModule        = '$Name.psm1'"
if ($staged -eq $text) {
    throw 'RootModule line not found in the manifest.'
}
[System.IO.File]::WriteAllText($manifest, $staged, (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true))

Test-ModuleManifest -Path $manifest | Out-Null
Write-Output $target
