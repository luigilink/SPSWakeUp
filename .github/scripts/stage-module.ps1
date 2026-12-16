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

$source = Join-Path -Path $PSScriptRoot -ChildPath '..\..\src\SPSWakeUp.Common'
$target = Join-Path -Path $Destination -ChildPath $Name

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
