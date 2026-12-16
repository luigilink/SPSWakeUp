# =====================================================================================
# SPSWakeUp.Common - module loader
#
# Dot-sources every *.ps1 in Private/ and Public/, then exports only the public
# function names. Private functions remain accessible inside the module but are
# hidden from callers.
# =====================================================================================

$script:ModuleRoot = $PSScriptRoot
$script:spsWakeupVersion = (Import-PowerShellDataFile -Path (Join-Path -Path $PSScriptRoot -ChildPath ([System.IO.Path]::GetFileNameWithoutExtension($PSCommandPath) + '.psd1'))).ModuleVersion
$script:SPSHostEntries = New-Object -TypeName System.Collections.Generic.List[string]
$script:SPSUrlDiscoveryFailed = $false

$private = @(Get-ChildItem -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Private\*.ps1') -ErrorAction SilentlyContinue)
$public  = @(Get-ChildItem -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Public\*.ps1')  -ErrorAction SilentlyContinue)

foreach ($file in @($private + $public)) {
    try {
        . $file.FullName
    }
    catch {
        Write-Error -Message "Failed to import function file '$($file.FullName)': $_"
    }
}

if ($public.Count -gt 0) {
    Export-ModuleMember -Function $public.BaseName
}
