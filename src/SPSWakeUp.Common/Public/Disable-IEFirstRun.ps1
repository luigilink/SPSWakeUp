function Disable-IEFirstRun {
    [CmdletBinding(SupportsShouldProcess)]
    param ()

    $iefirstrunPath = 'HKCU:\Software\Microsoft\Internet Explorer\Main'
    if (Test-Path $iefirstrunPath) {
        $iefirstrunPathValue = Get-ItemProperty -Path $iefirstrunPath
        if (-not ($iefirstrunPathValue.DisableFirstRunCustomize -eq '1')) {
            if ($PSCmdlet.ShouldProcess($iefirstrunPath, 'Disable IE First Run')) {
                Write-Information 'Disabling IE First Run...'
                New-ItemProperty -Path $iefirstrunPath -Name 'DisableFirstRunCustomize' -Value '1' -PropertyType dword -Force | Out-Null
            }
        }
        else {
            Write-Information 'IE First Run already Disabled - skipping.'
        }
    }
}
