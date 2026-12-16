function Remove-SPSDisableLoopbackCheck {
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter()]
        [System.String[]]
        $HostName = @()
    )

    $lsaPath = 'HKLM:\System\CurrentControlSet\Control\Lsa'
    $lsaPathValue = Get-ItemProperty -Path $lsaPath
    if ($null -ne $lsaPathValue.DisableLoopbackCheck) {
        $currentNames = @(Get-SPSBackConnectionHostName)
        $missingNames = @($HostName | Where-Object { $_ -notin $currentNames })
        if ($missingNames.Count -gt 0) {
            Write-Warning -Message "DisableLoopbackCheck is kept: $($missingNames -join ', ') not found in BackConnectionHostNames."
        }
        else {
            if ($PSCmdlet.ShouldProcess('DisableLoopbackCheck', 'Remove registry value')) {
                Write-Information 'Removing DisableLoopbackCheck...'
                Remove-ItemProperty -Path $lsaPath                 -Name 'DisableLoopbackCheck' -Force -ErrorAction Stop            }
        }
    }
}
