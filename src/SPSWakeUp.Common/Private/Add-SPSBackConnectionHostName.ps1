function Add-SPSBackConnectionHostName {
    param
    (
        [Parameter()]
        [System.String[]]
        $HostName = @()
    )

    $msv10Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
    $currentNames = @(Get-SPSBackConnectionHostName)
    $missingNames = @($HostName | Where-Object { $_ -notin $currentNames })
    if ($missingNames.Count -gt 0) {
        Write-Information "Adding $($missingNames -join ', ') in BackConnectionHostNames..."
        New-ItemProperty -Path $msv10Path -Name 'BackConnectionHostNames' -Value ($currentNames + $missingNames) -PropertyType MultiString -Force -ErrorAction Stop | Out-Null
        $warningMessage = "BackConnectionHostNames updated with: $($missingNames -join ', '). If a 401 status is returned, restart the IISAdmin service or the server."
        Write-Warning -Message $warningMessage
        Add-SPSWakeUpEvent -Message $warningMessage -Source 'Add-SPSBackConnectionHostName' -EntryType 'Warning'
    }
    else {
        Write-Information 'BackConnectionHostNames already up to date - skipping.'
    }
}
