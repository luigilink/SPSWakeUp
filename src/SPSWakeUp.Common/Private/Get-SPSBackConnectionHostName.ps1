function Get-SPSBackConnectionHostName {
    $msv10Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
    $msv10Value = Get-ItemProperty -Path $msv10Path -Name 'BackConnectionHostNames' -ErrorAction SilentlyContinue
    return @($msv10Value.BackConnectionHostNames | Where-Object { $_ -is [System.String] -and $_ })
}
