function Test-SPSServerHostName {
    param
    (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [System.String]
        $HostName,

        [Parameter()]
        [System.String[]]
        $ServerName = @($env:COMPUTERNAME)
    )

    $domain = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
    $hostOnly = $HostName.Split(':')[0]
    foreach ($name in $ServerName) {
        $shortName = $name.Split('.')[0]
        if ($hostOnly -eq $name -or $hostOnly -eq $shortName -or $hostOnly -eq "$shortName.$domain") {
            return $true
        }
    }
    return $false
}
