function Get-SPSHostName {
    param
    (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [System.String]
        $Url
    )

    $Url = $Url -replace 'https://', ''
    $Url = $Url -replace 'http://', ''
    return $Url.split('/')[0]
}
