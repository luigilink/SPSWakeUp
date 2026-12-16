function Add-SPSHostEntry {
    param
    (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [System.String]
        $url
    )

    if ($null -eq $script:SPSHostEntries) {
        $script:SPSHostEntries = New-Object -TypeName System.Collections.Generic.List[string]
    }
    [void]$script:SPSHostEntries.Add((Get-SPSHostName -Url $url))
}
