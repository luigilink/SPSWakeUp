function Get-SPSHostEntry {
    <#
    .SYNOPSIS
    Returns the host names collected by Get-SPSWebAppUrl that are not served by the local server.
    #>
    [OutputType([System.String[]])]
    param()

    if ($null -ne $script:SPSHostEntries) {
        $script:SPSHostEntries.ToArray()
    }
}
