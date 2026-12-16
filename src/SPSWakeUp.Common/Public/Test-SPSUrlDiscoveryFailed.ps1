function Test-SPSUrlDiscoveryFailed {
    <#
    .SYNOPSIS
    Returns $true when a URL discovery function failed since the last Reset-SPSUrlDiscoveryState.
    #>
    [OutputType([System.Boolean])]
    param()

    return [System.Boolean]$script:SPSUrlDiscoveryFailed
}
