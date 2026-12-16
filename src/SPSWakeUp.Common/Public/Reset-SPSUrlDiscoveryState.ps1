function Reset-SPSUrlDiscoveryState {
    <#
    .SYNOPSIS
    Clears the URL discovery failure flag and the list of host entries collected so far.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only resets in-memory module state.')]
    param()

    $script:SPSUrlDiscoveryFailed = $false
    $script:SPSHostEntries = New-Object -TypeName System.Collections.Generic.List[string]
}
