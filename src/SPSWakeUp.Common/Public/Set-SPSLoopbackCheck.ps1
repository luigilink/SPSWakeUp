function Set-SPSLoopbackCheck {
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory = $true)]
        [validateSet('BackConnectionHostNames', 'DisableLoopbackCheck', IgnoreCase = $true)]
        [System.String]
        $Mode,

        [Parameter()]
        [System.String[]]
        $HostName = @(),

        [Parameter()]
        [System.Boolean]
        $RemoveDisableLoopbackCheck = $false
    )

    try {
        if (-not $PSCmdlet.ShouldProcess('Loopback check', "Configure with $Mode")) {
            return
        }
        if ($Mode -eq 'DisableLoopbackCheck') {
            Disable-LoopbackCheck
        }
        else {
            $backConnectionNames = @($HostName | ForEach-Object { $_.Split(':')[0] } | Where-Object {
                    -not [string]::IsNullOrWhiteSpace($_) -and -not (Test-SPSServerHostName -HostName $_)
                } | Sort-Object -Unique)
            Add-SPSBackConnectionHostName -HostName $backConnectionNames
            $hasDiscoveredHost = @($HostName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0
            if ($RemoveDisableLoopbackCheck -and (-not $hasDiscoveredHost -or (Test-SPSUrlDiscoveryFailed))) {
                Write-Warning -Message 'DisableLoopbackCheck is not removed: no host was discovered or the URL discovery failed.'
            }
            elseif ($RemoveDisableLoopbackCheck) {
                Remove-SPSDisableLoopbackCheck -HostName $backConnectionNames
            }
            elseif ((Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Lsa').DisableLoopbackCheck -eq 1) {
                Write-Warning -Message 'DisableLoopbackCheck is set to 1: the loopback check is fully disabled. Use -RemoveDisableLoopbackCheck $true to remove it.'
            }
        }
    }
    catch {
        $catchMessage = @"
An error occurred while configuring the loopback check
Mode: $Mode
Exception: $($_.Exception.Message)
"@
        Write-Error -Message $catchMessage
        Add-SPSWakeUpEvent -Message $catchMessage -Source 'Set-SPSLoopbackCheck' -EntryType 'Error'
    }
}
