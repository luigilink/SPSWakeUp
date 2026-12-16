function Invoke-SPSAdminWarmUp {
    [CmdletBinding()]
    param
    (
        [Parameter(Mandatory = $true)]
        [System.String[]]
        $AdminUrls
    )

    Write-Information '--------------------------------------------------------------'
    Write-Information 'Opening All Central Admin Urls with Invoke-WebRequest, Please Wait...'

    $psUserAgent = [Microsoft.PowerShell.Commands.PSUserAgent]::Chrome

    foreach ($spADMUrl in $AdminUrls) {
        try {
            $startInvoke = Get-Date
            $argsInvokeWebReq = @{
                Uri                            = $spADMUrl
                UseDefaultCredentials          = $true
                AllowUnencryptedAuthentication = $true
                TimeoutSec                     = 90
                UserAgent                      = $psUserAgent
                SkipCertificateCheck           = $true
                UseBasicParsing                = $true
            }
            $webResponse = Invoke-WebRequest @argsInvokeWebReq
            $TimeExec = '{0:N2}' -f (((Get-Date) - $startInvoke).TotalSeconds)
            Write-Information '-----------------------------------'
            Write-Information "| Url    : $spADMUrl"
            Write-Information "| Time   : $TimeExec"
            Write-Information "| Status : $($webResponse.StatusCode) - $($webResponse.StatusDescription)"
        }
        catch {
            $catchMessage = @"
An error occurred with Invoke-WebRequest CMDLet
Url: $($spADMUrl)
Exception: $($_.Exception.Message)
"@
            Write-Error -Message $catchMessage
            Add-SPSWakeUpEvent -Message $catchMessage -Source 'Invoke-SPSAdminWarmUp' -EntryType 'Error'
        }
    }
}
