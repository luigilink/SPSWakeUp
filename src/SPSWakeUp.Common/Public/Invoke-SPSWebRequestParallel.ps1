function Invoke-SPSWebRequestParallel {
    <#
    .SYNOPSIS
    Warms up a list of URLs in parallel using ForEach-Object -Parallel (PS 7+).
    #>
    param
    (
        [Parameter(Mandatory = $true)]
        [System.String[]]
        $Urls,

        [Parameter(Mandatory = $true)]
        [int]
        $ThrottleLimit,

        [Parameter()]
        $WebSession
    )

    $psUserAgent = [Microsoft.PowerShell.Commands.PSUserAgent]::Chrome

    $results = $Urls | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
        $Uri       = $_
        $sess      = $using:WebSession
        $agent     = $using:psUserAgent

        $timeExec  = '0.00'
        $status    = 'Not started'

        try {
            $startProcess = Get-Date
            $params = @{
                Uri             = $Uri
                TimeoutSec      = 90
                UserAgent       = $agent
                SkipCertificateCheck = $true
                UseBasicParsing = $true
            }
            if ($null -ne $sess) {
                $params['WebSession'] = $sess
            }
            else {
                $params['UseDefaultCredentials'] = $true
                $params['AllowUnencryptedAuthentication'] = $true
            }
            $webResponse = Invoke-WebRequest @params
            $timeExec = '{0:N2}' -f (((Get-Date) - $startProcess).TotalSeconds)
            $status   = "$([int]$webResponse.StatusCode) - $($webResponse.StatusDescription)"
        }
        catch {
            $status = $_.Exception.Message
        }

        [PSCustomObject]@{
            Url       = $Uri
            'Time(s)' = $timeExec
            Status    = $status
        }
    }

    return $results
}
