function Get-SPSAuthWebSession {
    param
    (
        [Parameter(Mandatory = $true)]
        [System.String]
        $AuthUrl,

        [Parameter(Mandatory = $true)]
        $UserAgent
    )

    $argsInvokeWebReq = @{
        Uri                            = $AuthUrl
        SessionVariable                = 'webSession'
        UseDefaultCredentials          = $true
        AllowUnencryptedAuthentication = $true
        TimeoutSec                     = 90
        UserAgent                      = $UserAgent
        SkipCertificateCheck           = $true
        UseBasicParsing                = $true
    }
    Invoke-WebRequest @argsInvokeWebReq | Out-Null

    return $webSession
}
