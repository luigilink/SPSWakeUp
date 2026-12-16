function Install-SPSWakeUP {
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory = $true)]
        [System.String]
        $Path,

        [Parameter(Position = 2)]
        [System.Management.Automation.PSCredential]
        $InstallAccount
    )

    # Initialize variables
    # Quote script path to support scheduled task execution when path contains spaces.
    $escapedScriptPath = $Path.Replace('"', '""')
    $ActionArguments = "-ExecutionPolicy Bypass -File `"$escapedScriptPath`""
    $UserName = $InstallAccount.UserName
    $Password = $InstallAccount.GetNetworkCredential().Password
    $currentDomain = 'LDAP://' + ([ADSI]'').distinguishedName
    Write-Information "Checking Account `"$UserName`" ..."
    $dom = New-Object System.DirectoryServices.DirectoryEntry($currentDomain, $UserName, $Password)
    if ($null -eq $dom.Path) {
        Write-Warning -Message "Password Invalid for user:`"$UserName`""
        Add-SPSWakeUpEvent -Message "Password Invalid for user:`"$UserName`"" -Source 'SPSWakeUP' -EntryType 'Error'
        Exit
    }
    else {
        Write-Information "Account `"$UserName`" is valid. Adding SPSWakeUp script in Task Scheduler Service ..."
        if ($PSCmdlet.ShouldProcess($Path, 'Register the scheduled task and grant read access in the User Policies')) {
            # 1. Add SPSWakeup script in a new scheduled Task
            Add-SPSSheduledTask -ExecuteAsCredential $InstallAccount -ActionArguments $ActionArguments

            # 2. Get All Web Applications Urls
            $getSPWebApps = Get-SPSWebAppUrl

            # 3. Add read access for Warmup User account in User Policies settings
            if ($null -ne $getSPWebApps) {
                Add-SPSUserPolicy -Urls $getSPWebApps -UserName $UserName
            }
        }
    }
    # Remove variables
    Remove-Variable ActionArguments, escapedScriptPath, UserName, Password, currentDomain, dom
}
