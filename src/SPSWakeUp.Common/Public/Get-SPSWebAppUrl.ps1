function Get-SPSWebAppUrl {
    try {
        # Initialize ArrayList Object
        $webAppURL = New-Object -TypeName System.Collections.ArrayList
        # Get SPwebApplication Object
        $webApps = Get-SPWebApplication -ErrorAction SilentlyContinue
        if ($null -ne $webApps) {
            $serverNames = @(Get-SPServer | Select-Object -ExpandProperty Name)
            foreach ($webapp in $webApps) {
                # Use the scheme that IIS actually listens on locally (SSL offloading aware)
                $responseUri = Get-SPSPreferredUrl -WebApplication $webapp -Zone 'Default' -OriginalUrl $webapp.GetResponseUri('Default').AbsoluteUri
                [void]$webAppURL.Add($responseUri)
                if (-not (Test-SPSServerHostName -HostName (Get-SPSHostName -Url $responseUri) -ServerName $serverNames)) {
                    Add-SPSHostEntry -Url $responseUri
                }
            }
            $sites = $webApps | ForEach-Object -Process {
                $_.sites
            }
            $HSNCs = $sites | Where-Object -FilterScript {
                $_.HostHeaderIsSiteName -eq $true
            }
            foreach ($HSNC in $HSNCs) {
                if ($HSNC.Url -notmatch 'sitemaster-') {
                    # Resolve the preferred scheme from the HSNC's own web application
                    $preferredHSNCUrl = Get-SPSPreferredUrl -WebApplication $HSNC.WebApplication -Zone 'Default' -OriginalUrl $HSNC.Url
                    [void]$webAppURL.Add($preferredHSNCUrl)
                    if (-not (Test-SPSServerHostName -HostName (Get-SPSHostName -Url $preferredHSNCUrl) -ServerName $serverNames)) {
                        Add-SPSHostEntry -Url $preferredHSNCUrl
                    }
                }
                $HSNC.Dispose()
            }
        }
        else {
            $script:SPSUrlDiscoveryFailed = $true
            $webAppURL = $null
        }
        return $webAppURL
    }
    catch {
        $script:SPSUrlDiscoveryFailed = $true
        Write-Warning -Message $_
    }
}
