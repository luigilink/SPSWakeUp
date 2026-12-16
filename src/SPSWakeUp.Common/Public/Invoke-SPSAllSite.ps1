function Invoke-SPSAllSite {
    [CmdletBinding(SupportsShouldProcess)]
    param ()

    if (-not $PSCmdlet.ShouldProcess('All site collections', 'Warm up')) {
        return
    }
    # Initialize variables
    $DateStarted = Get-Date
    $script:SPSHostEntries = New-Object -TypeName System.Collections.Generic.List[string]
    $hostEntries = $script:SPSHostEntries
    $hostsFile = "$env:windir\System32\drivers\etc\HOSTS"
    $hostsFileCopy = $hostsFile + '.' + (Get-Date -UFormat "%y%m%d%H%M%S").ToString() + '.copy'
    # Get All Web Applications Urls, Host Named Site Collection and Site Collections
    Write-Information '--------------------------------------------------------------'
    Write-Information 'Get URLs of All Web Applications ...'
    $getSPWebApps = Get-SPSWebAppUrl
    # Filter out null or empty URLs (orphaned objects)
    if ($null -ne $getSPWebApps) {
        $originalWebAppCount = $getSPWebApps.Count
        $getSPWebApps = $getSPWebApps | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        $filteredWebAppCount = $getSPWebApps.Count
        if ($filteredWebAppCount -lt $originalWebAppCount) {
            Write-Warning "Filtered out $($originalWebAppCount - $filteredWebAppCount) null or empty Web Application URL(s)"
        }
    }

    Write-Information '--------------------------------------------------------------'
    Write-Information 'Get URLs of All Site Collection ...'
    $getSPSites = Get-SPSSitesUrl
    # Filter out null or empty URLs (orphaned SPSite objects)
    if ($null -ne $getSPSites) {
        $originalSiteCount = $getSPSites.Count
        $getSPSites = $getSPSites | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        $filteredSiteCount = $getSPSites.Count
        if ($filteredSiteCount -lt $originalSiteCount) {
            Write-Warning "Filtered out $($originalSiteCount - $filteredSiteCount) null or empty Site Collection URL(s) - possible orphaned SPSite objects"
        }
    }

    if (($null -ne $getSPWebApps -and $getSPWebApps.Count -gt 0) -and ($null -ne $getSPSites -and $getSPSites.Count -gt 0)) {
        if ($hostEntries) {
            # Disable IE First Run
            Disable-IEFirstRun
            # Remove Duplicate Entries
            $hostEntries = $hostEntries | Get-Unique
            # Initialize variables
            $hostFileNeedsBackup = $true
            $hostIPV4Addr = '127.0.0.1'
            # Make backup copy of the Hosts file with today's date Add Web Application and Host Named Site Collection Urls in HOSTS system File
            Write-Information '--------------------------------------------------------------'
            Write-Information 'Add Urls of All Web Applications or HSNC in HOSTS File ...'
            foreach ($hostEntry in $hostEntries) {
                $hostEntryIsPresent = Select-String -Path $hostsFile -Pattern $hostEntry
                if ($null -eq $hostEntryIsPresent) {
                    if ($hostFileNeedsBackup) {
                        Write-Verbose -Message "Backing up $hostsFile file to: $hostsFileCopy"
                        Copy-Item -Path $hostsFile -Destination $hostsFileCopy -Force
                        $hostFileNeedsBackup = $false
                    }
                    # Remove http or https information to keep only HostName or FQDN
                    if ($hostEntry.Contains(':')) {
                        Write-Warning -Message "$hostEntry cannot be added in HOSTS File, only web applications with 80 or 443 port are added."
                    }
                    else {
                        Write-Information "Adding $($hostEntry) in HOSTS file"
                        Add-Content -Path $hostsFile -value "$hostIPV4Addr `t $hostEntry"
                    }
                }
            }
        }
        # Request Url with Invoke-WebRequest CmdLet for All Urls
        Write-Information '--------------------------------------------------------------'
        Write-Information 'Opening All sites Urls with Invoke-WebRequest, Please Wait...'

        # Additional validation before calling Invoke-SPSWebRequest
        if ($null -ne $getSPSites -and $getSPSites.Count -gt 0) {
            $InvokeResults = Invoke-SPSWebRequest -Urls $getSPSites -throttleLimit (Get-SPSThrottleLimit)
            # Show the results
            foreach ($InvokeResult in $InvokeResults) {
                if ($null -ne $InvokeResult.Url) {
                    Write-Information '-----------------------------------'
                    Write-Information "| Url    : $($InvokeResult.Url)"
                    Write-Information "| Time   : $($InvokeResult.'Time(s)') seconds"
                    Write-Information "| Status : $($InvokeResult.Status)"
                }
            }
            $DateEnded = Get-Date
            $totalUrls = $getSPSites.Count
            $totalDuration = ($DateEnded - $DateStarted).TotalSeconds

            $outputMessage = @"
-------------------------------------
| SPSWakeUp Script - Invoke-SPSAllSite
| PowerShell Version : $($PSVersionTable.PSVersion)
| Started on : $DateStarted
| Completed on : $DateEnded
| SPSWakeUp waked up $totalUrls urls in $totalDuration seconds
--------------------------------------------------------------
| REPORTING: Memory Usage for each worker process (W3WP.EXE)
| Process Creation Date | Memory | Application Pool Name
--------------------------------------------------------------
"@

            $w3wpProcess = Get-CimInstance Win32_Process -Filter "name = 'w3wp.exe'" | Select-Object WorkingSetSize, CommandLine, CreationDate | Sort-Object CommandLine
            foreach ($w3wpProc in $w3wpProcess) {
                $w3wpProcCmdLine = $w3wpProc.CommandLine.Replace('c:\windows\system32\inetsrv\w3wp.exe -ap "', '')
                $pos = $w3wpProcCmdLine.IndexOf('"')
                $appPoolName = $w3wpProcCmdLine.Substring(0, $pos)
                $w3wpMemoryUsage = [Math]::Round($w3wpProc.WorkingSetSize / 1MB)
                $outputMessage += ("`r`n" + "| $($w3wpProc.CreationDate) | $($w3wpMemoryUsage) MB | $($appPoolName)")
            }
            Write-Information $outputMessage
            Add-SPSWakeUpEvent -Message $outputMessage -Source 'Invoke-SPSAllSite'-EntryType Information
        }
        else {
            Write-Warning 'No site URLs found to process. $getSPSites is null or empty.'
            $warningMessage = "SPSWakeUp Script - No site URLs found to wake up. Please verify that Get-SPSSitesUrl returned valid URLs."
            Write-Information $warningMessage
            Add-SPSWakeUpEvent -Message $warningMessage -Source 'Invoke-SPSAllSite' -EntryType Warning
        }

        # Clean the copy files of system HOSTS folder
        Clear-HostsFileCopy -hostsFilePath $hostsFile
    }
    else {
        Write-Warning 'Cannot proceed: Web Applications or Site Collections not found or are empty.'
        if ($null -eq $getSPWebApps -or $getSPWebApps.Count -eq 0) {
            Write-Warning 'No Web Applications found. Please verify that Get-SPWebApplication returned valid URLs.'
        }
        if ($null -eq $getSPSites -or $getSPSites.Count -eq 0) {
            Write-Warning 'No Site Collections found. Please verify that Get-SPSite returned valid URLs.'
        }
        $errorMessage = "SPSWakeUp Script - Cannot proceed: insufficient data (Web Applications count: $($getSPWebApps.Count), Site Collections count: $($getSPSites.Count))"
        Add-SPSWakeUpEvent -Message $errorMessage -Source 'Invoke-SPSAllSite' -EntryType Warning
    }
}
