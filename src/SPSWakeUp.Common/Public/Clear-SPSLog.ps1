function Clear-SPSLog {
    [CmdletBinding()]
    param
    (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [System.String]
        $path,

        [Parameter()]
        [System.UInt32]
        $days = 30
    )

    if (Test-Path $path) {
        # Define LastWriteTime parameter based on $days
        $LastWrite = (Get-Date).AddDays(-$days)
        # Get files based on lastwrite filter and specified folder
        $files = Get-ChildItem -Path $path -Filter '*.log' | Where-Object -FilterScript {
            $_.LastWriteTime -le "$LastWrite"
        }

        if ($files) {
            Write-Information "Cleaning log files in $path ..."
            foreach ($file in $files) {
                Write-Information "Deleting file $file ..."
                Remove-Item $file.FullName | Out-Null
            }
        }
    }
}
