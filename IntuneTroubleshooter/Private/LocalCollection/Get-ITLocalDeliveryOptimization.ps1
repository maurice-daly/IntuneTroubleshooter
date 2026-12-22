function Get-ITLocalDeliveryOptimization {
    <#
    .SYNOPSIS
        What Windows' own DeliveryOptimization cmdlets report on this device: configuration, this month's traffic, the
        cache, its files and the errors in the service's log.
    .DESCRIPTION
        Runs the reader the Autopilot collector uses (Get-ITDeliveryOptimization in Collector\Invoke-DeviceTest.ps1, loaded
        by Import-ITDeviceTest), so there is one place where the cmdlets are read and the document is made. The reader only
        reads (never -Flush, which stops the service), and gives up after Seconds.

        A cmdlet that fails is in the document with its message and in Errors.
    .OUTPUTS
        An object with Document (schema 1, read by Read-ITDeliveryOptimization), Summary, and Errors (part, message).
    #>
    [CmdletBinding()]
    param($Module = (Import-ITDeviceTest), [datetime] $Now = [datetime]::UtcNow, [int] $Seconds = 60)
    $document = & $Module { param($Now, $Seconds) Get-ITDeliveryOptimization -Now $Now -Trigger 'Local' -Seconds $Seconds } $Now $Seconds
    $names = 'config', 'month', 'now', 'files', 'log'
    $failed = @(foreach ($name in $names) { if ($null -ne $document[$name].error) { [pscustomobject]@{ part = $name; message = Format-ITFoundValue $document[$name].error 300 } } })
    [pscustomobject]@{
        Document = $document
        Summary  = '{0} of {1} parts read in {2}{3}.' -f ($names.Count - $failed.Count), $names.Count, [string]::Format([cultureinfo]::InvariantCulture, '{0:N1} s', $document.durationMs / 1000), $(if ($failed.Count) { " (not read: $(@($failed | ForEach-Object { $_.part }) -join ', '))" })
        Errors   = $failed
    }
}
