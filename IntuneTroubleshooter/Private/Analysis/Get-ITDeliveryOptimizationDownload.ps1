function Get-ITDeliveryOptimizationDownload {
    <#
    .SYNOPSIS
        The app content the Intune Management Extension downloaded through Delivery Optimization, by app, from the progress
        lines it logs ("Downloading app ... via DO, bytes 9437184/852808432", the pattern w32.dl.progress).
    .DESCRIPTION
        This is the only record of Delivery Optimization traffic in a package from Intune. It says how much came through
        Delivery Optimization and when, not whether it came from peers, a cache server or HTTP.

        An app's bytes are the most a line gives for one download. A line with fewer bytes than the one before starts
        another download of the app, and the sizes are added. The time is from the first line to the last, so an app logged
        once has no duration, nor has one downloaded more than once. Only lines that say "via DO" are bytes of Delivery
        Optimization. Other ways are counted by name in Other: for WinGet the line holds a percentage, not bytes
        (Observed), so no size is given. A line whose bytes or size is too large to be a number is left out and listed
        in the analysis's unrecognised values (pattern w32.dl.progress, field bytes).
    .OUTPUTS
        IntuneTroubleshooter.DeliveryOptimizationDownloads: Bytes, Items (Id, Label, Bytes, Total, Downloads, StartUtc,
        EndUtc, Seconds, Finished) by start, and Other (Method, Apps); nothing when the log has no such line.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'IDs are compared ignoring case.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Context,
        # App ID to name, where the names are known.
        [AllowNull()][System.Collections.IDictionary] $Name
    )
    $apps = [ordered]@{}
    $other = [ordered]@{}
    foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'w32.dl.progress')) {
        $id = ([string]$match.Captures['appId']).ToLowerInvariant()
        $method = [string]$match.Captures['method']
        if ($method -cne 'DO') {
            if (-not $other.Contains($method)) { $other[$method] = @{} }
            $other[$method][$id] = $true
            continue
        }
        $bytes = [long]0
        $size = [long]0
        if (-not [long]::TryParse([string]$match.Captures['bytes'], [ref] $bytes) -or -not [long]::TryParse([string]$match.Captures['total'], [ref] $size)) {
            # The pattern takes digits only, so this is a number too large to be a size. The line is left out of the
            # sums, and listed with what was found, so the bytes it stood for are not lost without a word.
            $Context.Index.Unrecognised.Add([pscustomobject]@{ Pattern = 'w32.dl.progress'; Field = 'bytes'; Value = (Format-ITFoundValue "$($match.Captures['bytes'])/$($match.Captures['total'])"); Source = $match.Source; Flow = 'win32App' })
            continue
        }
        if (-not $apps.Contains($id)) { $apps[$id] = New-Object 'System.Collections.Generic.List[object]' }
        $runs = $apps[$id]
        $run = $(if ($runs.Count) { $runs[$runs.Count - 1] })
        if ($null -eq $run -or $bytes -lt $run.Bytes) {
            $run = [pscustomobject]@{ Bytes = [long]0; Total = [long]0; StartUtc = $null; EndUtc = $null }
            $runs.Add($run)
        }
        $run.Bytes = $bytes
        $run.Total = $size
        if ($match.TimeUtc -is [datetime]) {
            if ($null -eq $run.StartUtc) { $run.StartUtc = $match.TimeUtc }
            $run.EndUtc = $match.TimeUtc
        }
    }
    if ($apps.Count -eq 0 -and $other.Count -eq 0) { return }
    $sum = [long]0
    $items = [object[]]@(foreach ($id in $apps.Keys) {
            $runs = $apps[$id].ToArray()
            $bytes = [long]0
            $size = [long]0
            $start = $null
            $end = $null
            foreach ($run in $runs) {
                $bytes += $run.Bytes
                $size += $run.Total
                if ($null -eq $start) { $start = $run.StartUtc }
                if ($null -ne $run.EndUtc) { $end = $run.EndUtc }
            }
            $sum += $bytes
            $last = $runs[$runs.Count - 1]
            $label = $(if ($null -ne $Name) { [string]$Name[$id] })
            [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.DeliveryOptimizationDownload'
                Id         = $id
                Label      = $(if ($label) { $label } else { $id })
                Bytes      = $bytes
                Total      = $size
                Downloads  = $runs.Count
                StartUtc   = $start
                EndUtc     = $end
                Seconds    = $(if ($runs.Count -eq 1 -and $null -ne $start -and $end -gt $start) { [Math]::Round(($end - $start).TotalSeconds, 1) })
                Finished   = $last.Bytes -ge $last.Total
            }
        })
    if ($items.Count -gt 1) {
        $keys = [string[]]@(for ($i = 0; $i -lt $items.Count; $i++) { '{0:d19}{1:d6}' -f $(if ($null -ne $items[$i].StartUtc) { $items[$i].StartUtc.Ticks } else { [long]::MaxValue }), $i })
        [Array]::Sort([Array]$keys, [Array]$items, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.DeliveryOptimizationDownloads'
        Bytes      = $sum
        Items      = $items
        Other      = [object[]]@(foreach ($method in $other.Keys) { [pscustomobject]@{ Method = $method; Apps = $other[$method].Count } })
    }
}
