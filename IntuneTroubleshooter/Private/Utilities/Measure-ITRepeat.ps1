function Measure-ITRepeat {
    <#
    .SYNOPSIS
        How often something failed, from the times it was logged, and whether it still did at the end of the evidence.
    .DESCRIPTION
        Records within a minute of each other are one attempt. EveryMinutes is the median time between attempts. Ongoing is
        true when the last attempt is within one and a half of that time of the end of the evidence, false when it is not,
        and nothing when it cannot be told: fewer than two attempts, or an end that is not known. This is the policy flow's
        presence rule (IssueFlows.json, cspPolicy), in one place for the settings and the sign-in errors.
    .OUTPUTS
        An object with Attempts, FirstUtc, LastUtc, SpanMinutes (first to last), EveryMinutes, SinceMinutes (last to the end
        of the evidence) and Ongoing.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][datetime[]] $Times, [AllowNull()] $EndUtc)
    $result = [ordered]@{ Attempts = 0; FirstUtc = $null; LastUtc = $null; SpanMinutes = $null; EveryMinutes = $null; SinceMinutes = $null; Ongoing = $null }
    if ($null -eq $Times -or $Times.Count -eq 0) { return [pscustomobject]$result }
    $sorted = [datetime[]]$Times.Clone()
    [Array]::Sort($sorted)
    $attempts = New-Object 'System.Collections.Generic.List[datetime]'
    foreach ($time in $sorted) { if ($attempts.Count -eq 0 -or ($time - $attempts[$attempts.Count - 1]).TotalSeconds -gt 60) { $attempts.Add($time) } }
    $result.Attempts = $attempts.Count
    $result.FirstUtc = $sorted[0]
    $result.LastUtc = $sorted[$sorted.Count - 1]
    $result.SpanMinutes = ($result.LastUtc - $result.FirstUtc).TotalMinutes
    if ($EndUtc -is [datetime]) { $result.SinceMinutes = ($EndUtc - $result.LastUtc).TotalMinutes }
    if ($attempts.Count -ge 2) {
        $gaps = [double[]]@(for ($i = 1; $i -lt $attempts.Count; $i++) { ($attempts[$i] - $attempts[$i - 1]).TotalMinutes })
        [Array]::Sort($gaps)
        $result.EveryMinutes = $gaps[[int][Math]::Floor($gaps.Count / 2)]
        if ($EndUtc -is [datetime]) { $result.Ongoing = ($EndUtc - $attempts[$attempts.Count - 1]).TotalMinutes -le $result.EveryMinutes * 1.5 }
    }
    [pscustomobject]$result
}
