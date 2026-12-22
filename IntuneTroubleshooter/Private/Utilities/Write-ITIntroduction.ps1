function Get-ITRunTimeEstimate {
    <#
    .SYNOPSIS
        The estimated run times of the analysis for every mode, in Windows PowerShell 5.1 and PowerShell 7, and of the
        collection on the device, from Data/RunTimes.json.
    .DESCRIPTION
        The file holds times that were measured (docs/DEVELOPING.md, "Run times"), never worked out. A mode without
        usable times gets none, which the introduction shows as "not measured". Throws when the file cannot be read or
        has no modes; the introduction then says why there is no estimate.
    .OUTPUTS
        An object with Modes (a list of Mode, Desktop and Core, each two numbers of seconds or empty, in the order of
        Get-ITAnalysisModeName), Collection (two numbers of seconds, or empty), Basis (what was measured, one sentence)
        and LargestZipBytes (the largest package measured, or 0).
    #>
    [CmdletBinding()]
    param()
    $path = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/RunTimes.json'
    $data = ConvertFrom-ITJson -Text ([System.IO.File]::ReadAllText($path))
    $modes = Get-ITPropertyValue $data 'modes'
    if ($null -eq $modes) { throw "'$path' has no modes." }
    $toSeconds = {
        # Two whole numbers of seconds, the shorter first; anything else is not an estimate.
        param($Value)
        $numbers = @(foreach ($item in $Value) { $item })
        if ($numbers.Count -ne 2) { return }
        $low = 0; $high = 0
        if (-not [int]::TryParse([string]$numbers[0], [ref] $low) -or -not [int]::TryParse([string]$numbers[1], [ref] $high)) { return }
        if ($low -le 0 -or $high -lt $low) { return }
        $low
        $high
    }
    $largest = [long]0
    if (-not [long]::TryParse([string](Get-ITPropertyValue $data 'largestZipBytes'), [ref] $largest)) { $largest = 0 }
    [pscustomobject]@{
        Modes           = @(foreach ($name in Get-ITAnalysisModeName) {
                $times = Get-ITPropertyValue $modes $name
                [pscustomobject]@{
                    Mode    = $name
                    Desktop = [int[]]@(& $toSeconds (Get-ITPropertyValue $times 'windowsPowerShell'))
                    Core    = [int[]]@(& $toSeconds (Get-ITPropertyValue $times 'powerShell7'))
                }
            })
        Collection      = [int[]]@(& $toSeconds (Get-ITPropertyValue $data 'collection'))
        Basis           = [string](Get-ITPropertyValue $data 'basis')
        LargestZipBytes = $largest
    }
}

function Format-ITSecondsRange {
    <#
    .SYNOPSIS
        Two numbers of seconds in words: '10 to 15 s', '15 s' when they are the same, 'not measured' when there are none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Position = 0)][AllowNull()][AllowEmptyCollection()][int[]] $Seconds)
    if ($null -eq $Seconds -or $Seconds.Count -ne 2) { return 'not measured' }
    if ($Seconds[0] -eq $Seconds[1]) { return "$($Seconds[0]) s" }
    "$($Seconds[0]) to $($Seconds[1]) s"
}

function Get-ITRunHost {
    <#
    .SYNOPSIS
        Which PowerShell will do the analysis, by the rules of Invoke-ITRelaunch: in words, and whether it is PowerShell 7.
    #>
    [CmdletBinding()]
    param([switch] $NoRelaunch)
    $answer = { param([bool] $Core, [string] $Text) [pscustomobject]@{ Core = $Core; Text = $Text } }
    if ($PSVersionTable.PSEdition -eq 'Core') { return (& $answer $true "PowerShell $($PSVersionTable.PSVersion)") }
    if ($NoRelaunch) { return (& $answer $false 'Windows PowerShell 5.1 (-NoRelaunch)') }
    # A check that fails is reported by Invoke-ITRelaunch, which then stays in Windows PowerShell 5.1.
    $found = $null
    try { $found = Get-ITTrustedPowerShell7 } catch { Write-Verbose "PowerShell 7 could not be checked: $($_.Exception.GetBaseException().Message)" }
    if ($found) { return (& $answer $true 'PowerShell 7, started from this Windows PowerShell 5.1 session (-NoRelaunch stays in 5.1)') }
    & $answer $false 'Windows PowerShell 5.1 (no PowerShell 7 was found that can be used)'
}

function Get-ITModuleNotice {
    <#
    .SYNOPSIS
        The author's notice and the licence, for the introduction (owner's request, 21 December 2026): the 'Required
        Notice:' line and the licence name of the module's LICENSE file, and the licence link of the manifest.
    .DESCRIPTION
        The LICENSE file is the one place the notice is written, as PolyForm Shield 1.0.0 asks. Without it, the manifest's
        Copyright is used, and without that, nothing.
    .OUTPUTS
        One to three lines of text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $manifest = Get-ITModuleManifest
    $notice = ''
    $licence = ''
    $path = Join-Path -Path $script:ModuleRoot -ChildPath 'LICENSE'
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        foreach ($line in [System.IO.File]::ReadAllLines($path)) {
            if (-not $notice -and $line -match '^Required Notice:\s*(.+)$') { $notice = $Matches[1].Trim() }
            elseif (-not $licence -and $line -match '^#\s+(.+License.*)$') { $licence = $Matches[1].Trim() }
            if ($notice -and $licence) { break }
        }
    }
    if (-not $notice -and $manifest.Copyright) { $notice = $manifest.Copyright }
    $uri = $manifest.LicenseUri
    if ($notice) { $notice.TrimEnd('.') + '.' }
    if ($licence) { "Source-available under the $licence$(if ($uri) { ": $uri" })." }
    'An independent community project, not affiliated with Microsoft: https://www.intunetroubleshooter.com'
}

function Get-ITConsoleWidth {
    <#
    .SYNOPSIS
        How wide the introduction's lines may be: the console window's width less one (a line as wide as the window
        breaks by itself in some consoles), at most 120 for reading, and 120 when there is no window to measure.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param()
    $width = 0
    try { $width = [int]$Host.UI.RawUI.WindowSize.Width } catch { $width = 0 }
    if ($width -lt 40) { return 120 }
    [Math]::Min($width - 1, 120)
}

function Format-ITWrappedText {
    <#
    .SYNOPSIS
        Breaks a line of text between words so that no line is wider than Width, rather than the console breaking it in
        the middle of a word. A line after the first starts with Indent spaces. A word wider than a line is kept whole.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, Position = 0)][AllowEmptyString()][string] $Text,
        [int] $Width = 120,
        [int] $Indent = 0
    )
    $pad = ' ' * $Indent
    $rest = $Text
    while ($rest.Length -gt $Width) {
        $cut = $rest.LastIndexOf(' ', $Width)
        if ($cut -le $Indent) { $cut = $rest.IndexOf(' ', $Width) }
        if ($cut -lt 0) { break }
        $rest.Substring(0, $cut).TrimEnd()
        $rest = $pad + $rest.Substring($cut + 1).TrimStart()
        if ($rest.Trim() -eq '') { return }
    }
    $rest
}

function Test-ITIntroduction {
    <#
    .SYNOPSIS
        Whether this command introduces itself: not in the PowerShell 7 process of a relaunch, whose caller already did,
        and not when another command of the module runs it as one of its steps ($script:ITStepOfCommand).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $env:INTUNETROUBLESHOOTER_RELAUNCHED -ne '1' -and -not $script:ITStepOfCommand
}

function Write-ITIntroduction {
    <#
    .SYNOPSIS
        Tells the person at the console what a command is about to do, and about how long that takes.
    .DESCRIPTION
        Shown once, before the first status line, by Invoke-IntuneTroubleshooter and New-IntuneDiagnosticPackage: the
        version, the author's notice and the licence (Get-ITModuleNotice), what the command does, its own rows (package, mode, files, traffic), which PowerShell does the work, and the
        estimated times of every mode in both editions. It goes the way status goes (Write-ITStatus), so it is never
        output and 6>$null hides it, but without a time on each line.

        It never stops the command: a failure here is a warning, and the command goes on.
    .PARAMETER What
        What the command does, one sentence each, shown together as one paragraph.
    .PARAMETER Row
        Label and text of each row, in order.
    .PARAMETER Mode
        The chosen modes (Resolve-ITAnalysisMode). Empty: nothing is analysed, so no table is shown.
    .PARAMETER Collects
        The command collects on this device first, which is estimated apart.
    .PARAMETER PerPackage
        Packages come from the pipeline, so the time is for each one.
    .PARAMETER Pdf
        A PDF is printed too.
    .PARAMETER ZipBytes
        The size of the package when it is a ZIP, compared with the largest one measured.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]] $What,
        [Parameter(Mandatory)][System.Collections.IDictionary] $Row,
        [string[]] $Mode = @(),
        [switch] $Collects,
        [switch] $PerPackage,
        [switch] $Pdf,
        [switch] $NoRelaunch,
        [long] $ZipBytes
    )
    if ("$InformationPreference" -eq 'Ignore') { return }
    # An empty list given as $(if (...) { @() }) arrives as $null, which has no Count in strict mode (-NoReport).
    if ($null -eq $Mode) { $Mode = @() }
    try {
        # Each line is broken between words to fit the window (owner's request, 22 December 2026). A line after the
        # first starts where the text of its first line did, or with Indent spaces: under the value of a row.
        $width = Get-ITConsoleWidth
        $write = {
            param([string] $Text = '', [int] $Indent = -1)
            if ($Indent -lt 0) { $Indent = $Text.Length - $Text.TrimStart().Length }
            foreach ($line in @(Format-ITWrappedText $Text -Width $width -Indent $Indent)) { Write-ITStatus $line -AsWritten }
        }
        $version = ''
        try { $version = " $(Get-ITModuleVersionText)" } catch { Write-Verbose "The module version could not be read: $($_.Exception.GetBaseException().Message)" }
        & $write
        Write-ITStatus "IntuneTroubleshooter$version" -AsWritten -Color (Get-ITStatusColor -Kind Phase)
        try { foreach ($text in Get-ITModuleNotice) { & $write $text } }
        catch { Write-Verbose "The notice could not be read: $($_.Exception.GetBaseException().Message)" }
        & $write
        # What the command does, as one paragraph: its sentences follow each other, and the window breaks nothing.
        & $write ($What -join ' ')
        & $write
        foreach ($label in $Row.Keys) { & $write ('  {0,-9} {1}' -f $label, $Row[$label]) 12 }
        $runs = $null
        if ($Mode.Count) {
            $runs = Get-ITRunHost -NoRelaunch:$NoRelaunch
            & $write ('  {0,-9} {1}' -f 'Runs in', $runs.Text) 12
        }
        & $write
        $estimate = $null
        try { $estimate = Get-ITRunTimeEstimate }
        catch { & $write "  Estimated time: none, because the measured times could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
        if ($null -ne $estimate) {
            $sum = @(0, 0)
            $known = $true
            if ($Mode.Count) {
                $line = { param([string] $Mark, [string] $Name, [string] $Desktop, [string] $Core) & $write ('  {0} {1,-15} {2,-24} {3}' -f $Mark, $Name, $Desktop, $Core).TrimEnd() }
                & $line ' ' 'Estimated time' 'Windows PowerShell 5.1' 'PowerShell 7'
                $all = $null
                $mine = @()
                foreach ($entry in $estimate.Modes) {
                    $chosen = $Mode -contains $entry.Mode
                    & $line $(if ($chosen) { '>' } else { ' ' }) $entry.Mode (Format-ITSecondsRange $entry.Desktop) (Format-ITSecondsRange $entry.Core)
                    # An empty list comes out of $(...) as nothing, hence @(...) where these are counted.
                    $seconds = $(if ($runs.Core) { $entry.Core } else { $entry.Desktop })
                    if ($entry.Mode -eq 'All') { $all = $seconds }
                    if ($chosen) { $mine += , $seconds }
                }
                & $write
                # Several modes together take at least as long as the longest of them, and at most as long as All.
                $lows = @(foreach ($seconds in $mine) { if (@($seconds).Count -eq 2) { $seconds[0] } })
                $highs = @(foreach ($seconds in $mine) { if (@($seconds).Count -eq 2) { $seconds[1] } })
                if ($lows.Count -ne $Mode.Count -or ($Mode.Count -gt 1 -and @($all).Count -ne 2)) { $known = $false }
                else {
                    $sum[0] = ($lows | Measure-Object -Maximum).Maximum
                    $sum[1] = $(if ($Mode.Count -gt 1) { [Math]::Max($sum[0], $all[1]) } else { $highs[0] })
                }
            }
            if ($Collects) {
                if ($estimate.Collection.Count -eq 2) { $sum[0] += $estimate.Collection[0]; $sum[1] += $estimate.Collection[1] } else { $known = $false }
                & $write "  Collecting on this device: $(Format-ITSecondsRange $estimate.Collection), and longer with the -Include switches."
            }
            if ($known) { & $write "  This run: about $(Format-ITSecondsRange $sum)$(if ($Collects -and $Mode.Count) { ' with the collection' })$(if ($PerPackage) { ' for each package' })$(if ($Pdf) { ', and a few seconds more for the PDF' })." }
            if ($estimate.Basis) { & $write "  $($estimate.Basis)" }
            if ($estimate.LargestZipBytes -gt 0 -and $ZipBytes -gt $estimate.LargestZipBytes) {
                & $write "  This package is larger than the largest one measured ($(Format-ITMegabyte $estimate.LargestZipBytes)), so expect it to take longer."
            }
        }
        & $write
    }
    catch { Write-Warning "The introduction could not be shown in full, and the command goes on: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
}

function Format-ITMegabyte {
    <#
    .SYNOPSIS
        Bytes as megabytes with one decimal and a point, whatever the culture: '12.3 MB'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory, Position = 0)][long] $Bytes)
    '{0} MB' -f ($Bytes / 1MB).ToString('0.0', [cultureinfo]::InvariantCulture)
}
