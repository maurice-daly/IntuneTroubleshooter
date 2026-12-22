function Write-ITStatus {
    <#
    .SYNOPSIS
        Tells the person at the console what a command is doing now: one line, with the time (a phase: without, after an
        empty line), shown by default.
    .DESCRIPTION
        For the phases of a command (opening a package, following the flows, writing the report), never once per
        record: a call costs a host write. The line goes to the information stream through Write-Host, so it is shown
        without -Verbose, is never part of a command's output, and is hidden with 6>$null or with -InformationAction
        Ignore on the command.

        In the PowerShell 7 process of a relaunch nobody sees the host, so Invoke-ITRelaunchedCommand.ps1 writes each
        line to the status file of the exchange folder as it is made, and Invoke-ITRelaunch shows it in the calling
        session with -AsWritten, which adds no second time.

        Parsers must not call this: they also run in parallel runspaces, which have no module state and no host to
        write to.

        Each kind of line has its colour (owner's request, 21 December 2026), so phases, problems and results stand out:
        a phase is cyan, starts with '== ', has no time and an empty line before it, a success green, a warning yellow, a failure red, and anything else is
        left in the console's own colour. The colour travels with the line through the relaunch (the information
        record keeps it). Setting the environment variable NO_COLOR, as console tools agree, leaves every line
        uncoloured; the text, '== ' included, stays the same.
    .PARAMETER Message
        What is being done, as one line. Line breaks become spaces.
    .PARAMETER Kind
        Info (the default), Phase (a step of the command, such as 'Analysis 2 of 6'), Summary (the last line of a
        command, such as how long it took: set apart as a phase is, in green), Success, Warning or Failure.
    .PARAMETER AsWritten
        Show the message as it is, without the time or the phase mark: for a line another process already wrote.
    .PARAMETER Color
        With -AsWritten: the colour the other process gave the line, a ConsoleColor name, or empty for none.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Status for the person at the console: shown by default, never output, and still an information record that 6> redirects and the relaunch reads.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][AllowEmptyString()][string] $Message,
        [ValidateSet('Info', 'Phase', 'Summary', 'Success', 'Warning', 'Failure')][string] $Kind = 'Info',
        [switch] $AsWritten,
        [AllowEmptyString()][string] $Color
    )
    # -InformationAction Ignore on the command: nothing is written. Windows PowerShell 5.1 would otherwise stop with
    # "The value Ignore is not supported for an ActionPreference variable" at the first write.
    if ("$InformationPreference" -eq 'Ignore') { return }
    $text = ($Message -replace '\s*[\r\n]+\s*', ' ')
    if (-not $AsWritten) {
        $Color = Get-ITStatusColor -Kind $Kind
        if ($Kind -eq 'Phase' -or $Kind -eq 'Summary') {
            # A major step, and the summary at the end, stand apart (owner's request, 21 December 2026): an empty line
            # before them, and no time.
            Write-ITStatus '' -AsWritten
            $text = "== $text"
        }
        else { $text = '[{0}] {1}' -f [datetime]::Now.ToString('HH:mm:ss', [cultureinfo]::InvariantCulture), $text }
    }
    # One empty line at most: the introduction ends with one, and a phase after it would add another. This holds for
    # the lines of the PowerShell 7 process too, which come here with -AsWritten.
    if ($text -eq '' -and $script:ITStatusEndsBlank) { return }
    $consoleColor = $(if ($Color -and -not $env:NO_COLOR) { ConvertTo-ITConsoleColor $Color })
    if ($null -ne $consoleColor) { Write-Host $text -ForegroundColor $consoleColor }
    else { Write-Host $text }
    $script:ITStatusEndsBlank = ($text -eq '')
}

# Whether the last status line was empty (Write-ITStatus).
$script:ITStatusEndsBlank = $false

function ConvertTo-ITConsoleColor {
    <#
    .SYNOPSIS
        A ConsoleColor from its name (any case), or nothing when the text is not one. Names only, never numbers.
    .DESCRIPTION
        Written out, not [Enum]::TryParse: Windows PowerShell 5.1 cannot call its generic form.
    #>
    [CmdletBinding()]
    [OutputType([ConsoleColor])]
    param([AllowEmptyString()][string] $Name)
    foreach ($known in [Enum]::GetNames([ConsoleColor])) {
        if ($known -eq $Name) { return [ConsoleColor]$known }
    }
}

function Get-ITStatusColor {
    <#
    .SYNOPSIS
        The console colour of a kind of status line: a ConsoleColor name, or empty for the console's own colour.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Kind)
    switch ($Kind) {
        'Phase' { 'Cyan' }
        'Summary' { 'Green' }
        'Success' { 'Green' }
        'Warning' { 'Yellow' }
        'Failure' { 'Red' }
        default { '' }
    }
}

function Format-ITStatusSeconds {
    <#
    .SYNOPSIS
        Milliseconds as seconds with one decimal and a point, whatever the culture: '12.3 s'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory, Position = 0)][double] $Milliseconds)
    '{0} s' -f ($Milliseconds / 1000).ToString('0.0', [cultureinfo]::InvariantCulture)
}

function Format-ITStatusDuration {
    <#
    .SYNOPSIS
        Milliseconds for a person: '41.2 s' under a minute, then '1 min 19 s', whole seconds.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory, Position = 0)][double] $Milliseconds)
    if ($Milliseconds -lt 60000) { return (Format-ITStatusSeconds $Milliseconds) }
    $seconds = [int][Math]::Round($Milliseconds / 1000)
    '{0} min {1} s' -f [Math]::Floor($seconds / 60), ($seconds % 60)
}
