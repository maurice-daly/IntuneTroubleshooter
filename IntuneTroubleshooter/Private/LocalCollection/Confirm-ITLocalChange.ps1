function Test-ITInteractiveHost {
    <#
    .SYNOPSIS
        Whether someone can answer a question in this session.
    .DESCRIPTION
        New-IntuneDiagnosticPackage asks before a run that changes the device (an optInRun's confirm text), and must
        never wait for an answer nobody can give. Not interactive: a process without a desktop (a service, or a
        scheduled task that runs whether or not the user is signed in), PowerShell started with -NonInteractive, a host
        without a user interface (a runspace an application made), and the console host reading its input from a pipe
        or a file. The command line is read only up to the command or script PowerShell was given, so text in that
        command is not taken for -NonInteractive.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    if (-not [Environment]::UserInteractive) { return $false }
    if ($Host.Name -eq 'Default Host') { return $false }
    $arguments = [Environment]::GetCommandLineArgs()
    for ($index = 1; $index -lt $arguments.Count; $index++) {
        $argument = [string]$arguments[$index]
        if ($argument -notmatch '^(-|/|--)') { break }
        if ($argument -match '^(-|/|--)(c|command|f|file|e|ec|encodedcommand|cwa|commandwithargs)$') { break }
        if ($argument -match '^(-|/|--)noni') { return $false }
    }
    if ($Host.Name -eq 'ConsoleHost') {
        try { if ([Console]::IsInputRedirected) { return $false } }
        # Not a failure to report: a console that cannot be asked is taken for one where nobody can answer, the safe side.
        # The command then makes no change to the device: it leaves those files out, or stops when a switch asked for them
        # by name (ConfirmationNotPossible). Both name -Force. It never waits for an answer.
        catch { Write-Verbose "Whether console input is redirected could not be read: $($_.Exception.Message)"; return $false }
    }
    $true
}

function Confirm-ITLocalChange {
    <#
    .SYNOPSIS
        Asks, through the command's own ShouldContinue, whether to go on with a run that changes the device.
    .DESCRIPTION
        A separate function so that tests can answer for the person. ShouldContinue asks whatever -Confirm and
        $ConfirmPreference say; New-IntuneDiagnosticPackage does not call this with -Force or -Confirm:$false, or when
        Test-ITInteractiveHost says nobody can answer.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][System.Management.Automation.PSCmdlet] $Cmdlet,
        [Parameter(Mandatory)][string] $Query,
        [Parameter(Mandatory)][string] $Caption
    )
    $Cmdlet.ShouldContinue($Query, $Caption)
}
