<#
.SYNOPSIS
    Runs one IntuneTroubleshooter command for a Windows PowerShell 5.1 session that started this PowerShell 7 process.
.DESCRIPTION
    Started only by Invoke-ITRelaunch in the module. Reads the request file it was given, writes the handshake file,
    imports the module, runs the named exported command with the requested parameters and -NoRelaunch, and writes the
    result file and then the completion file. If the request has gone (the caller gave up waiting), it exits without
    doing anything. The request holds data only: the command must be one the module exports, and parameter values are
    passed as values, never run.

    This file is outside the module's Private and Public folders so the module never loads it.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string] $RequestPath)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function ConvertTo-ITErrorSummary {
    # The parts of an error that the calling process writes again: message, error ID and category.
    param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord] $ErrorRecord)
    @{
        Message  = $ErrorRecord.Exception.Message
        ErrorId  = ([string]$ErrorRecord.FullyQualifiedErrorId).Split(',')[0]
        Category = [string]$ErrorRecord.CategoryInfo.Category
        Target   = [string]$ErrorRecord.TargetObject
    }
}

function Write-ITExchangeFile {
    # Written under a temporary name and then renamed, so the waiting process never opens a file that is still being
    # written (it would be refused, or read half written).
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)][string] $Text)
    $temporary = $Path + '.partial'
    [System.IO.File]::WriteAllText($temporary, $Text)
    [System.IO.File]::Move($temporary, $Path)
}

$request = Import-Clixml -LiteralPath $RequestPath
Write-ITExchangeFile -Path $request.HandshakePath -Text ('{0}|{1}|{2}' -f $PID, $request.Nonce, $PSVersionTable.PSVersion)

$result = @{ Nonce = $request.Nonce; Success = $false; Error = $null; Output = @(); Warnings = @(); Verbose = @(); Information = @(); Errors = @(); Status = @(); StatusFailure = $null }
try {
    $module = Import-Module -Name $request.ModulePath -Force -PassThru
    if (-not $module.ExportedFunctions.ContainsKey($request.CommandName)) {
        throw "'$($request.CommandName)' is not a command of the IntuneTroubleshooter module."
    }
    $command = $module.ExportedFunctions[$request.CommandName]
    $parameters = @{}
    foreach ($name in $request.Parameters.Keys) { $parameters[$name] = $request.Parameters[$name] }
    if ($command.Parameters.ContainsKey('NoRelaunch')) { $parameters['NoRelaunch'] = $true }
    if ($request.Verbose) { $parameters['Verbose'] = $true }

    $output = New-Object 'System.Collections.Generic.List[object]'
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $verbose = New-Object 'System.Collections.Generic.List[string]'
    $information = New-Object 'System.Collections.Generic.List[object]'
    $errors = New-Object 'System.Collections.Generic.List[object]'
    # Status lines (Write-ITStatus, which writes through Write-Host: the PSHOST tag) are handed over as they are made,
    # one line each at the end of the status file, so the calling session can show them while the command runs. A line
    # that cannot be written there is kept, with the reason once, and shown when the command has finished.
    $statusPath = [string]$request['StatusPath']
    $statusLate = New-Object 'System.Collections.Generic.List[string]'
    $statusFailure = $null
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $ErrorActionPreference = 'Continue'
    & $command @parameters *>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.WarningRecord]) { $warnings.Add($_.Message) }
        elseif ($_ -is [System.Management.Automation.VerboseRecord]) { $verbose.Add($_.Message) }
        elseif ($_ -is [System.Management.Automation.InformationRecord] -and $_.Tags -contains 'PSHOST') {
            # The line goes with its colour (Write-ITStatus): '<ConsoleColor name or nothing><tab><text>'. Write-Host
            # records the console's own colour on a line it was given none for, so that colour counts as none: the
            # calling session then shows the line in its own colour, not this process's.
            $color = ''
            if ($_.MessageData -is [System.Management.Automation.HostInformationMessage] -and $null -ne $_.MessageData.ForegroundColor) {
                $plain = $null
                # Expected without a console (this process has no window): the host then has no colour of its own to compare with.
                try { $plain = $Host.UI.RawUI.ForegroundColor } catch { $plain = $null }
                if ($_.MessageData.ForegroundColor -ne $plain) { $color = [string]$_.MessageData.ForegroundColor }
            }
            $line = $color + "`t" + (([string]$_.MessageData) -replace '[\r\n]+', ' ')
            if ($statusPath -and $null -eq $statusFailure) {
                try { [System.IO.File]::AppendAllText($statusPath, $line + "`n", $utf8) }
                catch { $statusFailure = $_.Exception.GetBaseException().Message; $statusLate.Add($line) }
            }
            else { $statusLate.Add($line) }
        }
        elseif ($_ -is [System.Management.Automation.InformationRecord]) { $information.Add($_.MessageData) }
        elseif ($_ -is [System.Management.Automation.DebugRecord]) { }
        elseif ($_ -is [System.Management.Automation.ErrorRecord]) { $errors.Add((ConvertTo-ITErrorSummary -ErrorRecord $_)) }
        else { $output.Add($_) }
    }
    $result.Output = $output.ToArray()
    $result.Warnings = $warnings.ToArray()
    $result.Verbose = $verbose.ToArray()
    $result.Information = $information.ToArray()
    $result.Errors = $errors.ToArray()
    $result.Status = $statusLate.ToArray()
    $result.StatusFailure = $statusFailure
    $result.Success = $true
}
catch {
    $result.Error = ConvertTo-ITErrorSummary -ErrorRecord $_
}
$ErrorActionPreference = 'Stop'
$result | Export-Clixml -LiteralPath $request.ResultPath -Depth 32
Write-ITExchangeFile -Path $request.CompletionPath -Text $request.Nonce
