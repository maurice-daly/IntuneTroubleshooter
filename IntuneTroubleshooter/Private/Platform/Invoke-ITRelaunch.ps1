function Get-ITTrustedPowerShell7 {
    <#
    .SYNOPSIS
        Returns the path of an installed PowerShell 7 that is safe to start, or nothing.
    .DESCRIPTION
        Only '<Program Files>\PowerShell\7\pwsh.exe' is considered, never a copy found through PATH or in a folder a
        user can write to. It must carry a valid Authenticode signature from Microsoft Corporation and be version 7 or
        later. In a 32-bit process on 64-bit Windows the 64-bit Program Files folder is used, read from the registry.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $programFiles = $null
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        try {
            $key = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion')
            if ($null -ne $key) { try { $programFiles = [string]$key.GetValue('ProgramFilesDir') } finally { $key.Dispose() } }
        }
        finally { $base.Dispose() }
    }
    if (-not $programFiles) { Write-Verbose 'The Program Files folder could not be found.'; return }

    $path = Join-Path -Path $programFiles -ChildPath 'PowerShell\7\pwsh.exe'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Write-Verbose "PowerShell 7 is not installed at '$path'."; return }
    # A signature or a file that cannot be read stops the check with its own reason (the caller shows it), not as a missing property.
    $signature = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or $null -eq $signature.SignerCertificate) {
        Write-Verbose "'$path' is not used: its signature status is $($signature.Status)."
        return
    }
    if ($signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(\s*,|$)') {
        Write-Verbose "'$path' is not used: it is not signed by Microsoft Corporation."
        return
    }
    $version = (Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo
    if ($version.FileMajorPart -lt 7) { Write-Verbose "'$path' is not used: its version is $($version.FileVersion)."; return }
    $path
}

function Start-ITChildProcess {
    <#
    .SYNOPSIS
        Starts a process without a window and returns it. Kept separate so tests can replace it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Starts only the trusted PowerShell 7 child that Invoke-ITRelaunch waits for and stops.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $FilePath,
        [Parameter(Mandatory)][string] $ArgumentList,
        [hashtable] $Environment = @{}
    )
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = $ArgumentList
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.WorkingDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
    foreach ($name in $Environment.Keys) { $startInfo.EnvironmentVariables[$name] = [string]$Environment[$name] }
    [System.Diagnostics.Process]::Start($startInfo)
}

function Stop-ITChildProcess {
    <#
    .SYNOPSIS
        Stops the PowerShell 7 process the module started, identified by the process ID it reported and checked
        against its name and start time so a reused process ID is never stopped.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][int] $ProcessId,
        [Parameter(Mandatory)][datetime] $NotBefore
    )
    # No process with this ID means it has ended already, which is what was wanted.
    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($null -eq $process) { return }
    try {
        if ($process.ProcessName -ne 'pwsh' -or $process.StartTime -lt $NotBefore) { return }
        if ($PSCmdlet.ShouldProcess("pwsh ($ProcessId)", 'Stop')) { $process.Kill() }
    }
    catch { Write-Warning "PowerShell 7 process $ProcessId could not be stopped and may still be running: $($_.Exception.GetBaseException().Message)" }
    finally { $process.Dispose() }
}

function Restore-ITTypeName {
    <#
    .SYNOPSIS
        Gives deserialised objects back their type names (without 'Deserialized.'), so the module's formatting applies.
    #>
    [CmdletBinding()]
    param([AllowNull()] $InputObject, [int] $Depth = 0)
    if ($null -eq $InputObject -or $Depth -gt 16) { return }
    if ($InputObject -is [string] -or $InputObject -is [ValueType]) { return }
    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($value in @($InputObject.Values)) { Restore-ITTypeName -InputObject $value -Depth ($Depth + 1) }
        return
    }
    if ($InputObject -is [System.Collections.IEnumerable]) {
        foreach ($item in $InputObject) { Restore-ITTypeName -InputObject $item -Depth ($Depth + 1) }
        return
    }
    $names = $InputObject.PSObject.TypeNames
    $restored = @($names | Where-Object { $_.StartsWith('Deserialized.IntuneTroubleshooter.', [System.StringComparison]::Ordinal) } | ForEach-Object { $_.Substring(13) })
    if ($restored.Count -eq 0) { return }
    for ($index = $restored.Count - 1; $index -ge 0; $index--) {
        if (-not $names.Contains($restored[$index])) { $names.Insert(0, $restored[$index]) }
    }
    foreach ($property in $InputObject.PSObject.Properties) {
        if ($property.MemberType -eq 'NoteProperty') { Restore-ITTypeName -InputObject $property.Value -Depth ($Depth + 1) }
    }
}

function ConvertFrom-ITErrorSummary {
    <#
    .SYNOPSIS
        Rebuilds an error the PowerShell 7 process reported (message, error ID, category, target) as an ErrorRecord.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param([Parameter(Mandatory)] $Summary)
    $message = [string](Get-ITPropertyValue $Summary 'Message')
    if (-not $message) { $message = 'The command failed in PowerShell 7.' }
    $errorId = [string](Get-ITPropertyValue $Summary 'ErrorId')
    if (-not $errorId) { $errorId = 'RelaunchedCommandFailed' }
    $category = [System.Management.Automation.ErrorCategory]::NotSpecified
    $categoryName = [string](Get-ITPropertyValue $Summary 'Category')
    if ($categoryName -and [System.Enum]::IsDefined([System.Management.Automation.ErrorCategory], $categoryName)) {
        $category = [System.Management.Automation.ErrorCategory]$categoryName
    }
    elseif ($categoryName) {
        Write-Verbose "The error category '$categoryName' from PowerShell 7 is not one this PowerShell recognises, so NotSpecified is used."
    }
    New-Object System.Management.Automation.ErrorRecord((New-Object System.Exception($message)), $errorId, $category, (Get-ITPropertyValue $Summary 'Target'))
}

function Read-ITExchangeFile {
    <#
    .SYNOPSIS
        Reads a hand-over file the PowerShell 7 process wrote, and returns its text or the reason it could not be read.
    .DESCRIPTION
        The PowerShell 7 process writes each file under a temporary name and then renames it, so it is complete when it
        appears. It is opened with full sharing and read again a few times, because another program (a virus scanner)
        may hold it for a moment. Returns Text and Error; Error is the last reason when every attempt failed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string] $Path, [int] $Attempts = 20)
    $lastError = $null
    for ($attempt = 0; $attempt -lt $Attempts; $attempt++) {
        try {
            $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
            try {
                $text = (New-Object System.IO.StreamReader($stream)).ReadToEnd()
                if ($text) { return [pscustomobject]@{ Text = $text; Error = $null } }
                $lastError = 'the file is empty'
            }
            finally { $stream.Dispose() }
        }
        catch { $lastError = $_.Exception.GetBaseException().Message }
        Start-Sleep -Milliseconds 50
    }
    [pscustomobject]@{ Text = $null; Error = $lastError }
}

function Show-ITRelaunchStatus {
    <#
    .SYNOPSIS
        Shows one status line of the PowerShell 7 process in this session, in the colour the process gave it.
    .DESCRIPTION
        Invoke-ITRelaunchedCommand.ps1 hands each line over as '<ConsoleColor name or nothing><tab><text>'. A line
        without that form is shown as it is, uncoloured.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Line)
    $color = ''
    $text = $Line
    $tab = $Line.IndexOf("`t")
    if ($tab -ge 0 -and $tab -le 12) {
        $name = $Line.Substring(0, $tab)
        if ($name -eq '' -or $null -ne (ConvertTo-ITConsoleColor $name)) { $color = $name; $text = $Line.Substring($tab + 1) }
    }
    Write-ITStatus $text -AsWritten -Color $color
}

function Read-ITStatusLine {
    <#
    .SYNOPSIS
        Reads the status lines the PowerShell 7 process has added to its status file since the last read.
    .DESCRIPTION
        The process adds one line of UTF-8 text at a time (Invoke-ITRelaunchedCommand.ps1). Only whole lines are
        returned: text after the last line end is left for the next read. Returns Lines, Offset (where the next read
        starts) and Error. A file that is not there yet is not an error: the process has written no status so far.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string] $Path, [long] $Offset = 0)
    $none = [pscustomobject]@{ Lines = [string[]]@(); Offset = $Offset; Error = $null }
    if (-not [System.IO.File]::Exists($Path)) { return $none }
    try {
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        try {
            $length = $stream.Length - $Offset
            if ($length -le 0) { return $none }
            $bytes = New-Object byte[] $length
            $null = $stream.Seek($Offset, [System.IO.SeekOrigin]::Begin)
            $count = 0
            while ($count -lt $length) {
                $got = $stream.Read($bytes, $count, $length - $count)
                if ($got -le 0) { break }
                $count += $got
            }
        }
        finally { $stream.Dispose() }
        if ($count -le 0) { return $none }
        $end =[Array]::LastIndexOf($bytes, [byte]10, $count - 1)
        if ($end -lt 0) { return $none }
        $text = [System.Text.Encoding]::UTF8.GetString($bytes, 0, $end)
        [pscustomobject]@{ Lines = [string[]]@($text.Split("`n") | Where-Object { $_ }); Offset = $Offset + $end + 1; Error = $null }
    }
    catch { [pscustomobject]@{ Lines = [string[]]@(); Offset = $Offset; Error = $_.Exception.GetBaseException().Message } }
}

function Invoke-ITRelaunch {
    <#
    .SYNOPSIS
        Runs a module command in PowerShell 7 when called from Windows PowerShell 5.1 and a trusted PowerShell 7 is
        installed, and returns its output.
    .DESCRIPTION
        Public commands call this first and return its output when Relaunched is true; otherwise they carry on in the
        current process. Nothing is relaunched when -NoRelaunch is given, when already in PowerShell 7, when this process
        was itself started by a relaunch, or when no trusted PowerShell 7 is found (Get-ITTrustedPowerShell7).

        The command name and parameters are written to a CLIXML request file in a private temporary folder; only the
        script path and that file's path are on the command line, so parameter values are never parsed as code. The
        child imports this same module, writes a handshake file with its process ID, runs the command with -NoRelaunch,
        writes its output to a CLIXML result file, and then writes a completion file. An exit code proves nothing (on
        some computers pwsh.exe hands over to another process and exits at once), so only these files are trusted.

        No handshake within HandshakeTimeoutSeconds: the child is told to stop by deleting the request, and the command
        runs in this process instead, with a verbose message. A child that stops after the handshake without completing
        is an error. When the caller stops (Ctrl+C), the child is stopped.

        Warnings, verbose messages and non-terminating errors from the child are written again here, errors with their
        error ID and category. A terminating error in the child is thrown here the same way.

        Status lines (Write-ITStatus) are shown here while the child runs: the child adds each to the status file of
        the exchange folder, and this function reads the new lines each time it looks for the completion file. A read
        that fails is tried again at the next look; when the last read fails too, a warning says so.
    .OUTPUTS
        An object with Relaunched and Output.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $CommandName,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.IDictionary] $Parameters,
        [switch] $NoRelaunch
    )
    $notRelaunched = [pscustomobject]@{ Relaunched = $false; Output = $null }
    if ($NoRelaunch) { return $notRelaunched }
    if ($PSVersionTable.PSEdition -eq 'Core') { return $notRelaunched }
    if ($env:INTUNETROUBLESHOOTER_RELAUNCHED -eq '1') { return $notRelaunched }
    # A failure to check PowerShell 7 (the registry or the signature cannot be read) is shown, and the command still runs.
    $pwsh = $null
    try { $pwsh = Get-ITTrustedPowerShell7 }
    catch {
        Write-Warning "PowerShell 7 could not be checked, so $CommandName runs in Windows PowerShell 5.1: $($_.Exception.GetBaseException().Message)"
        return $notRelaunched
    }
    if (-not $pwsh) { Write-Verbose 'Running in Windows PowerShell 5.1: no trusted PowerShell 7 was found.'; return $notRelaunched }

    $common = @([System.Management.Automation.PSCmdlet]::CommonParameters) + @([System.Management.Automation.PSCmdlet]::OptionalCommonParameters)
    $values = @{}
    foreach ($name in $Parameters.Keys) {
        if ($name -in $common -or $name -eq 'NoRelaunch') { continue }
        $value = $Parameters[$name]
        if ($value -is [System.Management.Automation.SwitchParameter]) { $value = $value.IsPresent }
        $values[$name] = $value
    }

    $exchange = New-ITTempFolder -Root $script:ITSettings['TempRoot']
    $nonce = [guid]::NewGuid().ToString('N')
    $request = @{
        CommandName    = $CommandName
        Parameters     = $values
        Nonce          = $nonce
        ModulePath     = Join-Path -Path $script:ModuleRoot -ChildPath 'IntuneTroubleshooter.psd1'
        Verbose        = $VerbosePreference -ne 'SilentlyContinue'
        HandshakePath  = Join-Path $exchange.Path 'handshake.txt'
        ResultPath     = Join-Path $exchange.Path 'result.clixml'
        CompletionPath = Join-Path $exchange.Path 'complete.txt'
        StatusPath     = Join-Path $exchange.Path 'status.txt'
    }
    $requestPath = Join-Path $exchange.Path 'request.clixml'
    $childId = $null
    $completed = $false
    $launchedAt = (Get-Date).AddSeconds(-1)
    try {
        $request | Export-Clixml -LiteralPath $requestPath -Depth 16
        $script = Join-Path -Path $script:ModuleRoot -ChildPath 'Relaunch\Invoke-ITRelaunchedCommand.ps1'
        $policy = [string](Get-ExecutionPolicy)
        $arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy {0} -File "{1}" -RequestPath "{2}"' -f $policy, $script, $requestPath
        Write-Verbose "Starting PowerShell 7 ('$pwsh') to run $CommandName."
        Write-ITStatus "Starting PowerShell 7 to run $CommandName (it reads the logs in parallel; -NoRelaunch stays in Windows PowerShell 5.1)."
        $environment = @{ INTUNETROUBLESHOOTER_RELAUNCHED = '1' }
        # Server garbage collection makes parsing much faster in PowerShell 7 (ADR-0005). .NET reads the setting only
        # when a process starts. DOTNET_ is the name from .NET 5 (PowerShell 7.1 and later); PowerShell 7.0 reads
        # COMPlus_. A value the caller already set, in either name, is left alone.
        if (-not $env:DOTNET_gcServer -and -not $env:COMPlus_gcServer) {
            $environment['DOTNET_gcServer'] = '1'
            $environment['COMPlus_gcServer'] = '1'
        }
        $process = Start-ITChildProcess -FilePath $pwsh -ArgumentList $arguments -Environment $environment
        if ($null -ne $process) { $process.Dispose() }

        $deadline = [datetime]::UtcNow.AddSeconds($script:ITSettings.HandshakeTimeoutSeconds)
        while (-not (Test-Path -LiteralPath $request.HandshakePath)) {
            if ([datetime]::UtcNow -gt $deadline) {
                Remove-Item -LiteralPath $requestPath -Force -ErrorAction SilentlyContinue
                Write-Verbose "PowerShell 7 did not start within $($script:ITSettings.HandshakeTimeoutSeconds) seconds; running in Windows PowerShell 5.1 instead."
                return $notRelaunched
            }
            Start-Sleep -Milliseconds 100
        }
        $read = Read-ITExchangeFile -Path $request.HandshakePath
        $handshake = $read.Text
        $readError = $read.Error
        $parts = "$handshake".Split('|')
        $parsedId = 0
        if ($parts.Count -lt 2 -or $parts[1] -ne $nonce -or -not [int]::TryParse($parts[0], [ref] $parsedId)) {
            if (-not $handshake -and $readError) { throw "The PowerShell 7 process gave an unexpected handshake: the handshake file could not be read ($readError)." }
            # The nonce is not shown: only what the child wrote before it.
            throw "The PowerShell 7 process gave an unexpected handshake (process ID '$($parts[0])', $(if ($parts.Count -lt 2) { 'no nonce' } elseif ($parts[1] -ne $nonce) { 'a different nonce' } else { 'the nonce' }))."
        }
        $childId = $parsedId
        Write-Verbose "PowerShell 7 started (process $childId)."

        $goneSince = $null
        $statusOffset = [long]0
        while (-not (Test-Path -LiteralPath $request.CompletionPath)) {
            # A read that fails here (another program holds the file for a moment) is made again at the next look, from
            # the same place; the read after the loop reports a failure that lasts.
            $status = Read-ITStatusLine -Path $request.StatusPath -Offset $statusOffset
            $statusOffset = $status.Offset
            foreach ($line in $status.Lines) { Show-ITRelaunchStatus $line }
            if ($null -eq (Get-Process -Id $childId -ErrorAction SilentlyContinue)) {
                # The completion file is written just before the process ends, so allow a moment for it to appear.
                if ($null -eq $goneSince) { $goneSince = [datetime]::UtcNow }
                elseif (([datetime]::UtcNow - $goneSince).TotalSeconds -gt 2) {
                    throw "The PowerShell 7 process ended without returning a result. Run the command again with -NoRelaunch to use Windows PowerShell 5.1."
                }
            }
            Start-Sleep -Milliseconds 100
        }
        $read = Read-ITExchangeFile -Path $request.CompletionPath
        if ($read.Error) { throw "The completion marker of the PowerShell 7 process could not be read: $($read.Error)" }
        if ($read.Text.Trim() -ne $nonce) { throw 'The PowerShell 7 process gave an unexpected completion marker.' }
        $completed = $true
        $status = Read-ITStatusLine -Path $request.StatusPath -Offset $statusOffset
        foreach ($line in $status.Lines) { Show-ITRelaunchStatus $line }
        if ($status.Error) { Write-Warning "The last status lines of the PowerShell 7 process could not be read, so they are not shown: $(Format-ITFoundValue $status.Error 300)" }

        # A result file that is missing or damaged is reported as that, not as a property the result does not have.
        $result = $null
        try { $result = Import-Clixml -LiteralPath $request.ResultPath -ErrorAction Stop }
        catch { throw "The result of the PowerShell 7 process could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) Run the command again with -NoRelaunch to use Windows PowerShell 5.1." }
        if ($result -isnot [System.Collections.IDictionary]) { throw 'The result of the PowerShell 7 process is not in the expected form. Run the command again with -NoRelaunch to use Windows PowerShell 5.1.' }
        # Status lines the child could not add to the status file, with the reason.
        $late = @($result.Status | Where-Object { $_ })
        if ($late.Count) {
            if ($result.StatusFailure) { Write-Warning "The PowerShell 7 process could not write its status as it ran ($(Format-ITFoundValue ([string]$result.StatusFailure) 300)), so $($late.Count) status line(s) are shown now." }
            foreach ($line in $late) { Show-ITRelaunchStatus ([string]$line) }
        }
        foreach ($message in @($result.Verbose)) { Write-Verbose $message }
        foreach ($message in @($result.Warnings)) { Write-Warning $message }
        foreach ($message in @($result.Information)) { Write-Information -MessageData $message }
        foreach ($failure in @($result.Errors)) { if ($failure) { $PSCmdlet.WriteError((ConvertFrom-ITErrorSummary -Summary $failure)) } }
        if (-not $result.Success) { $PSCmdlet.ThrowTerminatingError((ConvertFrom-ITErrorSummary -Summary $result.Error)) }
        $output = @($result.Output)
        Restore-ITTypeName -InputObject $output
        [pscustomobject]@{ Relaunched = $true; Output = $output }
    }
    finally {
        if ($null -ne $childId -and -not $completed) { Stop-ITChildProcess -ProcessId $childId -NotBefore $launchedAt -Confirm:$false }
        Remove-ITTempFolder -TempFolder $exchange
    }
}
