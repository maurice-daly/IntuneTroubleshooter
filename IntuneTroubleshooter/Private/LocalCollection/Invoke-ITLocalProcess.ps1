function ConvertTo-ITArgumentText {
    <#
    .SYNOPSIS
        One command line from separate arguments, quoted the way the C runtime and CommandLineToArgvW split it, so each
        argument arrives whole. Nothing in it is read by a shell.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()][string[]] $Argument = @())
    $backslash = [char]'\'
    $parts = foreach ($value in $Argument) {
        if ($value -and $value -notmatch '[\s"]') { $value; continue }
        $builder = New-Object System.Text.StringBuilder
        [void]$builder.Append('"')
        $slashes = 0
        foreach ($character in $value.ToCharArray()) {
            if ($character -eq $backslash) { $slashes++; continue }
            if ($character -eq '"') { [void]$builder.Append($backslash, 2 * $slashes + 1); [void]$builder.Append('"'); $slashes = 0; continue }
            if ($slashes) { [void]$builder.Append($backslash, $slashes); $slashes = 0 }
            [void]$builder.Append($character)
        }
        [void]$builder.Append($backslash, 2 * $slashes)
        [void]$builder.Append('"')
        $builder.ToString()
    }
    @($parts) -join ' '
}

function New-ITProcessEnvironment {
    <#
    .SYNOPSIS
        The environment a collection command runs with: built from scratch, not copied from this session.
    .DESCRIPTION
        Folders come from the Windows known-folder API, not from environment variables this session might have changed.
        PATH holds only System32, the Windows folder and Wbem; TEMP and TMP are the run's private temporary folder, so a
        command's own temporary files stay there. Variables that change how programs load or run (COR_PROFILER,
        __COMPAT_LAYER and the like) are never set.

        PROCESSOR_ARCHITECTURE is read from the registry. When it cannot be read, or is not a name, the command is told
        AMD64, and -Problems gets the reason, which the caller records with the command's result.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns a dictionary only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $TempPath, [System.Collections.Generic.List[string]] $Problems)
    $folder = { param($name) [Environment]::GetFolderPath($name) }
    $windows = & $folder 'Windows'
    $system = & $folder 'System'
    $architecture = 'AMD64'
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
        if (-not $key) { throw 'its registry key was not found' }
        try { $value = $key.GetValue('PROCESSOR_ARCHITECTURE'); if ($value -is [string] -and $value -match '^[A-Za-z0-9_]{1,16}$') { $architecture = $value } else { throw "the value found, '$(Format-ITFoundValue $value)', is not a processor name" } } finally { $key.Dispose() }
    }
    catch {
        # AMD64 is a guess that is wrong on another processor, so it is said with the command's result, not only to -Verbose.
        $failure = "PROCESSOR_ARCHITECTURE could not be read from the registry, so the command was told AMD64: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
        if ($null -ne $Problems) { $Problems.Add($failure) }
        Write-Verbose $failure
    }
    $environment = [ordered]@{
        SystemRoot                = $windows
        windir                    = $windows
        SystemDrive               = [System.IO.Path]::GetPathRoot($windows).TrimEnd('\')
        ComSpec                   = Join-Path $system 'cmd.exe'
        Path                      = @($system, $windows, (Join-Path $system 'Wbem')) -join ';'
        PATHEXT                   = '.COM;.EXE'
        TEMP                      = $TempPath
        TMP                       = $TempPath
        ProgramData               = & $folder 'CommonApplicationData'
        ALLUSERSPROFILE           = & $folder 'CommonApplicationData'
        ProgramFiles              = & $folder 'ProgramFiles'
        'ProgramFiles(x86)'       = & $folder 'ProgramFilesX86'
        ProgramW6432              = & $folder 'ProgramFiles'
        CommonProgramFiles        = & $folder 'CommonProgramFiles'
        'CommonProgramFiles(x86)' = & $folder 'CommonProgramFilesX86'
        CommonProgramW6432        = & $folder 'CommonProgramFiles'
        USERPROFILE               = & $folder 'UserProfile'
        APPDATA                   = & $folder 'ApplicationData'
        LOCALAPPDATA              = & $folder 'LocalApplicationData'
        COMPUTERNAME              = [Environment]::MachineName
        USERNAME                  = [Environment]::UserName
        USERDOMAIN                = [Environment]::UserDomainName
        NUMBER_OF_PROCESSORS      = [string][Environment]::ProcessorCount
        PROCESSOR_ARCHITECTURE    = $architecture
        OS                        = 'Windows_NT'
    }
    $environment
}

function Start-ITLocalProcess {
    <#
    .SYNOPSIS
        Starts one program directly (no shell), with redirected standard streams, no window, the given working folder and
        exactly the given environment. Kept apart so tests can replace it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-IntuneDiagnosticPackage asks ShouldProcess before any command runs.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $FilePath,
        [AllowEmptyString()][string] $ArgumentText,
        [Parameter(Mandatory)][string] $WorkingDirectory,
        [Parameter(Mandatory)][System.Collections.IDictionary] $Environment
    )
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $FilePath
    $info.Arguments = $ArgumentText
    $info.WorkingDirectory = $WorkingDirectory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.EnvironmentVariables.Clear()
    foreach ($name in $Environment.Keys) { $info.EnvironmentVariables[$name] = [string]$Environment[$name] }
    [System.Diagnostics.Process]::Start($info)
}

function Stop-ITLocalProcessTree {
    <#
    .SYNOPSIS
        Ends a process and every process it started, so a command that hangs leaves nothing running.
    .DESCRIPTION
        On PowerShell 7, Process.Kill(true). On Windows PowerShell 5.1, the processes started by it are found through
        Win32_Process (ParentProcessId, and created after their parent, so a reused process ID is not followed) and ended
        children first. Failures are returned as text, never thrown: the caller records them.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Ends only a process this module started.')]
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Process)
    $problems = New-Object 'System.Collections.Generic.List[string]'
    try {
        if ($Process.HasExited) { return }
        if ($null -ne $Process.GetType().GetMethod('Kill', [type[]]@([bool]))) { $Process.Kill($true); return }
        $order = New-Object 'System.Collections.Generic.List[int]'
        $pending = New-Object 'System.Collections.Generic.Queue[object]'
        $pending.Enqueue([pscustomobject]@{ Id = $Process.Id; Started = $Process.StartTime })
        while ($pending.Count -gt 0 -and $order.Count -lt 256) {
            $parent = $pending.Dequeue()
            $order.Insert(0, $parent.Id)
            try {
                foreach ($child in @(Get-CimInstance -ClassName Win32_Process -Filter "ParentProcessId = $([int]$parent.Id)" -ErrorAction Stop)) {
                    if ($child.CreationDate -and $child.CreationDate -ge $parent.Started) { $pending.Enqueue([pscustomobject]@{ Id = [int]$child.ProcessId; Started = $child.CreationDate }) }
                }
            }
            catch { $problems.Add("the processes started by process $($parent.Id) could not be listed: $($_.Exception.Message)") }
        }
        foreach ($id in $order) {
            if ($id -eq $Process.Id) { continue }
            try { Stop-Process -Id $id -Force -ErrorAction Stop } catch { $problems.Add("process $id could not be ended: $($_.Exception.Message)") }
        }
        if (-not $Process.HasExited) { $Process.Kill() }
    }
    catch { $problems.Add("the command could not be ended: $($_.Exception.Message)") }
    if ($problems.Count) { $problems -join '; ' }
}

function Invoke-ITLocalProcess {
    <#
    .SYNOPSIS
        Runs one program from the System32 folder with fixed arguments and a time limit, and writes its output to a file.
    .DESCRIPTION
        The program is started by its full path under the Windows folder (from the known-folder API), never through PATH
        or a shell, with the arguments given and nothing else; standard input is closed at once, so a command that asks a
        question gets no answer. The working folder is the run's private working folder and the environment comes from
        New-ITProcessEnvironment. Standard output, then standard error, are written byte for byte to OutputPath (created
        new; an existing file is never overwritten), as Intune keeps a command's console output.

        After TimeoutSeconds the program and every process it started are ended and TimedOut is true. The wait is in short
        steps, so stopping the command (Ctrl+C) ends the program too.
    .OUTPUTS
        An object with Ran (the command line, with folders as placeholders), ExitCode (null when it timed out), TimedOut,
        DurationMs and Problems (text: what went wrong besides the exit code).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-IntuneDiagnosticPackage asks ShouldProcess before any command runs.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $RelativePath,
        [AllowEmptyCollection()][string[]] $ArgumentList = @(),
        [Parameter(Mandatory)][string] $OutputPath,
        [Parameter(Mandatory)][string] $WorkingDirectory,
        [Parameter(Mandatory)][string] $TempPath,
        [ValidateRange(1, 86400)][int] $TimeoutSeconds = 120,
        [string] $DisplayText
    )
    if ($script:ITLocalPrograms -cnotcontains $RelativePath) { throw "'$RelativePath' is not one of the Windows programs a local collection runs ($($script:ITLocalPrograms -join ', '))." }
    $windows = [Environment]::GetFolderPath('Windows')
    $file = Join-Path $windows $RelativePath
    $argumentText = ConvertTo-ITArgumentText -Argument $ArgumentList
    $ran = $(if ($DisplayText) { $DisplayText } else { "%windir%\$RelativePath $argumentText".TrimEnd() })
    $result = [pscustomobject]@{ Ran = $ran; ExitCode = $null; TimedOut = $false; DurationMs = [long]0; Problems = $null }
    if (-not [System.IO.File]::Exists($file)) { throw (New-Object System.IO.FileNotFoundException("The program '%windir%\$RelativePath' does not exist on this device.")) }

    $problems = New-Object 'System.Collections.Generic.List[string]'
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $outputFile = $null
    $errorFile = $null
    $process = $null
    $copies = @()
    try {
        $outputFile = New-Object System.IO.FileStream($OutputPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $errorFile = New-Object System.IO.MemoryStream
        $environment = New-ITProcessEnvironment -TempPath $TempPath -Problems $problems
        $process = Start-ITLocalProcess -FilePath $file -ArgumentText $argumentText -WorkingDirectory $WorkingDirectory -Environment $environment
        try { $process.StandardInput.Close() } catch { $problems.Add("standard input could not be closed: $($_.Exception.Message)") }
        $copies = @($process.StandardOutput.BaseStream.CopyToAsync($outputFile), $process.StandardError.BaseStream.CopyToAsync($errorFile))
        $limitMs = [long]$TimeoutSeconds * 1000
        while (-not $process.WaitForExit(200)) {
            if ($watch.ElapsedMilliseconds -ge $limitMs) {
                $result.TimedOut = $true
                $stopProblem = Stop-ITLocalProcessTree -Process $process
                if ($stopProblem) { $problems.Add($stopProblem) }
                break
            }
        }
        if (-not $result.TimedOut) { $result.ExitCode = $process.ExitCode }
        # A process the command started can keep its output open after it ends: wait a little, then go on without it.
        $finished = $false
        try { $finished = [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$copies, 10000) }
        catch { $finished = $true }   # a copy that failed has finished; it is reported below
        if (-not $finished) { $problems.Add('the output was still open 10 seconds after the command ended, so the rest of it was not kept') }
        foreach ($copy in $copies) { if ($copy.IsFaulted) { $problems.Add("the output could not be read: $($copy.Exception.GetBaseException().Message)") } }
        if ($finished -and $errorFile.Length -gt 0) { $errorFile.WriteTo($outputFile) }
    }
    finally {
        if ($null -ne $process) {
            # Reached with the program still running only when the run was stopped or failed (Ctrl+C, an output that
            # could not be written): no result is returned then, so a program that could not be ended is a warning.
            try {
                if (-not $process.HasExited) {
                    $stopProblem = Stop-ITLocalProcessTree -Process $process
                    if ($stopProblem) { Write-Warning "'$ran' may still be running: $stopProblem" }
                }
            }
            catch { Write-Warning "'$ran' may still be running: it could not be ended: $($_.Exception.Message)" }
            $process.Dispose()
        }
        if ($null -ne $outputFile) { $outputFile.Dispose() }
        if ($null -ne $errorFile) { $errorFile.Dispose() }
        $result.DurationMs = $watch.ElapsedMilliseconds
    }
    if ($problems.Count) { $result.Problems = $problems -join '; ' }
    $result
}

# The only programs a local collection runs: standard Windows commands in System32, by these exact names. reg.exe and
# wevtutil.exe export registry keys and event logs; netsh.exe also gives the WinHTTP proxy to the endpoint test;
# makecab.exe packs the MDM diagnostics report into the cab Intune's item 33 writes (packCab); the rest are the commands
# of Intune's list. Nothing else is ever started, whatever a list, package or log holds.
$script:ITLocalPrograms = @(
    'System32\reg.exe', 'System32\wevtutil.exe', 'System32\certutil.exe', 'System32\dism.exe', 'System32\dsregcmd.exe',
    'System32\ipconfig.exe', 'System32\msinfo32.exe', 'System32\netsh.exe', 'System32\ping.exe', 'System32\pnputil.exe',
    'System32\powercfg.exe', 'System32\MdmDiagnosticsTool.exe', 'System32\makecab.exe'
)

# The switches of New-IntuneDiagnosticPackage that an item of the list can name. An item left to a switch (its optIn) is
# skipped without it, with the reason its optInReason gives; an item with an optInRun runs with other arguments when all
# the switches of one of its runs are given. IncludeDism: the two DISM package lists. IncludeMsInfo: msinfo32 /report,
# whose device and service details are read from WMI instead (device.json). IncludeEnergyReport: powercfg /energy.
# IncludePing: ping -n 50 localhost. IncludeAutopilot: MdmDiagnosticsTool with Intune's Autopilot, DeviceProvisioning
# and DeviceEnrollment areas (item 33's optInRun). IncludeTpm: Intune's tpm area as well, only with IncludeAutopilot.
# The command has one switch of the same name for each.
$script:ITLocalOptIns = @('IncludeDism', 'IncludeMsInfo', 'IncludeEnergyReport', 'IncludePing', 'IncludeAutopilot', 'IncludeTpm')
