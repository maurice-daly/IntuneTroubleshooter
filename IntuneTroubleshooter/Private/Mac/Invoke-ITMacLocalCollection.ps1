# New-IntuneDiagnosticPackage on a Mac: the same command as on Windows. The collecting itself is done by the module's
# collector for macOS (Collector/Start-IntuneTroubleshooterMacCollector.sh), which must run as root; everything after it
# (keeping the package, the summary, the analysis, the report) is done here, as the signed-in account.

# Where the collector leaves its ZIP: a fixed place, which Intune's "Collect logs" needs. Each run replaces the file.
$script:ITMacCollectorZip = '/Library/Logs/IntuneTroubleshooter/MacDiagnostics.zip'

function Invoke-ITMacProcess {
    <#
    .SYNOPSIS
        Runs one program by its full path with a list of arguments, and returns its exit code, its output lines and what
        it wrote as errors.
    .DESCRIPTION
        No shell and no command line: each argument is passed as it is. The environment is built from scratch (a fixed
        PATH of macOS's own folders, and of this session only HOME, USER, LOGNAME, TERM, SUDO_USER and SUDO_UID), so
        nothing of the session steers the program. Standard input is left with the terminal, so sudo can ask for a
        password there.

        Output is read line by line while the program runs, and each line is given to -OnLine as it comes. With
        -TimeoutSeconds the program is ended when it takes longer, and TimedOut says so. A program that is still running
        when this function is left (Ctrl+C) is ended; when that is refused, as for a program that runs as root, the
        verbose stream says so. The terminal sends Ctrl+C to the program as well.
    .OUTPUTS
        An object with ExitCode (empty when it timed out), Output (lines), ErrorText and TimedOut.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $FilePath,
        [string[]] $ArgumentList = @(),
        [ValidateRange(0, 86400)][int] $TimeoutSeconds = 0,
        [scriptblock] $OnLine
    )
    if (-not [System.IO.File]::Exists($FilePath)) { throw "'$FilePath' was not found on this device." }
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    foreach ($argument in $ArgumentList) { $startInfo.ArgumentList.Add($argument) }
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $kept = @{}
    foreach ($name in 'HOME', 'USER', 'LOGNAME', 'TERM', 'SUDO_USER', 'SUDO_UID') {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value) { $kept[$name] = $value }
    }
    $startInfo.Environment.Clear()
    $startInfo.Environment['PATH'] = '/usr/bin:/bin:/usr/sbin:/sbin'
    foreach ($name in $kept.Keys) { $startInfo.Environment[$name] = $kept[$name] }

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $timedOut = $false
    $process = [System.Diagnostics.Process]::Start($startInfo)
    if ($null -eq $process) { throw "'$FilePath' did not start." }
    try {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $errorTask = $process.StandardError.ReadToEndAsync()
        $lineTask = $process.StandardOutput.ReadLineAsync()
        while ($true) {
            if ($lineTask.Wait(200)) {
                $line = $lineTask.Result
                if ($null -eq $line) { break }
                $lines.Add($line)
                if ($OnLine) { & $OnLine $line }
                $lineTask = $process.StandardOutput.ReadLineAsync()
            }
            elseif ($TimeoutSeconds -gt 0 -and $clock.Elapsed.TotalSeconds -ge $TimeoutSeconds) { $timedOut = $true; break }
        }
        if ($timedOut) {
            try { $process.Kill($true) } catch { Write-Verbose "'$FilePath' took longer than $TimeoutSeconds seconds and could not be ended: $($_.Exception.GetBaseException().Message)" }
            return [pscustomobject]@{ ExitCode = $null; Output = $lines.ToArray(); ErrorText = ''; TimedOut = $true }
        }
        $process.WaitForExit()
        $errorText = ''
        try { $errorText = [string]$errorTask.GetAwaiter().GetResult() }
        catch { Write-Verbose "What '$FilePath' wrote as errors could not be read: $($_.Exception.GetBaseException().Message)" }
        [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $lines.ToArray(); ErrorText = $errorText.Trim(); TimedOut = $false }
    }
    finally {
        # Also when stopped (Ctrl+C), which a catch block does not see.
        try { if (-not $process.HasExited) { $process.Kill($true) } }
        catch { Write-Verbose "'$FilePath' is still running and could not be ended: $($_.Exception.GetBaseException().Message)" }
        finally { $process.Dispose() }
    }
}

function Get-ITMacAccountContext {
    <#
    .SYNOPSIS
        Which kind of account runs this session on a Mac, and whether it is root. No user name is returned.
    .DESCRIPTION
        Account is Root (user ID 0, as under sudo), Administrator (a member of the Mac's admin group, group ID 80, who
        may use sudo and can read the collector's ZIP) or StandardUser. Elevated is true for root only. Read with
        macOS's own /usr/bin/id. An answer that is not a list of numbers is an error with what was found, never taken
        for a standard user.
    #>
    [CmdletBinding()]
    param()
    $read = {
        param([string] $Argument)
        $run = Invoke-ITMacProcess -FilePath '/usr/bin/id' -ArgumentList @($Argument) -TimeoutSeconds 10
        if ($run.TimedOut) { throw "id $Argument did not answer within 10 seconds." }
        $text = ($run.Output -join ' ').Trim()
        if ($run.ExitCode -ne 0 -or $text -notmatch '^\d{1,10}( \d{1,10})*$') { throw "id $Argument answered '$(Format-ITFoundValue $text 100)' with exit code $($run.ExitCode), which is not a list of IDs." }
        $text.Split(' ')
    }
    $user = @(& $read '-u')
    if ($user.Count -ne 1) { throw "id -u answered $($user.Count) IDs, not one." }
    $root = $user[0] -eq '0'
    $groups = @(& $read '-G')
    $kind = $(if ($root) { 'Root' } elseif ($groups -contains '80') { 'Administrator' } else { 'StandardUser' })
    [pscustomobject]@{ Account = $kind; Elevated = [bool]$root }
}

function Get-ITMacCollectorCommand {
    <#
    .SYNOPSIS
        The program and arguments that run the collector for macOS as root: /bin/bash with the script when the session
        is root already, otherwise /usr/bin/sudo in front of it.
    .DESCRIPTION
        sudo asks for the password on the terminal, with a prompt that says what it is for. Where nobody can answer
        (-Interactive false), sudo gets -n, so it fails at once when it would need a password, and never waits. "--"
        ends sudo's own options, so nothing after it is read as one. The script's path is one argument. The collector's
        own options follow it: --apple-log with the hours when Apple's log is wanted, and --no-network-test.
    .OUTPUTS
        An object with FilePath, ArgumentList and Sudo.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $ScriptPath,
        [Parameter(Mandatory)][bool] $Root,
        [Parameter(Mandatory)][bool] $Interactive,
        [switch] $SkipEndpointTest,
        [ValidateRange(0, 168)][int] $AppleLogHours = 0
    )
    $collector = @('/bin/bash', $ScriptPath) + @(if ($AppleLogHours -gt 0) { '--apple-log'; $AppleLogHours.ToString([cultureinfo]::InvariantCulture) }) + @(if ($SkipEndpointTest) { '--no-network-test' })
    if ($Root) { return [pscustomobject]@{ FilePath = $collector[0]; ArgumentList = [string[]]@($collector | Select-Object -Skip 1); Sudo = $false } }
    $arguments = @(if (-not $Interactive) { '-n' }) + @('-p', 'Password of %p, so the IntuneTroubleshooter collector can read this Mac as root: ', '--') + $collector
    [pscustomobject]@{ FilePath = '/usr/bin/sudo'; ArgumentList = [string[]]$arguments; Sudo = $true }
}

function Invoke-ITMacCollector {
    <#
    .SYNOPSIS
        Runs the collector for macOS as root and returns the ZIP it wrote. Kept separate so tests can replace it.
    .DESCRIPTION
        Each line the collector says is shown as a status line as it comes. The run counts only when the collector ended
        with exit code 0 and its ZIP was written by this run: a ZIP that is older than the start of the run is one of an
        earlier run, and is never taken for this one. Every other end is an error with the exit code and what the
        collector or sudo said.
    .OUTPUTS
        An object with ZipPath, Lines (what the collector said) and Sudo.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $ScriptPath,
        [Parameter(Mandatory)][bool] $Root,
        [Parameter(Mandatory)][bool] $Interactive,
        [Parameter(Mandatory)][datetime] $StartedUtc,
        [switch] $SkipEndpointTest,
        [ValidateRange(0, 168)][int] $AppleLogHours = 0,
        [string] $ZipPath = $script:ITMacCollectorZip
    )
    $command = Get-ITMacCollectorCommand -ScriptPath $ScriptPath -Root $Root -Interactive $Interactive -SkipEndpointTest:$SkipEndpointTest -AppleLogHours $AppleLogHours
    $run = Invoke-ITMacProcess -FilePath $command.FilePath -ArgumentList $command.ArgumentList -OnLine { param($line) if ($line.Trim()) { Write-ITStatus "  $(Format-ITFoundValue $line 300)" } }
    if ($run.ExitCode -ne 0) {
        $said = Format-ITFoundValue (($run.ErrorText -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' ') 400
        $hint = ''
        if ($run.ExitCode -eq 130) { $hint = ' It was stopped.' }
        elseif ($command.Sudo -and -not $Interactive) { $hint = ' This session cannot ask for a password: run the command in a terminal, or as root.' }
        throw "The collector for macOS ended with exit code $($run.ExitCode)$(if ($said) { ": $($said.TrimEnd('.'))." } else { ', and said nothing about why.' })$hint"
    }
    if (-not [System.IO.File]::Exists($ZipPath)) { throw "The collector for macOS ended without an error, but '$ZipPath' is not there, or this account may not see it (root and the Mac's administrators can)." }
    # The clocks are the same Mac's; two seconds cover a file system that keeps whole seconds.
    $written = [System.IO.File]::GetLastWriteTimeUtc($ZipPath)
    if ($written -lt $StartedUtc.AddSeconds(-2)) {
        throw "The collector for macOS ended without an error, but '$ZipPath' was written at $($written.ToString("yyyy-MM-dd HH:mm:ss'Z'", [cultureinfo]::InvariantCulture)), before this run started: it is the package of an earlier run, and is not used."
    }
    [pscustomobject]@{ ZipPath = $ZipPath; Lines = $run.Output; Sudo = $command.Sudo }
}

function Get-ITMacIntroductionDevice {
    <#
    .SYNOPSIS
        This Mac, for the introduction of a command that collects on it: its name, model, serial number and macOS
        version, as Get-ITIntroductionDevice gives them for Windows.
    .DESCRIPTION
        Read with macOS's own system_profiler and sw_vers, each with a short time limit: a person is waiting for the
        first line. A value that cannot be read says so. The collector reads the same again for the package.
    .OUTPUTS
        Label and text of each row, in order.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([ValidateRange(1, 600)][int] $TimeoutSeconds = 5)
    $model = $null
    $serial = $null
    try {
        $run = Invoke-ITMacProcess -FilePath '/usr/sbin/system_profiler' -ArgumentList @('SPHardwareDataType', '-json') -TimeoutSeconds $TimeoutSeconds
        if ($run.TimedOut) { throw "system_profiler did not answer within $TimeoutSeconds seconds" }
        if ($run.ExitCode -ne 0) { throw "system_profiler ended with exit code $($run.ExitCode)" }
        # Assigned first: Get-ITPropertyValue returns a list as one object.
        $list = Get-ITPropertyValue (ConvertFrom-ITJson -Text ($run.Output -join "`n")) 'SPHardwareDataType'
        $hardware = $list | Select-Object -First 1
        $parts = @(foreach ($name in 'machine_name', 'machine_model', 'chip_type') { "$(Get-ITPropertyValue $hardware $name)".Trim() }) | Where-Object { $_ }
        $model = $(if ($parts) { Format-ITFoundValue ($parts -join ', ') 200 } else { 'Not given by macOS' })
        $number = "$(Get-ITPropertyValue $hardware 'serial_number')".Trim()
        $serial = $(if ($number) { Format-ITFoundValue $number 100 } else { 'Not given by macOS' })
    }
    catch {
        $why = "Not read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)"
        if ($null -eq $model) { $model = $why }
        if ($null -eq $serial) { $serial = $why }
    }
    $system = $null
    try {
        $run = Invoke-ITMacProcess -FilePath '/usr/bin/sw_vers' -TimeoutSeconds $TimeoutSeconds
        if ($run.TimedOut) { throw "sw_vers did not answer within $TimeoutSeconds seconds" }
        if ($run.ExitCode -ne 0) { throw "sw_vers ended with exit code $($run.ExitCode)" }
        $values = @{}
        foreach ($line in $run.Output) { if ($line -match '^(\w+):\s*(.+)$') { $values[$Matches[1]] = $Matches[2].Trim() } }
        $system = $(if ($values['ProductVersion']) { Format-ITFoundValue "$($values['ProductName']) $($values['ProductVersion'])$(if ($values['BuildVersion']) { ", build $($values['BuildVersion'])" })".Trim() 200 } else { 'Not given by macOS' })
    }
    catch { $system = "Not read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)" }
    [ordered]@{
        Device = [Environment]::MachineName
        Model  = $model
        Serial = $serial
        macOS  = $system
    }
}

function Expand-ITMacPackage {
    <#
    .SYNOPSIS
        Unpacks the collector's ZIP into a new, empty folder of the run's private temporary folder, for -KeepFolder.
    .DESCRIPTION
        The ZIP is opened with the module's limits on entries and size (Open-ITZipArchive). An entry whose name is not
        safe (Test-ITArchiveEntryName) or would leave the folder is left out and counted, never written. Each file is
        created new, and the copy stops when an entry holds more data than it declares.
    .OUTPUTS
        An object with Files (how many were written) and Skipped (the names left out).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes only into the run''s private folder.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $ZipPath, [Parameter(Mandatory)][string] $Destination)
    $root = [System.IO.Path]::GetFullPath($Destination).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
    $inside = $root + [System.IO.Path]::DirectorySeparatorChar
    $skipped = New-Object 'System.Collections.Generic.List[string]'
    $files = 0
    $archive = Open-ITZipArchive -Path $ZipPath -MaxEntries $script:ITSettings.MaxArchiveEntries -MaxBytes $script:ITSettings.MaxArchiveBytes
    try {
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace('\', '/')
            $isFolder = $name.EndsWith('/')
            $relative = $name.Trim('/')
            if (-not $relative) { continue }
            $target = [System.IO.Path]::GetFullPath((Join-Path $root $relative.Replace('/', [System.IO.Path]::DirectorySeparatorChar)))
            if (-not (Test-ITArchiveEntryName -Name $relative) -or -not $target.StartsWith($inside, [System.StringComparison]::Ordinal)) { $skipped.Add((Format-ITFoundValue $name 200)); continue }
            if ($isFolder) { $null = [System.IO.Directory]::CreateDirectory($target); continue }
            $null = [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($target))
            $written = [long]0
            $source = $entry.Open()
            try {
                $output = New-Object System.IO.FileStream($target, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                try {
                    $buffer = New-Object byte[] 262144
                    while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        $written += $read
                        if ($written -gt $entry.Length) { throw "The entry '$(Format-ITFoundValue $name 200)' holds more data than it declares." }
                        $output.Write($buffer, 0, $read)
                    }
                }
                finally { $output.Dispose() }
            }
            finally { $source.Dispose() }
            $files++
        }
    }
    finally { $archive.Dispose() }
    [pscustomobject]@{ Files = $files; Skipped = $skipped.ToArray() }
}

function Invoke-ITMacLocalCollection {
    <#
    .SYNOPSIS
        What New-IntuneDiagnosticPackage does on a Mac: runs the collector for macOS as root, takes its ZIP, keeps the
        package when asked, summarises it, analyses it, writes the HTML report and opens it.
    .DESCRIPTION
        The same steps, parameters and result as on Windows, so nobody has to know another command for a Mac. What is
        different on a Mac, and said in the introduction and the status lines:

        The collecting is done by the module's shell script, as root. The command itself runs as the signed-in account
        and starts the script with sudo, which asks for the password on the terminal; a session that is root already
        (sudo pwsh, a script Intune runs) starts it directly. An account that is not an administrator of the Mac is
        refused before anything is asked or collected: it could not read the collector's ZIP.

        The collector always leaves its ZIP at /Library/Logs/IntuneTroubleshooter/MacDiagnostics.zip, where only root
        and the Mac's administrators can read it, and each run replaces it. The command copies it into its private
        temporary folder and works from the copy; -Zip, -KeepFolder and -OutputPath keep a package of the account's own,
        which only that account can read (mode 600, a folder 700). The report is written to
        ~/Library/Application Support/IntuneTroubleshooter/Reports, with the same protection.

        The parameters, the errors and the output go through -Cmdlet, the PSCmdlet of New-IntuneDiagnosticPackage, so an
        error names that command.
    .OUTPUTS
        IntuneTroubleshooter.DiagnosticSummary, with LocalCollection (the collector's record), Platform 'macOS' and
        ReportPath.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Asks ShouldProcess through the PSCmdlet of New-IntuneDiagnosticPackage.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Management.Automation.PSCmdlet] $Cmdlet,
        [Parameter(Mandatory)][bool] $ForPipeline,
        [Parameter(Mandatory)][bool] $Reports,
        [AllowNull()] $ChosenMode,
        [switch] $KeepFolder,
        [switch] $Zip,
        [string] $OutputPath,
        [switch] $SkipEndpointTest,
        [ValidateRange(0, 168)][int] $AppleLogHours = 0,
        [AllowNull()][AllowEmptyString()][string] $MacLapsAccount,
        [switch] $NoOpen,
        [switch] $NoVersionCheck,
        [switch] $NoRelaunch,
        [switch] $Redact
    )
    $fail = {
        param([string] $Message, [string] $Id, [System.Management.Automation.ErrorCategory] $Category)
        $exception = New-Object System.InvalidOperationException($Message)
        $Cmdlet.ThrowTerminatingError((New-Object System.Management.Automation.ErrorRecord($exception, $Id, $Category, $null)))
    }
    $whatIf = [bool]$WhatIfPreference

    # Checked before a password is asked for: what the run needs, and who runs it.
    if ($PSVersionTable.PSVersion -lt [version]'7.3') {
        & $fail "On a Mac, New-IntuneDiagnosticPackage needs PowerShell 7.3 or later: this is $($PSVersionTable.PSVersion), which cannot give a file to its owner only. Nothing was collected." 'PowerShellTooOld' NotInstalled
    }
    $scriptPath = Join-Path (Join-Path $script:ModuleRoot 'Collector') 'Start-IntuneTroubleshooterMacCollector.sh'
    if (-not [System.IO.File]::Exists($scriptPath)) {
        & $fail "The collector for macOS is not in the module ('$scriptPath'). Nothing was collected. Install the module again." 'MacCollectorNotFound' ObjectNotFound
    }
    $system = [Environment]::OSVersion.Version
    if ($system.Major -lt 15) { & $fail "This Mac has macOS $system. The collector supports macOS 15 or later. Nothing was collected." 'MacOSTooOld' NotInstalled }
    try { $account = Get-ITMacAccountContext }
    catch { & $fail "The account of this session could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) Nothing was collected." 'AccountNotRead' ReadError }
    if ($account.Account -eq 'StandardUser') {
        & $fail 'This account is not an administrator of this Mac. The collector reads logs and profiles that only root can read, and only root and the Mac''s administrators can read its ZIP. Run the command from an administrator''s account. Nothing was collected.' 'NotAdministrator' PermissionDenied
    }
    $interactive = Test-ITInteractiveHost
    $asRoot = $(if ($account.Elevated) { 'as root' } elseif ($interactive) { 'as root: sudo asks for your password' } else { 'as root, with sudo, which must not need a password here' })

    # A folder to keep the package in means the package is wanted: -OutputPath alone keeps a ZIP, as on Windows.
    $outputGiven = [bool]$OutputPath
    if ($outputGiven -and -not $KeepFolder -and -not $Zip) {
        $Zip = [switch]$true
        Write-Verbose '-OutputPath was given without -KeepFolder or -Zip, so the package is kept as a ZIP.'
    }
    $keep = $KeepFolder -or $Zip
    $outputFolder = $null
    if ($keep) {
        $target = $(if ($outputGiven) { $OutputPath } else { Join-Path (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'IntuneTroubleshooter') 'Packages' })
        if (-not $whatIf) {
            try { $outputFolder = Resolve-ITOutputFolder -Path $target -Create:(-not $outputGiven) }
            catch { & $fail "The output folder cannot be used: $($_.Exception.Message)" 'OutputPathRefused' PermissionDenied }
        }
        else { $outputFolder = $target }
    }
    $reportFolder = $null
    $opening = $null
    if ($Reports) {
        $reportFolder = Get-ITReportFolder
        if (-not $whatIf) {
            try { $reportFolder = Resolve-ITOutputFolder -Path $reportFolder -Create }
            catch { & $fail "The folder for the report cannot be used: $($_.Exception.Message) Nothing was collected. -NoReport collects without a report." 'ReportFolderRefused' PermissionDenied }
        }
        $opening = Test-ITReportOpening -NoOpen:$NoOpen
    }
    $keptAs = $(if ($KeepFolder -and $Zip) { 'a folder and a ZIP' } elseif ($KeepFolder) { 'a folder' } else { 'a ZIP' })

    $what = "Run the module's collector for macOS on this Mac $asRoot (it reads the device, its enrollment, profiles, FileVault, administrators, apps and the logs of Intune, and changes nothing)" +
        $(if ($AppleLogHours -gt 0) { ", also collect $AppleLogHours hour(s) of Apple's log for device management and single sign-on" } else { '' }) +
        $(if (-not $SkipEndpointTest) { ', test the Microsoft and Apple endpoints' } else { '' }) +
        ", let it write '$script:ITMacCollectorZip' in place of the one from an earlier run" +
        $(if ($keep) { ", keep the package in '$outputFolder' as $keptAs" } else { ', keep no package of your own' }) +
        $(if ($Reports) { ", analyse it (mode $($ChosenMode.Text)) and write the $(if ($Redact) { 'redacted ' })report to '$reportFolder'" } else { '' })
    if (-not $whatIf -and -not $ForPipeline -and (Test-ITIntroduction)) {
        $rows = [ordered]@{ Collects = "With the module's collector for macOS, $asRoot.$(if ($AppleLogHours -gt 0) { " With $AppleLogHours hour(s) of Apple's log for device management and single sign-on (-AppleLogHours)." })" }
        $rows['Package'] = "The collector leaves its ZIP at $script:ITMacCollectorZip, for root and this Mac's administrators only; each run replaces it. " +
            $(if ($keep) { "A package of your own is kept in $outputFolder as $keptAs." } else { 'No package of your own is kept (-Zip keeps one).' })
        if ($Reports) {
            $rows['Mode'] = $ChosenMode.Text
            $rows['Report'] = "A new $(if ($Redact) { 'redacted ' })file in $reportFolder$(if ($opening.Open) { ' (opens when it is finished; -NoOpen leaves it closed)' })"
        }
        else { $rows['Report'] = 'None (-NoReport).' }
        $traffic = @()
        if (-not $SkipEndpointTest) { $traffic += 'Tests the Microsoft and Apple endpoints Intune needs on a Mac (-SkipEndpointTest turns it off)' }
        if ($Reports -and -not $NoVersionCheck) { $traffic += 'the PowerShell Gallery is asked for a newer module version (-NoVersionCheck turns it off)' }
        $rows['Online'] = $(if ($traffic.Count) { "$($traffic -join '; ')." } else { 'Nothing: no connection is made.' })
        $about = @('Collects on this Mac what a report about it needs: the device, its enrollment and installed profiles, Platform SSO, FileVault, local administrators, apps, and the logs of the Microsoft Intune agent and Company Portal. It only reads.')
        if ($Reports) { $about += 'Then it analyses them and writes one HTML report: what went wrong, where it stopped, how sure that is, and what to do next.' }
        $about += "It works in numbered phases, each marked '==', and says what it finds as it goes."
        $about += 'Nothing that is collected leaves this Mac, and no AI is used.'
        Write-ITIntroduction -What $about -Row $rows -Mode $(if ($Reports) { $ChosenMode.Names } else { @() }) -Collects -Platform 'macOS' -NoRelaunch:$NoRelaunch
    }
    if (-not $Cmdlet.ShouldProcess([Environment]::MachineName, $what)) { return }
    if ($Redact -and $Reports) { Write-Warning "-Redact covers the report only. The collector's ZIP at $script:ITMacCollectorZip$(if ($keep) { " and the package kept in '$outputFolder'" }) $(if ($keep) { 'are' } else { 'is' }) not redacted: do not share $(if ($keep) { 'them' } else { 'it' }) in place of the report." }

    $started = [datetime]::UtcNow
    $computer = [regex]::Replace([Environment]::MachineName, '[^A-Za-z0-9-]', '')
    $name = 'MacDiagLogs-{0}-{1}' -f $computer, $started.ToString("yyyyMMdd'T'HHmmss'Z'", [cultureinfo]::InvariantCulture)
    $temp = New-ITTempFolder -Root $script:ITSettings.TempRoot
    $summary = $null
    $report = $null
    $runClock = [Diagnostics.Stopwatch]::StartNew()
    $collectionMs = $null
    try {
        Write-ITStatus "Collection 1 of 4: running the collector for macOS $asRoot." -Kind Phase
        try { $collected = Invoke-ITMacCollector -ScriptPath $scriptPath -Root $account.Elevated -Interactive $interactive -StartedUtc $started -SkipEndpointTest:$SkipEndpointTest -AppleLogHours $AppleLogHours }
        catch { & $fail "$(Format-ITFoundValue $_.Exception.GetBaseException().Message 900) Nothing was analysed." 'MacCollectorFailed' InvalidResult }

        # The run works from a copy of its own: the collector's ZIP belongs to root, and a later run replaces it.
        Write-ITStatus 'Collection 2 of 4: taking a copy of the collector''s ZIP into the private temporary folder.' -Kind Phase
        $staged = Join-Path $temp.Path "$name.zip"
        try {
            [System.IO.File]::Copy($collected.ZipPath, $staged, $false)
            Write-ITStatus "  $(Format-ITMegabyte ([System.IO.FileInfo]$staged).Length) copied."
        }
        catch { & $fail "The collector's ZIP '$($collected.ZipPath)' could not be copied by this account (root and the Mac's administrators can read it): $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) Nothing was analysed." 'MacPackageNotReadable' ReadError }

        $kept = New-Object 'System.Collections.Generic.List[string]'
        if (-not $keep) { Write-ITStatus 'Collection 3 of 4: no package of your own is kept (give -Zip, -KeepFolder or -OutputPath to keep one).' -Kind Phase }
        if ($KeepFolder) {
            Write-ITStatus "Collection 3 of 4: keeping the package as a folder in '$outputFolder'." -Kind Phase
            try {
                $unpacked = Join-Path $temp.Path 'p'
                $null = [System.IO.Directory]::CreateDirectory($unpacked)
                $expanded = Expand-ITMacPackage -ZipPath $staged -Destination $unpacked
                if ($expanded.Skipped.Count) { Write-Warning "$($expanded.Skipped.Count) entry(ies) of the ZIP have a name that is not safe to write, and are not in the kept folder: $(($expanded.Skipped | Select-Object -First 5) -join ', ')$(if ($expanded.Skipped.Count -gt 5) { ', ...' })" }
                $kept.Add((Save-ITLocalPackage -Source $unpacked -OutputFolder $outputFolder -Name $name))
                Write-ITStatus "  Kept '$($kept[$kept.Count - 1])'." -Kind Success
            }
            catch { $Cmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord((New-Object System.IO.IOException("The package folder could not be kept: $($_.Exception.GetBaseException().Message)", $_.Exception)), 'KeepFolderFailed', 'WriteError', $outputFolder))) }
        }
        if ($Zip) {
            Write-ITStatus "Collection 3 of 4: keeping the package as a ZIP in '$outputFolder'." -Kind Phase
            try {
                $kept.Add((Save-ITLocalFile -Source $staged -OutputFolder $outputFolder -Name "$name.zip" -What 'ZIP'))
                Write-ITStatus "  Kept '$($kept[$kept.Count - 1])'." -Kind Success
            }
            catch { $Cmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord((New-Object System.IO.IOException("The package ZIP could not be kept: $($_.Exception.GetBaseException().Message)", $_.Exception)), 'ZipFailed', 'WriteError', $outputFolder))) }
        }
        $read = $(if ($kept.Count) { $kept[0] } else { $staged })
        Write-ITStatus 'Collection 4 of 4: reading the package to make its summary.' -Kind Phase
        $summary = Get-IntuneDiagnosticSummary -Path $read
        Write-ITStatus "Collection finished in $(Format-ITStatusSeconds $runClock.ElapsedMilliseconds)." -Kind Success
        $collectionMs = $runClock.ElapsedMilliseconds
        if ($summary -and -not $kept.Count) {
            # Read from the private copy, which is removed below. The package itself is where the collector left it.
            $summary.Path = $collected.ZipPath
            $summary.CollectedAtUtc = [datetime]::SpecifyKind($started.AddTicks(-($started.Ticks % [timespan]::TicksPerSecond)), [System.DateTimeKind]::Utc)
        }
        if ($Reports) {
            Write-ITStatus "Analysing what was collected, for the report (mode $($ChosenMode.Text))." -Kind Phase
            $report = New-ITLocalReport -PackagePath $read -TempPath $temp.Path -Folder $reportFolder -Name (Get-ITReportFileName -Computer $computer -StartedUtc $started -Mode $ChosenMode.Names -Redact:$Redact) -Mode $ChosenMode.Names -MacLapsAccount $MacLapsAccount -NoVersionCheck:$NoVersionCheck -NoRelaunch:$NoRelaunch -Redact:$Redact
            if ($report.Path) { Write-ITStatus "The report is kept as '$($report.Path)'." -Kind Success }
            else { Write-ITStatus 'No report was written (see the error).' -Kind Failure }
        }
        elseif ($ForPipeline) { Write-ITStatus 'The package goes to Invoke-IntuneTroubleshooter, which makes the analysis.' }
    }
    finally { Remove-ITTempFolder -TempFolder $temp }

    if ($summary) { $summary | Add-Member -NotePropertyName 'ReportPath' -NotePropertyValue $(if ($null -ne $report -and $report.Path) { $report.Path } else { $null }) }
    $summary
    if ($null -ne $report -and $report.Path) {
        if ($opening.Open) { Open-ITReport -Path $report.Path -Private }
        elseif ($opening.Reason) { Write-ITStatus "The report is not opened: $($opening.Reason)." -Kind Warning }
    }
    if ($null -ne $collectionMs) {
        $parts = @("collection $(Format-ITStatusDuration $collectionMs)")
        if ($null -ne $report) { $parts += "analysis and report $(Format-ITStatusDuration ($runClock.ElapsedMilliseconds - $collectionMs))" }
        Write-ITStatus "Finished in $(Format-ITStatusDuration $runClock.ElapsedMilliseconds): $($parts -join ', ')." -Kind Summary
    }
    # After the summary and the report, so neither is lost with -ErrorAction Stop.
    if ($null -ne $report) { foreach ($problem in $report.Problems) { $Cmdlet.WriteError($problem) } }
}
