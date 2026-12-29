function Test-ITWindowsHost {
    <#
    .SYNOPSIS
        Whether this PowerShell runs on Windows. Windows PowerShell 5.1 always does; PowerShell 7 says so in $IsWindows,
        which 5.1 does not have.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $PSVersionTable.PSEdition -ne 'Core' -or $IsWindows
}

function Test-ITReportOpening {
    <#
    .SYNOPSIS
        Whether the HTML report is to be opened when it is written, and if not, why.
    .DESCRIPTION
        Not with -NoOpen; not in the PowerShell 7 process of a relaunch, or when another command of the module runs this
        one as a step ($script:ITStepOfCommand), because the caller opens the report; not where nobody can see it (Test-ITInteractiveHost: a service, a scheduled task, -NonInteractive); and
        not as SYSTEM, which must not run a browser. On a Mac or on Linux, where a package is only read, the same holds
        for root (sudo). When the account cannot be read, the reason is written to the verbose stream and the report is
        opened: the browser then runs as whoever runs the command.
    .OUTPUTS
        An object with Open and Reason (empty when it is to be opened, or when there is nothing to say).
    #>
    [CmdletBinding()]
    param([switch] $NoOpen)
    $answer = { param([bool] $Open, [string] $Reason) [pscustomobject]@{ Open = $Open; Reason = $Reason } }
    if ($env:INTUNETROUBLESHOOTER_RELAUNCHED -eq '1' -or $script:ITStepOfCommand) { return (& $answer $false '') }
    if ($NoOpen) { return (& $answer $false '-NoOpen was given') }
    if (-not (Test-ITInteractiveHost)) { return (& $answer $false 'this session is not interactive') }
    if (-not (Test-ITWindowsHost)) {
        # No Windows account here (WindowsIdentity is not supported): root is the account that must not run a browser.
        if ([Environment]::UserName -ceq 'root') { return (& $answer $false 'this session runs as root') }
        return (& $answer $true '')
    }
    $identity = $null
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($identity.IsSystem) { return (& $answer $false 'this session runs as SYSTEM') }
    }
    catch { Write-Verbose "The account of this session could not be read, so the report is opened as it: $($_.Exception.GetBaseException().Message)" }
    finally { if ($null -ne $identity) { $identity.Dispose() } }
    & $answer $true ''
}

function Get-ITFileStamp {
    <#
    .SYNOPSIS
        When a file was last written (UTC), to tell whether a run wrote it; 1 January 1601 for a file that is not there.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([Parameter(Mandatory)][string] $Path)
    [System.IO.File]::GetLastWriteTimeUtc($Path)
}

function Start-ITReportViewer {
    <#
    .SYNOPSIS
        Opens a file with the program the system has for it: on Windows through Explorer, on a Mac with /usr/bin/open,
        on Linux with xdg-open. Kept separate so tests can replace it.
    .DESCRIPTION
        On a Mac and on Linux the path is one argument, never part of a command line, and the tool's exit code is read:
        other than 0 within ten seconds means that the file was not opened, and that is an error with the code (the
        caller turns it into a warning). A tool that is not there is an error as well.

        On Windows:
        Collecting a package needs an elevated session, and a program started from one is elevated too. The report holds
        text from the package, so its browser must not be. explorer.exe hands the file to the desktop's own Explorer,
        which is not elevated: from a session with a high integrity level, the file was opened at medium
        (21 December 2026, Windows 11 26300). The path is one quoted argument; a Windows path cannot hold a quote.
        Explorer's exit code says nothing (it is 1 also when the file opened), so it is not read.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Opens the report the person asked for; -NoOpen turns it off.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    if (-not (Test-ITWindowsHost)) {
        $tool = $(if ($IsMacOS) { '/usr/bin/open' } else { 'xdg-open' })
        $startInfo.FileName = $tool
        $startInfo.ArgumentList.Add($Path)
        $startInfo.UseShellExecute = $false
        $opener = [System.Diagnostics.Process]::Start($startInfo)
        if ($null -eq $opener) { throw "$tool did not start." }
        try { if ($opener.WaitForExit(10000) -and $opener.ExitCode -ne 0) { throw "$tool ended with exit code $($opener.ExitCode)." } }
        finally { $opener.Dispose() }
        return
    }
    $startInfo.FileName = Join-Path -Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) -ChildPath 'explorer.exe'
    $startInfo.Arguments = '"{0}"' -f $Path
    $startInfo.UseShellExecute = $false
    $process = [System.Diagnostics.Process]::Start($startInfo)
    if ($null -ne $process) { $process.Dispose() }
}

function Get-ITDesktopAccount {
    <#
    .SYNOPSIS
        The SIDs of the accounts whose Explorer runs in this session: who the desktop belongs to. Empty when none runs.
        Kept separate so tests can replace it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $process = [System.Diagnostics.Process]::GetCurrentProcess()
    try { $sessionId = $process.SessionId } finally { $process.Dispose() }
    foreach ($explorer in Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe' AND SessionId = $sessionId" -OperationTimeoutSec 10 -ErrorAction Stop) {
        $owner = Invoke-CimMethod -InputObject $explorer -MethodName GetOwnerSid -OperationTimeoutSec 10 -ErrorAction Stop
        if ($owner.Sid) { [string]$owner.Sid }
    }
}

function Test-ITOtherDesktop {
    <#
    .SYNOPSIS
        Whether the desktop belongs to another account than the one running this command, as when a standard user's
        session was elevated with an administrator's account.
    .DESCRIPTION
        The browser runs as the desktop's account. When that cannot be told, the answer is no: the report is then
        opened, and the browser says so if it cannot read it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    # Only Windows has a desktop of another account to tell apart here (Explorer's owner, a Windows identity).
    if (-not (Test-ITWindowsHost)) { return $false }
    try { $accounts = @(Get-ITDesktopAccount) }
    catch { Write-Verbose "Whose desktop this is could not be read: $($_.Exception.GetBaseException().Message)"; return $false }
    if ($accounts.Count -eq 0) { return $false }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try { $accounts -notcontains $identity.User.Value } finally { $identity.Dispose() }
}

function Open-ITReport {
    <#
    .SYNOPSIS
        Opens the HTML report a run wrote, and says so. A report that cannot be opened is a warning: it is written, and
        the result was returned.
    .PARAMETER Private
        Only the account of the run, SYSTEM and Administrators can read the report, so it is not opened on the desktop of
        another account, whose browser could not read it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path, [switch] $Private)
    if ($Private -and (Test-ITOtherDesktop)) {
        Write-ITStatus "The report is not opened: this desktop belongs to another account, which may not read it. Open '$Path' as the account that ran this command." -Kind Warning
        return
    }
    Write-ITStatus "Opening the report '$Path' (-NoOpen leaves it closed)."
    try { Start-ITReportViewer -Path $Path }
    catch { Write-Warning "The report is written, but it could not be opened: $($_.Exception.GetBaseException().Message) Open '$Path' yourself." }
}
