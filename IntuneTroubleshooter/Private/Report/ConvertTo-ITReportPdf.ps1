function Get-ITBrowserCandidate {
    <#
    .SYNOPSIS
        The places a browser's program may be, in order: the App Paths registry key of the computer (64-bit, then
        32-bit view) and of the user, then -Folders. A registry key that cannot be read is listed in Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $File, [string[]] $Folders = @())
    $candidates = [System.Collections.Generic.List[string]]::new()
    $problems = [System.Collections.Generic.List[string]]::new()
    $keyName = "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$File"
    foreach ($place in @(
            @{ Hive = [Microsoft.Win32.RegistryHive]::LocalMachine; View = [Microsoft.Win32.RegistryView]::Registry64 },
            @{ Hive = [Microsoft.Win32.RegistryHive]::LocalMachine; View = [Microsoft.Win32.RegistryView]::Registry32 },
            @{ Hive = [Microsoft.Win32.RegistryHive]::CurrentUser; View = [Microsoft.Win32.RegistryView]::Default })) {
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($place.Hive, $place.View)
            try {
                $key = $base.OpenSubKey($keyName)
                if ($null -ne $key) {
                    try {
                        $value = [string]$key.GetValue('')
                        if ($value) { $candidates.Add([Environment]::ExpandEnvironmentVariables($value.Trim().Trim('"'))) }
                    }
                    finally { $key.Dispose() }
                }
            }
            finally { $base.Dispose() }
        }
        catch { $problems.Add("$($place.Hive)\$keyName ($($place.View)) could not be read: $($_.Exception.GetBaseException().Message)") }
    }
    foreach ($folder in $Folders) { if ($folder) { $candidates.Add((Join-Path $folder $File)) } }
    [pscustomobject]@{ Candidates = $candidates.ToArray(); Problems = $problems.ToArray() }
}

function Find-ITReportBrowser {
    <#
    .SYNOPSIS
        Finds Microsoft Edge, or else Google Chrome, to print the PDF report with.
    .DESCRIPTION
        Looks where Get-ITBrowserCandidate says: the App Paths registry key, then the usual install folders (Program
        Files, Program Files (x86), and for Chrome the user's local application data). A file is used only when it is
        a full path to msedge.exe or chrome.exe with a valid Authenticode signature from Microsoft Corporation (Edge)
        or Google LLC (Chrome); a browser is never taken from PATH. A registry key that cannot be read, or a file that
        is refused, is listed in Problems with the reason, so an error can say why no browser was used.
    .OUTPUTS
        An object with Name and Path (both empty when none was found), and Problems.
    #>
    [CmdletBinding()]
    param()
    $problems = [System.Collections.Generic.List[string]]::new()
    $programFiles = [Environment]::GetEnvironmentVariable('ProgramFiles')
    $programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    $localAppData = [Environment]::GetEnvironmentVariable('LOCALAPPDATA')
    $browsers = @(
        [pscustomobject]@{ Name = 'Microsoft Edge'; File = 'msedge.exe'; Signer = 'Microsoft Corporation'; Folders = [string[]]@(
                $(if ($programFilesX86) { Join-Path $programFilesX86 'Microsoft\Edge\Application' }),
                $(if ($programFiles) { Join-Path $programFiles 'Microsoft\Edge\Application' })) }
        [pscustomobject]@{ Name = 'Google Chrome'; File = 'chrome.exe'; Signer = 'Google LLC'; Folders = [string[]]@(
                $(if ($programFiles) { Join-Path $programFiles 'Google\Chrome\Application' }),
                $(if ($programFilesX86) { Join-Path $programFilesX86 'Google\Chrome\Application' }),
                $(if ($localAppData) { Join-Path $localAppData 'Google\Chrome\Application' })) }
    )
    foreach ($browser in $browsers) {
        $found = Get-ITBrowserCandidate -File $browser.File -Folders $browser.Folders
        foreach ($problem in $found.Problems) { $problems.Add($problem) }
        $seen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
        foreach ($candidate in $found.Candidates) {
            if (-not $candidate -or -not $seen.Add($candidate)) { continue }
            if (-not [System.IO.Path]::IsPathRooted($candidate) -or -not [string]::Equals([System.IO.Path]::GetFileName($candidate), $browser.File, [StringComparison]::OrdinalIgnoreCase)) {
                $problems.Add("'$(Format-ITFoundValue $candidate 200)' is not used: it is not a full path to $($browser.File).")
                continue
            }
            if (-not [System.IO.File]::Exists($candidate)) { continue }
            try {
                $signature = Get-AuthenticodeSignature -LiteralPath $candidate -ErrorAction Stop
                if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or $null -eq $signature.SignerCertificate) {
                    $problems.Add("'$candidate' is not used: its signature status is $($signature.Status).")
                    continue
                }
                if ($signature.SignerCertificate.Subject -notmatch "(^|,\s*)O=$([regex]::Escape($browser.Signer))(\s*,|$)") {
                    $problems.Add("'$candidate' is not used: it is not signed by $($browser.Signer) (signed by '$(Format-ITFoundValue $signature.SignerCertificate.Subject 200)').")
                    continue
                }
            }
            catch {
                $problems.Add("The signature of '$candidate' could not be checked: $($_.Exception.GetBaseException().Message)")
                continue
            }
            return [pscustomobject]@{ Name = $browser.Name; Path = $candidate; Problems = $problems.ToArray() }
        }
    }
    [pscustomobject]@{ Name = $null; Path = $null; Problems = $problems.ToArray() }
}
function ConvertTo-ITFileUri {
    <#
    .SYNOPSIS
        A file:// address for a full local or UNC path, with every character that is not plainly safe escaped (#, %,
        spaces, letters outside ASCII), so the browser opens exactly that file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\', [StringComparison]::Ordinal)) {
        $parts = $full.Substring(2).Split('\')
        return 'file://' + $parts[0] + '/' + (($parts | Select-Object -Skip 1 | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/')
    }
    $parts = $full.Split('\')
    'file:///' + $parts[0] + '/' + (($parts | Select-Object -Skip 1 | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/')
}

function Get-ITReportBrowserProcess {
    <#
    .SYNOPSIS
        Lists the running processes of one browser image whose command line names this run's private profile folder:
        the browser the started program handed the print to, and its helper processes. Nothing else uses that folder.
        Throws when the process list cannot be read; the caller records why. Tests replace this function.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $ProfileFolder,
        [Parameter(Mandatory)][string] $ImageName
    )
    # WQL strings escape a backslash and a quote with a backslash.
    $name = $ImageName -replace '\\', '\\' -replace "'", "\'"
    @(Get-CimInstance -ClassName Win32_Process -Filter "Name = '$name'" -ErrorAction Stop | Where-Object {
            $_.CommandLine -and $_.CommandLine.IndexOf($ProfileFolder, [StringComparison]::OrdinalIgnoreCase) -ge 0
        })
}

function Start-ITReportBrowser {
    <#
    .SYNOPSIS
        Runs the browser that prints the PDF, without a window, and waits for it within a time limit; on time-out it
        ends the browser and every process it started (Stop-ITLocalProcessTree). Tests replace this function.
    .DESCRIPTION
        Edge's msedge.exe can hand the work to a new browser process and end at once with exit code 0: on Windows 11
        with Edge in December 2026 it ended after 39 ms and the PDF was written about a second later. So, with
        -ProfileFolder, the wait goes on until no process that uses this run's private profile folder is left, within the
        same time limit; after a time-out those processes are ended too. When the process list cannot be read, the wait
        is for -OutputFile to appear and stop growing instead, and WaitProblem says why.
    .OUTPUTS
        An object with ExitCode (empty after a time-out), TimedOut, StopProblems (why processes could not be ended) and
        WaitProblem (why the wait used the file instead of the process list).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Starts only the signed browser that prints the report, and ends only what it started.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $FilePath,
        [Parameter(Mandatory)][string] $ArgumentList,
        [Parameter(Mandatory)][string] $WorkingDirectory,
        [Parameter(Mandatory)][int] $TimeoutSeconds,
        [string] $ProfileFolder,
        [string] $OutputFile
    )
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = $ArgumentList
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.WorkingDirectory = $WorkingDirectory
    $process = [System.Diagnostics.Process]::Start($startInfo)
    $exitCode = $null
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $stopped = Stop-ITLocalProcessTree -Process $process
            return [pscustomobject]@{ ExitCode = $null; TimedOut = $true; StopProblems = $stopped; WaitProblem = $null }
        }
        # The overload with a time limit can return before redirected output ends; this one waits for it.
        $process.WaitForExit()
        $exitCode = $process.ExitCode
    }
    finally { $process.Dispose() }
    if (-not $ProfileFolder) { return [pscustomobject]@{ ExitCode = $exitCode; TimedOut = $false; StopProblems = $null; WaitProblem = $null } }

    $image = [System.IO.Path]::GetFileName($FilePath)
    $waitProblem = $null
    $lastLength = -1
    while ($true) {
        if ($null -eq $waitProblem) {
            $left = $null
            try { $left = @(Get-ITReportBrowserProcess -ProfileFolder $ProfileFolder -ImageName $image) }
            catch { $waitProblem = "the browser's processes could not be listed, so the wait was for the PDF file instead: $($_.Exception.Message)" }
            if ($null -ne $left -and $left.Count -eq 0) { return [pscustomobject]@{ ExitCode = $exitCode; TimedOut = $false; StopProblems = $null; WaitProblem = $null } }
        }
        if ($null -ne $waitProblem) {
            # Done when the file is there and has not grown since the last look.
            $length = $(if ($OutputFile -and [System.IO.File]::Exists($OutputFile)) { (New-Object System.IO.FileInfo($OutputFile)).Length } else { -1 })
            if ($length -gt 0 -and $length -eq $lastLength) { return [pscustomobject]@{ ExitCode = $exitCode; TimedOut = $false; StopProblems = $null; WaitProblem = $waitProblem } }
            $lastLength = $length
        }
        if ([DateTime]::UtcNow -ge $deadline) { break }
        Start-Sleep -Milliseconds $(if ($null -ne $waitProblem) { 500 } else { 200 })
    }

    # Time is up: end every process that still uses the private profile folder.
    $problems = New-Object 'System.Collections.Generic.List[string]'
    if ($null -ne $waitProblem) { $problems.Add($waitProblem + '; they could not be ended') }
    else {
        try {
            foreach ($stale in @(Get-ITReportBrowserProcess -ProfileFolder $ProfileFolder -ImageName $image)) {
                $id = [int]$stale.ProcessId
                if ($null -eq (Get-Process -Id $id -ErrorAction SilentlyContinue)) { continue }
                try { Stop-Process -Id $id -Force -ErrorAction Stop }
                catch { if ($null -ne (Get-Process -Id $id -ErrorAction SilentlyContinue)) { $problems.Add("process $id could not be ended: $($_.Exception.Message)") } }
            }
        }
        catch { $problems.Add("the browser's processes could not be listed, so they could not be ended: $($_.Exception.Message)") }
    }
    [pscustomobject]@{ ExitCode = $null; TimedOut = $true; StopProblems = $(if ($problems.Count) { $problems -join '; ' }); WaitProblem = $waitProblem }
}

function ConvertTo-ITReportPdf {
    <#
    .SYNOPSIS
        Prints the HTML report to PDF with headless Microsoft Edge, or Google Chrome when Edge is not installed
        (ADR-0012).
    .DESCRIPTION
        The browser runs headless with a new, empty profile in a private temporary folder (deleted afterwards), no
        header or footer on the pages, and the switches that stop background networking, sync, extensions, component
        updates, crash reports, the first-run pages, Edge's sign-in with the Windows account and its app protection
        check. The report itself loads nothing; for whatever the browser still tries on its own, every name lookup
        fails (--host-resolver-rules), every proxied request goes to a closed local port, and QUIC is off.
        --virtual-time-budget lets the page's timers run before the print, and --run-all-compositor-stages-before-draw
        its animation frames; the page's beforeprint handlers run. Its print stylesheet decides what is printed.

        The browser has -TimeoutSeconds (120 by default) to finish; then it and every process it started are ended.
        The PDF is written in the temporary folder, checked (not empty, starts with %PDF-), and only then copied to
        -PdfPath, so a failed print never replaces an existing file. An existing file is replaced only with -Force.
        No browser: an error that says so and why each candidate was refused; the HTML report stays.
    .OUTPUTS
        System.IO.FileInfo of the PDF.
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory)][string] $HtmlPath,
        [Parameter(Mandatory)][string] $PdfPath,
        [switch] $Force,
        [int] $TimeoutSeconds = 120
    )
    if (-not $Force -and [System.IO.File]::Exists($PdfPath)) { throw (New-ITReportException -Message "'$PdfPath' exists. Use -Force to replace it." -ErrorId 'PdfFileExists' -Category ResourceExists -Target $PdfPath) }
    $folder = [System.IO.Path]::GetDirectoryName($PdfPath)
    if ($folder -and -not [System.IO.Directory]::Exists($folder)) { throw (New-ITReportException -Message "The folder of '$PdfPath' does not exist." -ErrorId 'PdfNotWritten' -Category ObjectNotFound -Target $PdfPath) }
    $browser = Find-ITReportBrowser
    if (-not $browser.Path) {
        $why = $(if ($browser.Problems.Count) { " $($browser.Problems -join ' ')" } else { '' })
        throw (New-ITReportException -Message "The PDF was not made: neither Microsoft Edge nor Google Chrome was found to print it (the HTML report was still written).$why" -ErrorId 'PdfBrowserNotFound' -Category ObjectNotFound -Target $PdfPath)
    }
    foreach ($problem in $browser.Problems) { Write-Warning "While looking for a browser to print the PDF: $problem" }
    $temp = New-ITTempFolder -Root $script:ITSettings['TempRoot']
    try {
        $profileFolder = Join-Path $temp.Path 'profile'
        $null = [System.IO.Directory]::CreateDirectory($profileFolder)
        $printed = Join-Path $temp.Path 'report.pdf'
        $switches = @(
            '--headless'
            '--disable-gpu'
            '--no-first-run'
            '--no-default-browser-check'
            '--disable-extensions'
            '--disable-component-extensions-with-background-pages'
            '--disable-background-networking'
            '--disable-sync'
            '--disable-default-apps'
            '--disable-component-update'
            '--disable-domain-reliability'
            '--disable-client-side-phishing-detection'
            '--disable-breakpad'
            '--no-pings'
            '--mute-audio'
            '--hide-scrollbars'
            # Edge signs a new profile in with the Windows work account (msImplicitSignin) and then calls Microsoft
            # Graph and Office services, and checks for app protection (msDesktopMam): both are turned off.
            '--disable-features=Translate,MediaRouter,OptimizationHints,NetworkTimeServiceQuerying,msSmartScreenProtection,msEdgeTranslate,msImplicitSignin,msDesktopMam'
            # Whatever still asks for the network gets no name lookup and no proxy: the page needs neither.
            '--disable-quic'
            '--proxy-server="http://127.0.0.1:9"'
            '--host-resolver-rules="MAP * ~NOTFOUND"'
            '--no-pdf-header-footer'
            '--print-to-pdf-no-header'
            # Without these two, work the page started with setTimeout was not printed, and work started with
            # requestAnimationFrame was printed in about half the runs (Edge 159, 19 December 2026).
            '--virtual-time-budget=10000'
            '--run-all-compositor-stages-before-draw'
            "--user-data-dir=""$profileFolder"""
            "--print-to-pdf=""$printed"""
            """$(ConvertTo-ITFileUri -Path $HtmlPath)"""
        )
        Write-Verbose "Printing '$HtmlPath' to PDF with $($browser.Name) ('$($browser.Path)')."
        $run = $null
        try { $run = Start-ITReportBrowser -FilePath $browser.Path -ArgumentList ($switches -join ' ') -WorkingDirectory $temp.Path -TimeoutSeconds $TimeoutSeconds -ProfileFolder $profileFolder -OutputFile $printed }
        catch { throw (New-ITReportException -Message "The PDF was not made: $($browser.Name) ('$($browser.Path)') could not be started: $($_.Exception.GetBaseException().Message)" -ErrorId 'PdfNotWritten' -Category WriteError -Target $PdfPath) }
        if ($run.PSObject.Properties['WaitProblem'] -and $run.WaitProblem) { Write-Warning "While waiting for $($browser.Name) to print the PDF: $($run.WaitProblem)" }
        if ($run.TimedOut) {
            $stop = $(if ($run.StopProblems) { " Some of its processes may still be running: $($run.StopProblems)" } else { '' })
            throw (New-ITReportException -Message "The PDF was not made: $($browser.Name) did not finish printing within $TimeoutSeconds seconds and was stopped.$stop" -ErrorId 'PdfTimedOut' -Category OperationTimeout -Target $PdfPath)
        }
        $file = $(if ([System.IO.File]::Exists($printed)) { New-Object System.IO.FileInfo($printed) })
        if ($null -eq $file) { throw (New-ITReportException -Message "The PDF was not made: $($browser.Name) ended (exit code $($run.ExitCode)) without writing it." -ErrorId 'PdfNotWritten' -Category WriteError -Target $PdfPath) }
        if ($file.Length -lt 5) { throw (New-ITReportException -Message "The PDF was not made: $($browser.Name) wrote a file of $($file.Length) bytes (exit code $($run.ExitCode))." -ErrorId 'PdfNotValid' -Category InvalidData -Target $PdfPath) }
        $head = New-Object byte[] 5
        $stream = [System.IO.File]::OpenRead($printed)
        try { $null = $stream.Read($head, 0, 5) } finally { $stream.Dispose() }
        $start = [System.Text.Encoding]::ASCII.GetString($head)
        if ($start -ne '%PDF-') {
            $shown = -join @(foreach ($byte in $head) { if ($byte -ge 32 -and $byte -lt 127) { [char]$byte } else { '.' } })
            throw (New-ITReportException -Message "The PDF was not made: $($browser.Name) wrote a file that is not a PDF (it starts with '$shown')." -ErrorId 'PdfNotValid' -Category InvalidData -Target $PdfPath)
        }
        try { [System.IO.File]::Copy($printed, $PdfPath, [bool]$Force) }
        catch {
            if (-not $Force -and [System.IO.File]::Exists($PdfPath)) { throw (New-ITReportException -Message "'$PdfPath' exists. Use -Force to replace it." -ErrorId 'PdfFileExists' -Category ResourceExists -Target $PdfPath) }
            throw (New-ITReportException -Message "The PDF '$PdfPath' could not be written: $($_.Exception.GetBaseException().Message)" -ErrorId 'PdfNotWritten' -Category WriteError -Target $PdfPath)
        }
        Get-Item -LiteralPath $PdfPath -Force
    }
    finally { Remove-ITTempFolder -TempFolder $temp }
}
