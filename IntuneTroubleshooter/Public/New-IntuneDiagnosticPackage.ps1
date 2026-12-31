function New-IntuneDiagnosticPackage {
    <#
    .SYNOPSIS
        Collects on this device the items Intune's Collect diagnostics action collects, in the same layout, analyses them
        and writes the HTML report. On a Mac it collects with the module's collector for macOS, and does the same.
    .DESCRIPTION
        For an administrator at the device, without Collect diagnostics: the module gathers the registry keys, command
        output, event logs and files of Intune's list (Data/LocalCollection.json, with the source of each item), writes
        them as Intune names them, with a results.xml, and reads the result with the module's usual readers. By default
        it also tests the Microsoft endpoints Intune and Autopilot need, with the Autopilot collector's own test.

        Only a fixed, built-in list of standard Windows commands is run, each by its full path under the Windows folder
        (never through PATH or a shell), with fixed arguments, a time limit, an environment built from scratch and a
        private working folder. Nothing is taken from a package or a log. Output goes only to the module's private
        temporary folder, to the report folder and, when asked, to the output folder. Nothing is uploaded, but traffic is sent: the endpoint
        test, to the Microsoft endpoints on its list (-SkipEndpointTest turns it off); dsregcmd /status, one of
        Intune's items, which contacts Microsoft Entra ID (on a domain-joined device that cannot join Microsoft Entra
        hybrid, also a domain controller and the device registration service), as it does when Intune collects; and
        MdmDiagnosticsTool (item 33, in an elevated session), which looks up the name of the device's MDM server
        (checkin.dm.microsoft.com on a test computer) while it writes its report, with or without Intune's areas
        (whether it also connects was not traced).

        Items that would write outside those folders are not run, and say why: MpCmdRun -GetFiles (Defender support
        files) and the WLAN report. In an elevated session MdmDiagnosticsTool runs by default with Intune's Autopilot,
        DeviceProvisioning, DeviceEnrollment and tpm areas, so the package has the Autopilot files and the TPM details.
        These areas change the device, so the command asks before it runs them (see -IncludeAutopilot and -IncludeTpm).
        When that run fails, the tool runs once more with -out, and a warning says so.
        With -SkipAutopilot, when the answer is no, or where nobody can answer and -Force is not given, it runs with -out
        instead, which writes only to the folder given; makecab.exe then packs its MDMDiagReport.xml and three event logs
        into the cab Intune's item writes, so the applied settings can still be read. Five slow items are off by default, each with a switch that runs it: the two DISM package lists (-IncludeDism),
        msinfo32 /report (-IncludeMsInfo), the energy report (-IncludeEnergyReport) and the 50 pings of localhost
        (-IncludePing); the files they write are then not copied either. Items that need elevation are not run in a
        session that is not elevated, and say so. Every item's result (Collected, NotFound, Failed, Skipped, TimedOut) is
        in the package (IntuneTroubleshooter-LocalCollection/collection.json) and in LocalCollection of the result.

        In place of msinfo32, the device details the analysis reads (computer name, manufacturer and model, Windows name,
        version and build, the BIOS serial number, and every service with its state and start mode) are read from WMI in
        this PowerShell session (Win32_ComputerSystem, Win32_OperatingSystem, Win32_BIOS, Win32_Service; read-only, no
        program is started) into the module's own record, IntuneTroubleshooter-LocalCollection/device.json. A class that
        cannot be read is recorded there with its message, with a warning, and the collection goes on.

        Delivery Optimization is read with Windows' own cmdlets (Get-DOConfig, Get-DeliveryOptimizationPerfSnapThisMonth,
        Get-DeliveryOptimizationPerfSnap, Get-DeliveryOptimizationStatus, Get-DeliveryOptimizationLog; read-only) into
        IntuneTroubleshooter-LocalCollection/delivery-optimization.json: its configuration, this month's downloads by
        source, its cache and the errors in its log. Intune's collection has none of this. Of a download address only the
        server's name is kept. It takes a few seconds, with a limit of 60.

        Who is an administrator on this device is read (read-only) into
        IntuneTroubleshooter-LocalCollection/administrators.json: the members of the local Administrators group, the local
        accounts (name, SID, disabled or not), the settings of the Windows LAPS policy that say which account it manages,
        the last event of the LAPS log about it (10020), and the policies that set the group's members. In an elevated session
        also two events of the Security log, and nothing else of that log: an account was created (4720) and an account was
        added to this group (4732), with when and by whom. No password is read. The report shows these account names.

        How BitLocker protects each drive is read (read-only) into IntuneTroubleshooter-LocalCollection/bitlocker.json:
        whether it is encrypted and protected, the encryption method, and how many key protectors of each type it has.
        Never a recovery password or the ID of a key. The report sets it beside the BitLocker policy from Intune.
        Windows gives it to an elevated session only.

        Three more records hold what Intune's list has nothing for (all read-only, in this session):
        IntuneTroubleshooter-LocalCollection/certificates.json lists the computer's own certificates, its trusted roots,
        trusted publishers and trusted people, reduced to thumbprint, issuer, dates, key usages and whether there is a private key;
        the subject of the computer's own certificates is left out, and no key or certificate is copied (item 27,
        certutil -store, lists the intermediate CA store only). hello.json holds the Windows Hello for Business policy
        keys of Group Policy and of MDM, which must not both be set. hybrid-join.json holds what steers a Microsoft Entra
        hybrid join: whether the device is in a domain, the tenant set in the registry, the device registration and
        automatic MDM enrollment policies, the tenants whose sign-in details Windows holds (ID and two addresses), and when the
        join and enrollment tasks last ran and with what result. Beside
        it, netsetup.log is the last 2 MB of the domain join log (%windir%\debug\NetSetup.log), which names the domain,
        its domain controllers and the accounts used to join.

        IntuneTroubleshooter-LocalCollection/windows-update.json lists the updates Windows offers this device now, with their
        titles and IDs, when Windows last scanned for updates, and the build of Windows. The Windows Update Agent reads them
        from its last scan: nothing is sent, downloaded or installed. The report uses it to tell an update that Windows still
        offers from an old failure. It also holds the policies that decide whether updates come from Windows Update or from a
        WSUS server; of the server only that one is set, not its name.

        The collection runs as the signed-in account, not as SYSTEM as Intune's does. These outputs differ from Intune's:
        certutil -store -user my lists this account's certificates (run with -silent, so a key that would ask this
        account for a PIN or gesture fails its test instead of waiting); dsregcmd /status shows this account's user state;
        %temp% is the module's private folder for the files its own commands write, and SYSTEM's temporary folder
        (%windir%\Temp) for the logs other programs write there; the MDM diagnostics cab is collected only in an
        elevated session, it lacks the Autopilot device link CSV, and its registry dump holds this account's HKCU keys,
        not SYSTEM's; without Intune's areas (-SkipAutopilot, or the question not answered with yes) it holds only
        MDMDiagReport.xml and three event logs; the slow items above are missing unless their switches are given, and device.json is there instead of
        msinfo32's report; and the endpoint test uses this account's certificate stores (the WinHTTP proxy is
        machine-wide, as the collector reads it). See docs/adr/0020-local-collection.md.

        The package is then analysed as Invoke-IntuneTroubleshooter does, and the HTML report is written to
        C:\ProgramData\IntuneTroubleshooter\Reports as IntuneReport-<computer>-<time>.html, where the time is the start of
        the collection in UTC (yyyyMMddTHHmmssZ), so every run keeps its own report. It opens when it is finished, unless
        -NoOpen is given. Everything is always collected; -Mode limits what is analysed and reported, and the name of the
        report then holds the modes. With -Redact the name is IntuneReport-Redacted-<time>.html. A report is never
        deleted or replaced by a later run. It holds the device's names, IDs and log lines, so only the account that
        made it, SYSTEM and Administrators can read it. -NoReport collects
        without a report. When an Invoke-IntuneTroubleshooter in the same pipeline waits for the package, that command
        makes the analysis and the report, with its own parameters.

        Without -KeepFolder, -Zip or -OutputPath the package itself is not kept: it is read, summarised, analysed and
        deleted (-OutputPath alone keeps a ZIP).

        The collection runs in the PowerShell the command is started from (5.1 or 7). The analysis runs in PowerShell 7
        when that is installed, as with Invoke-IntuneTroubleshooter (-NoRelaunch keeps it in this session).

        An introduction says first what will be done, on which device (name, make and model, serial number and Windows
        version) and about how long that takes. It is shown the way the status lines are: 6>$null hides both.

        ON A MAC the same command does the same: it collects, keeps the package when asked, analyses it, writes the HTML
        report and opens it. What is different there:

        The collecting is done by the module's collector for macOS (Collector/Start-IntuneTroubleshooterMacCollector.sh
        in the module, a shell script that needs macOS 15 or later), which must run as root: it reads logs and profiles
        that only root can read. Run the command as yourself, from an administrator's account: it starts the collector
        with sudo, and sudo asks for your password on the terminal. In a session that is root already the collector is
        started directly. Where nobody can answer, sudo is asked not to wait for a password (sudo -n), and the command
        stops with an error if it needs one. An account that is not an administrator of the Mac is refused before
        anything is asked or collected. The collector only reads: it changes no setting and installs nothing. It tests
        the Microsoft and Apple endpoints Intune needs on a Mac (-SkipEndpointTest turns that off). PowerShell 7.3 or
        later is needed.

        The collector always leaves its ZIP at /Library/Logs/IntuneTroubleshooter/MacDiagnostics.zip, where root and the
        Mac's administrators can read it, and each run replaces it; the command does not remove it. -Zip, -KeepFolder
        and -OutputPath keep a package of your own beside it (default folder:
        ~/Library/Application Support/IntuneTroubleshooter/Packages), named MacDiagLogs-<computer>-<time>, which only
        your account can read. The report is written to ~/Library/Application Support/IntuneTroubleshooter/Reports, and
        only your account can read it. It is not opened in a session that runs as root.

        The switches that collect something of Windows (-IncludeDism, -IncludeMsInfo, -IncludeEnergyReport,
        -IncludePing, -IncludeAutopilot, -IncludeTpm) stop the command on a Mac before anything is collected.
        -SkipAppNameRefresh, -SkipAutopilot and -Force change nothing there. -AppleLogHours is for a Mac only. The time a run takes on a Mac has not been measured yet,
        so the introduction gives none. See docs/MACOS-COLLECTOR.md.
    .PARAMETER Mode
        What to analyse and report, one or more: All (default), Applications, Scripts, Policies, Updates, Agent, Enrollment
        or Setup, as for Invoke-IntuneTroubleshooter, on Windows and on a Mac. IME and Autopilot are the Windows names of
        Agent and Setup and work on both. The collection is the same in every mode: on Windows, Autopilot has more to show
        when the Autopilot files are collected (an elevated session, without -SkipAutopilot).
    .PARAMETER NoReport
        Collect without an analysis and a report.
    .PARAMETER NoOpen
        Do not open the report when it is finished. It is never opened where nobody can see it (a service, a scheduled
        task, PowerShell started with -NonInteractive), as SYSTEM, or when the desktop belongs to another account than
        the one that ran the command, which could not read it.
    .PARAMETER NoVersionCheck
        Do not ask the PowerShell Gallery whether a newer version of the module exists. The report shows the answer.
    .PARAMETER Redact
        Writes a redacted report, to share with somebody outside your organisation. Only the report is redacted: a
        package that is kept (-Zip, -KeepFolder, -OutputPath, and on a Mac always the collector's own ZIP) holds
        everything, and a warning says so. In the report, user names, display names, mail addresses, device names,
        serial numbers, SIDs, the IDs of the tenant, the device and accounts, IP and MAC addresses, Wi-Fi names, the
        name of the organisation in the fields and settings that hold it, its own domains and servers, its support
        contacts and sign-in messages, user names in paths, the names of files that a policy or the antivirus blocked,
        and passwords, keys and tokens are replaced by tokens such as DEVICE-0001 and user0001: one value has the same
        token all through it. The Autopilot hardware hash and the Windows product ID are taken out.

        The names and Intune IDs of apps, scripts, policies and profiles stay, because without them nobody can say what
        failed. Such a name can hold the name of your organisation or of a person. So can the value of a setting: only
        settings that are known to hold such a name have their value replaced.

        Values are found by where they stand and by their form, so something in free text can be missed: read the
        report before you share it. When a value that should be gone is still found, or the redaction fails, no report
        is written, and the error names the kind of value and the place, never the value.
    .PARAMETER NoRelaunch
        In Windows PowerShell 5.1, analyse in this session instead of in PowerShell 7.
    .PARAMETER KeepFolder
        Keep the package as a new folder in OutputPath.
    .PARAMETER Zip
        Keep the package as a new ZIP file in OutputPath. Given -OutputPath without -KeepFolder or -Zip, a ZIP is kept.
    .PARAMETER OutputPath
        An existing local folder to keep the package in; on its own it keeps a ZIP there. Not a network path, not in the Windows or Program Files folders,
        and with no link (reparse point) in its path. Default: IntuneTroubleshooter\Packages in the local application data
        folder, which OneDrive does not sync.
    .PARAMETER SkipEndpointTest
        Do not test the Microsoft endpoints. dsregcmd /status still runs and still contacts Microsoft Entra ID.
    .PARAMETER SkipAppNameRefresh
        Do not restart the Intune Management Extension to get the app names.

        The report names Win32 and Store apps from the app list the agent logs when it checks in. The list can be many
        megabytes, so it rolls out of the agent's logs soon after it is written, and the apps then show by ID. By
        default, when the collected logs hold no list, the command restarts the agent in an elevated session, waits up to
        five minutes for it to check in and log the list, and copies the AppWorkload logs again. That check-in is the
        agent's own, as after a restart of Windows: it also evaluates the apps assigned to this device, so it can install
        or retry a required app. The restart comes after the logs are copied, so no history the package holds is lost.
        Without elevation, or with this switch, nothing is restarted and the reason is in collection.json (appNames).
    .PARAMETER IncludeDism
        Also run Intune's two DISM items (dism /online /get-packages and /get-ProvisionedAppxPackages), which are left
        out by default: the analysis does not read them, and each can take many minutes (about ten each on one test
        computer). They need an elevated session.
    .PARAMETER IncludeMsInfo
        Also run Intune's msinfo32 /report item, and copy its report (items 34 and 75), which are left out by default:
        the details the analysis reads from that report are read from WMI instead (device.json), and msinfo32 took more
        than five minutes on one test computer. When both are in the package, device.json is used and the report is
        named only where its values differ.
    .PARAMETER IncludeEnergyReport
        Also run Intune's powercfg /energy item, and copy its report (items 44 and 73), which are left out by default:
        the analysis does not read the energy report, and it took about two minutes on one test computer (it observes
        the computer for 60 seconds). It needs an elevated session.
    .PARAMETER IncludePing
        Also run Intune's ping -n 50 localhost item (item 41), which is left out by default: the analysis does not read
        it, and it takes about 50 seconds. It pings this computer only; the endpoint test is separate.
    .PARAMETER SkipAutopilot
        Do not collect the Autopilot files and the TPM details, which an elevated run collects by default, and do not ask
        about them. MdmDiagnosticsTool (item 33) then runs with -out, which changes nothing on the device. To leave out
        the TPM details only, use -IncludeTpm:$false.
    .PARAMETER IncludeAutopilot
        On by default, in an elevated session (owner's request, 29 December 2026); -SkipAutopilot turns it off. Runs
        MdmDiagnosticsTool (item 33) with Intune's Autopilot, DeviceProvisioning and DeviceEnrollment areas and
        -cab, in place of -out, so the MDM diagnostics cab has the layout of Intune's: the MDM report, the MDM registry
        dump, the Autopilot files, DiagnosticsFrameworkData.json, the event logs of those areas and their traces. The
        analysis then reads the Autopilot and registry dump sources as it does from Intune's cab. Intune's tpm area is
        added by -IncludeTpm, which is on by default too; HololensFallbackDeviceOwner is left out.

        These areas change the computer, as they do when Intune collects. In each of two measured runs on a test
        computer (20 December 2026) the tool wrote a new DiagnosticLogCSP Autopilot trace in ProgramData, and Windows
        removed the oldest Autopilot trace there (it keeps four); it left seven empty event log files and a .tmp file in
        %windir%\SystemTemp; and its device link step created or loaded a TPM identity key, recorded under
        HKLM\SOFTWARE\Microsoft\Provisioning\AutopilotSettings\TSM, even without the tpm area. The first run also
        created three Autopilot device link markers, which Windows keeps in UEFI, and the TPM identity key. Each run
        took about a minute, and the cab was 22 MB. The module does not undo these changes.

        Before item 33 runs this way, the command shows these changes and asks, before anything is collected. With no,
        it collects everything else, without the Autopilot files and the TPM details. -Force or -Confirm:$false skips the
        question and collects them. Where nobody can answer (a service or scheduled task, PowerShell started with
        -NonInteractive, input from a pipe or file), they are left out, everything else is collected, and a warning names
        -Force. When this switch or -IncludeTpm is given by name, the run is about these files: with no, nothing is
        collected, and where nobody can answer the command stops with an error that names -Force. In a session that is
        not elevated item 33 is skipped, with or without this switch, so nothing is asked.

        The cab lacks one file of Intune's: the Autopilot device link export (<computer>_<time>.devicelink.csv). A
        Windows service writes it into the folder the tool collects from, and is refused because the module's private
        temporary folder is open only to the account that runs the collection; that is accepted, and the folder stays
        closed. The cab holds the Autopilot hardware hash (DeviceHash_<computer>.csv, CachedHash.txt,
        LastReported_CachedHash.txt) and the public part of the TPM endorsement key (CachedTpmEkPub.txt,
        LastReported_CachedTpmEkPub.txt), as Intune's cab does, so a kept package holds them too; keep it as you would
        a package from Intune (docs/adr/0013-security-and-privacy.md). See docs/adr/0020-local-collection.md.
    .PARAMETER IncludeTpm
        On by default together with -IncludeAutopilot; -IncludeTpm:$false leaves it out, and -SkipAutopilot leaves out
        both. Also runs Intune's tpm area: MdmDiagnosticsTool then runs with the Autopilot,
        DeviceProvisioning, DeviceEnrollment and tpm areas, and the cab also holds CertUtil_tpminfo_Output.txt (the TPM's
        readiness and lockout values, the public endorsement key and the manufacturer's endorsement key certificate),
        CertReq_enrollaik_Output.txt and the System event log. With -SkipAutopilot the command stops before
        collecting anything: the tpm area alone writes a cab without the MDM provider's event logs that the default cab
        has.

        The tpm area runs certutil -tpminfo and certreq -enrollaik, which asks Windows to enrol an attestation identity
        key certificate. In one elevated run of the tpm area on a test computer (20 December 2026, by an administrator)
        the request failed at once with 0x80070542 (the impersonation level was not valid), and nothing changed that was
        compared: no file or key outside the module's folders, no TPM event, the same TPM lockout count. The file then
        holds that error, which says nothing about the device. Run as SYSTEM, as Intune runs it, the request was not
        measured and may go through. The run took 8 seconds. The command asks before it runs, as for -IncludeAutopilot,
        with the changes of both areas; -Force or -Confirm:$false skips the question.
    .PARAMETER AppleLogHours
        On a Mac only: also collect this many hours (1 to 168) of Apple's own log for device management and single
        sign-on, which the collector for macOS leaves out by default (0). The log can be large; the collector takes at
        most 20 MB of it. The analysis does not read it yet: it is in the package for whoever reads the package. On
        Windows the command stops before anything is collected when a number above 0 is given.
    .PARAMETER MacLapsAccount
        For the report about a Mac. The name of the local administrator account Intune creates on a Mac during Automated Device Enrollment (macOS
        LAPS), as it is in the enrollment profile, for example 'Admin' or '{{serialNumber}}-admin'. A package never holds
        that name, so without it the report cannot say whether an administrator made during Setup Assistant is that
        account. With it, the account is shown as expected when it was also made at that moment, on a Mac enrolled that way;
        an account with the same name that was made later is still a finding. {{serialNumber}} is filled in from the package;
        for the other variables of Intune, give the name as it is on the Mac. On Windows it changes
        nothing, and a warning says so.
    .PARAMETER Force
        Collect the Autopilot files and the TPM details, which changes the device (see -IncludeAutopilot), without asking
        first. Use it where nobody can answer, such as a scheduled task; without it they are left out there.
        -Confirm:$false does the same. -Force replaces nothing and changes no other check.
    .EXAMPLE
        New-IntuneDiagnosticPackage

        Collects, analyses everything, writes the report to C:\ProgramData\IntuneTroubleshooter\Reports and opens it. The
        package itself is not kept.
    .EXAMPLE
        New-IntuneDiagnosticPackage -Mode Applications, Updates

        Collects the same, and reports on apps and updates only.
    .EXAMPLE
        New-IntuneDiagnosticPackage -NoReport -Zip

        Collects and keeps a ZIP, without a report.
    .EXAMPLE
        New-IntuneDiagnosticPackage -Redact

        Collects, and writes a report to share: names of people, devices and the organisation are tokens in it.
    .EXAMPLE
        New-IntuneDiagnosticPackage -Zip -OutputPath D:\Cases

        Also keeps a ZIP in D:\Cases, without the five slow items that are off by default.
    .EXAMPLE
        New-IntuneDiagnosticPackage -KeepFolder -IncludeDism -IncludeMsInfo -IncludeEnergyReport -IncludePing

        Keeps a folder with every item Intune's collection runs on this device, the slow ones too (run it elevated).
    .EXAMPLE
        New-IntuneDiagnosticPackage -Mode Autopilot, Enrollment

        Collects (run it elevated, and answer yes to the question about the Autopilot files), and reports on Autopilot and
        enrollment.
    .EXAMPLE
        New-IntuneDiagnosticPackage -SkipAutopilot

        Collects without the Autopilot files and the TPM details: nothing is asked, and Intune's areas do not change the
        device.
    .EXAMPLE
        New-IntuneDiagnosticPackage -Zip | Invoke-IntuneTroubleshooter -JsonPath D:\Cases\result.json

        Collects and keeps a ZIP; Invoke-IntuneTroubleshooter analyses it and returns the result, with its own options.
    .EXAMPLE
        New-IntuneDiagnosticPackage -Zip -Force

        Collects the Autopilot files and the TPM details without asking, for a session where nobody can answer.
    .EXAMPLE
        New-IntuneDiagnosticPackage

        On a Mac: asks for your password (sudo), collects with the collector for macOS, analyses everything, writes the
        report to ~/Library/Application Support/IntuneTroubleshooter/Reports and opens it.
    .EXAMPLE
        New-IntuneDiagnosticPackage -WhatIf

        Says what would be collected, and runs nothing.
    .OUTPUTS
        IntuneTroubleshooter.DiagnosticSummary, with LocalCollection set, and ReportPath: the report, empty when none was
        written.
    .LINK
        https://learn.microsoft.com/intune/device-management/actions/collect-diagnostics
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType('IntuneTroubleshooter.DiagnosticSummary')]
    param(
        [switch] $KeepFolder,
        [switch] $Zip,
        [ValidateNotNullOrEmpty()][string] $OutputPath,
        [switch] $SkipEndpointTest,
        [switch] $SkipAppNameRefresh,
        [switch] $SkipAutopilot,
        [switch] $IncludeDism,
        [switch] $IncludeMsInfo,
        [switch] $IncludeEnergyReport,
        [switch] $IncludePing,
        [switch] $IncludeAutopilot,
        [switch] $IncludeTpm,
        [switch] $Force,
        [ValidateRange(0, 168)][int] $AppleLogHours,
        [ValidateNotNullOrEmpty()][string] $MacLapsAccount,

        # As in Invoke-IntuneTroubleshooter: a completer must never throw into the prompt, and the mode is checked when
        # the command runs.
        [ArgumentCompleter({
                param($commandName, $parameterName, $wordToComplete, $commandAst, $fakeBoundParameters)
                $names = [string[]]@()
                # Expected, not a failure to report: completion at the prompt must never show an error, so it then offers
                # no names. The command itself reads the modes again when it runs, and reports what it cannot read.
                try { $names = [string[]]@(& (Get-Module -Name IntuneTroubleshooter | Select-Object -First 1) { Get-ITAnalysisModeName }) } catch { $names = [string[]]@() }
                $typed = ([string]$wordToComplete).Trim("'", '"')
                foreach ($name in $names) {
                    if ($name -like "$typed*") { [System.Management.Automation.CompletionResult]::new($name, $name, 'ParameterValue', "Mode $name") }
                }
            })]
        [ValidateNotNullOrEmpty()]
        [string[]] $Mode = 'All',
        [switch] $NoReport,
        [switch] $NoOpen,
        [switch] $NoVersionCheck,
        [switch] $NoRelaunch,
        [switch] $Redact
    )

    $fail = {
        param([string] $Message, [string] $Id, [System.Management.Automation.ErrorCategory] $Category)
        $exception = New-Object System.InvalidOperationException($Message)
        $PSCmdlet.ThrowTerminatingError((New-Object System.Management.Automation.ErrorRecord($exception, $Id, $Category, $null)))
    }
    $onWindows = Test-ITWindowsHost
    if (-not $onWindows -and -not $IsMacOS) { & $fail 'New-IntuneDiagnosticPackage collects from Windows and from macOS, and runs only there.' 'PlatformNotSupported' NotImplemented }
    if (-not $onWindows) {
        # A switch that collects something of Windows would change nothing on a Mac: the run stops, so nobody takes the
        # package for one that holds what the switch collects. -SkipAppNameRefresh, -SkipAutopilot and -Force only turn
        # off what a Mac does not have, so a command line written for both systems still runs.
        $windowsOnly = @(foreach ($switch in 'IncludeDism', 'IncludeMsInfo', 'IncludeEnergyReport', 'IncludePing', 'IncludeAutopilot', 'IncludeTpm') { if ($PSBoundParameters.ContainsKey($switch) -and [bool]$PSBoundParameters[$switch]) { "-$switch" } })
        if ($windowsOnly.Count) { & $fail "$($windowsOnly -join ', ') $(if ($windowsOnly.Count -eq 1) { 'collects' } else { 'collect' }) from Windows only, and this is a Mac. Nothing was collected. Run the command without $(if ($windowsOnly.Count -eq 1) { 'it' } else { 'them' })." 'WindowsOnlySwitch' InvalidArgument }
        foreach ($switch in 'SkipAppNameRefresh', 'SkipAutopilot', 'Force') { if ($PSBoundParameters.ContainsKey($switch) -and [bool]$PSBoundParameters[$switch]) { Write-Verbose "-$switch changes nothing on a Mac: what it turns off is not there." } }
    }
    elseif ($AppleLogHours -gt 0) { & $fail '-AppleLogHours collects Apple''s log on a Mac only, and this is Windows. Nothing was collected. Run the command without it.' 'MacOnlyParameter' InvalidArgument }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        & $fail 'Run New-IntuneDiagnosticPackage from 64-bit PowerShell: a 32-bit session sees another System32 folder and registry view than Intune does.' 'Not64BitProcess' InvalidOperation
    }

    # The report. An Invoke-IntuneTroubleshooter that waits for this package in the same pipeline makes its own, and has
    # introduced the run already. What it left is read once: it is for this pipeline only.
    $forPipeline = Test-ITPipelineAnalysis -Invocation $MyInvocation
    $script:ITPipelineAnalysis = $null
    $reports = -not $NoReport -and -not $forPipeline
    $chosenMode = $null
    if ($reports -or $PSBoundParameters.ContainsKey('Mode')) {
        try { $modeNames = [string[]]@(Get-ITAnalysisModeName) }
        catch { & $fail "The modes of the analysis could not be read: $($_.Exception.GetBaseException().Message) Nothing was collected. -NoReport collects without the analysis." 'AnalysisDataNotReadable' InvalidData }
        $chosenMode = Resolve-ITAnalysisMode -Mode $Mode -Names $modeNames
        if ($null -ne $chosenMode.Unknown) {
            $known = [string[]]@($modeNames)
            [Array]::Sort($known, [System.StringComparer]::Ordinal)
            $known = [string[]]@(@($known | Where-Object { $_ -ceq 'All' }) + @($known | Where-Object { $_ -cne 'All' }))
            & $fail "The mode '$($chosenMode.Unknown)' is not known. Modes: $($known -join ', '). Nothing was collected." 'UnknownMode' InvalidArgument
        }
    }
    # On a Mac the collector's own ZIP stays where it wrote it, and that is the package the pipeline gets.
    if ($onWindows -and $forPipeline -and -not $KeepFolder -and -not $Zip -and -not $PSBoundParameters.ContainsKey('OutputPath')) {
        & $fail 'Invoke-IntuneTroubleshooter waits for a package in this pipeline, but none is kept to analyse. Nothing was collected. Give -Zip, -KeepFolder or -OutputPath, or run New-IntuneDiagnosticPackage on its own, which writes its own report.' 'PackageNotKept' InvalidOperation
    }
    if ($PSBoundParameters.ContainsKey('Mode') -and -not $reports) {
        Write-Warning "-Mode is not used here: $(if ($NoReport) { '-NoReport was given' } else { 'Invoke-IntuneTroubleshooter in this pipeline makes the analysis, with its own -Mode' })."
    }
    if ($Redact -and -not $reports) {
        Write-Warning "-Redact is not used here: $(if ($NoReport) { '-NoReport was given' } else { 'Invoke-IntuneTroubleshooter in this pipeline writes the files, with its own -Redact' }). A package that is kept is never redacted."
    }
    # It only helps to read a Mac, so a command line written for both systems still runs.
    if ($MacLapsAccount) {
        if ($onWindows) { Write-Warning '-MacLapsAccount is not used here: it names an account of a Mac, and this is Windows.' }
        elseif (-not $reports) { Write-Warning "-MacLapsAccount is not used here: $(if ($NoReport) { '-NoReport was given' } else { 'Invoke-IntuneTroubleshooter in this pipeline makes the analysis, with its own -MacLapsAccount' })." }
    }

    if (-not $onWindows) {
        Invoke-ITMacLocalCollection -Cmdlet $PSCmdlet -ForPipeline $forPipeline -Reports $reports -ChosenMode $chosenMode -KeepFolder:$KeepFolder -Zip:$Zip -OutputPath $OutputPath -SkipEndpointTest:$SkipEndpointTest -AppleLogHours $AppleLogHours -MacLapsAccount $MacLapsAccount -NoOpen:$NoOpen -NoVersionCheck:$NoVersionCheck -NoRelaunch:$NoRelaunch -Redact:$Redact
        return
    }

    try { $list = Get-ITLocalItemList }
    catch { & $fail "The list of items to collect could not be loaded: $($_.Exception.GetBaseException().Message)" 'ItemListInvalid' InvalidData }
    # Without this the run went on with no account: every later line that reads it failed in its own way.
    try { $account = Get-ITAccountContext }
    catch { & $fail "Which account runs this session, and whether it is elevated, could not be read: $($_.Exception.GetBaseException().Message) Nothing was collected." 'AccountNotReadable' InvalidOperation }

    $items = @($list.Items)
    # The Autopilot files and the TPM details are collected by default in an elevated session (owner's request,
    # 29 December 2026). $areasNamed: a switch asked for them by name, so a run that cannot have them stops; by default
    # they are left out instead, and everything else is collected.
    if ($SkipAutopilot -and $IncludeAutopilot) { & $fail '-SkipAutopilot and -IncludeAutopilot contradict each other. Nothing was collected. Give one of them.' 'SwitchesContradict' InvalidArgument }
    $areasNamed = [bool]$IncludeAutopilot -or [bool]$IncludeTpm
    if (-not $SkipAutopilot -and $account.Elevated) {
        if (-not $PSBoundParameters.ContainsKey('IncludeAutopilot')) { $IncludeAutopilot = [switch]$true }
        if ($IncludeAutopilot -and -not $PSBoundParameters.ContainsKey('IncludeTpm')) { $IncludeTpm = [switch]$true }
    }
    # -IncludeTpm by name needs the Autopilot areas, also where item 33 is then skipped for want of elevation.
    elseif ($IncludeTpm -and -not $SkipAutopilot -and -not $PSBoundParameters.ContainsKey('IncludeAutopilot')) { $IncludeAutopilot = [switch]$true }
    $noQuestion = $Force -or ($PSBoundParameters.ContainsKey('Confirm') -and -not [bool]$PSBoundParameters['Confirm'])
    $areasLeftOut = $null
    if ($IncludeAutopilot -and -not $areasNamed -and -not $noQuestion -and -not (Test-ITInteractiveHost)) {
        $areasLeftOut = 'collecting them changes this device, and nobody can be asked here. -Force collects them without the question, and -SkipAutopilot leaves them out without this warning'
        $IncludeAutopilot = $IncludeTpm = [switch]$false
    }
    # The switches given, by the names of $script:ITLocalOptIns, which the items' optIn and optInRun use.
    $given = [ordered]@{ IncludeDism = [bool]$IncludeDism; IncludeMsInfo = [bool]$IncludeMsInfo; IncludeEnergyReport = [bool]$IncludeEnergyReport; IncludePing = [bool]$IncludePing; IncludeAutopilot = [bool]$IncludeAutopilot; IncludeTpm = [bool]$IncludeTpm }
    $optIns = [string[]]@(foreach ($switch in $given.Keys) { if ($given[$switch]) { $switch } })
    # A switch that would change nothing (-IncludeTpm without -IncludeAutopilot) stops the run, so nobody takes the
    # package for one that holds what the switch collects.
    $unused = @(Get-ITLocalOptInProblem -Items $items -OptIn $optIns)
    if ($unused.Count) { & $fail "$($unused -join ' ') Nothing was collected." 'OptInNeedsOtherSwitch' InvalidArgument }
    $plan = Get-ITLocalRunPlan -Items $items -OptIn $optIns -Elevated $account.Elevated
    # Runs that change the device (an optInRun, such as item 33 under -IncludeAutopilot) are asked about first, unless
    # -Force or -Confirm:$false is given. Where nobody can answer, a run whose switch was given stops here, before anything is collected or
    # created, rather than wait for an answer. Only items that would run count: in a session that is not elevated item
    # 33 is skipped, and nothing changes.
    $changes = @(foreach ($item in $plan.OptInRun) {
            $chosen = Get-ITLocalOptInRun -Item $item -OptIn $optIns
            [pscustomobject]@{ Number = [int]$item.number; Switches = Get-ITLocalRunSwitch -Run $chosen; Text = [string](Get-ITPropertyValue $chosen 'confirm') }
        })
    $changeSwitches = @($changes | ForEach-Object { $_.Switches } | Select-Object -Unique | ForEach-Object { "-$_" })
    if ($changes.Count -and -not $noQuestion -and -not $WhatIfPreference -and -not (Test-ITInteractiveHost)) {
        & $fail "$($changeSwitches -join ' ') $(if ($changeSwitches.Count -eq 1) { 'changes' } else { 'change' }) this device (see the help of $(if ($changeSwitches.Count -eq 1) { 'that switch' } else { 'those switches' })), and this session cannot ask whether to go on, because nobody can answer here. Nothing was collected. Give -Force to collect without the question." 'ConfirmationNotPossible' InvalidOperation
    }

    # A folder to keep the package in means the package is wanted: -OutputPath alone keeps a ZIP (owner, 20 December 2026).
    if ($PSBoundParameters.ContainsKey('OutputPath') -and -not $KeepFolder -and -not $Zip) {
        $Zip = [switch]$true
        Write-Verbose '-OutputPath was given without -KeepFolder or -Zip, so the package is kept as a ZIP.'
    }
    $keep = $KeepFolder -or $Zip
    $outputFolder = $null
    if ($keep) {
        $default = -not $PSBoundParameters.ContainsKey('OutputPath')
        $target = $(if ($default) { Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'IntuneTroubleshooter\Packages' } else { $OutputPath })
        if (-not $WhatIfPreference) {
            try { $outputFolder = Resolve-ITOutputFolder -Path $target -Create:$default }
            catch { & $fail "The output folder cannot be used: $($_.Exception.GetBaseException().Message)" 'OutputPathRefused' PermissionDenied }
        }
        else { $outputFolder = $target }
    }
    # Checked now, so a folder that cannot be used stops the run before minutes of collecting. The report's file is
    # created in it only when the report is finished.
    $reportFolder = $null
    $opening = $null
    if ($reports) {
        $reportFolder = Get-ITReportFolder
        if (-not $WhatIfPreference) {
            try { $reportFolder = Resolve-ITOutputFolder -Path $reportFolder -Create }
            catch { & $fail "The folder for the report cannot be used: $($_.Exception.GetBaseException().Message) Nothing was collected. -NoReport collects without a report." 'ReportFolderRefused' PermissionDenied }
        }
        $opening = Test-ITReportOpening -NoOpen:$NoOpen
    }

    $what = "Run $($plan.Run.Count) of the $($items.Count) items of Intune's Collect diagnostics on this device as $($account.Account)$(if ($account.Elevated) { ' (elevated)' } else { ' (not elevated)' })" +
        $(if ($changes.Count) { " ($(($changes | ForEach-Object { "item $($_.Number) with the arguments -$($_.Switches -join ' -') set$(if ($_.Switches.Count -eq 1) { 's' })" }) -join ', '), which change this device; see the help of $(if ($changeSwitches.Count -eq 1) { 'that switch' } else { 'those switches' }))" } else { '' }) +
        $(if (-not $SkipAppNameRefresh -and $account.Elevated) { ', restart the Intune Management Extension if its logs hold no app list (so the report can name the apps)' } else { '' }) +
        ', read the device details from WMI, what Delivery Optimization reports, who is a local administrator, how BitLocker protects the drives, the computer''s certificates (reduced), the Windows Hello for Business policy, the hybrid join with its domain join log and the updates Windows offers' +
        $(if (-not $SkipEndpointTest) { ', test the Microsoft endpoints' } else { '' }) +
        $(if ($keep) { ", keep the package in '$outputFolder'" } else { ', keep no package' }) +
        $(if ($reports) { ", analyse it (mode $($chosenMode.Text)) and write the $(if ($Redact) { 'redacted ' })report to '$reportFolder'" } else { '' })
    # The introduction, before any question. Not with -WhatIf, which runs nothing and says what it would do.
    if (-not $WhatIfPreference -and -not $forPipeline -and (Test-ITIntroduction)) {
        $rows = [ordered]@{ Collects = "$($plan.Run.Count) of the $($items.Count) items of Intune's Collect diagnostics, as $($account.Account)$(if ($account.Elevated) { ' (elevated)' } else { ' (not elevated)' })" }
        $rows['Package'] = $(if ($keep) { "Kept in $outputFolder as $(if ($KeepFolder -and $Zip) { 'a folder and a ZIP' } elseif ($KeepFolder) { 'a folder' } else { 'a ZIP' })" } else { 'Not kept (-Zip keeps one).' })
        if ($reports) {
            $rows['Mode'] = $chosenMode.Text
            $rows['Report'] = "A new $(if ($Redact) { 'redacted ' })file in $reportFolder$(if ($opening.Open) { ' (opens when it is finished; -NoOpen leaves it closed)' })"
        }
        else { $rows['Report'] = 'None (-NoReport).' }
        $rows['Autopilot'] = $(if ($changes.Count) { "The Autopilot files$(if ($IncludeTpm) { ' and the TPM details' }) are collected too, which takes about a minute more and changes this device$(if ($noQuestion) { ' (see the help of -IncludeAutopilot)' } else { ': you are asked first' })." }
            elseif (-not $account.Elevated) { 'The Autopilot files and the TPM details are not collected: that needs an elevated session.' }
            elseif ($areasLeftOut) { 'The Autopilot files and the TPM details are not collected: nobody can be asked here (-Force collects them).' }
            else { 'The Autopilot files and the TPM details are not collected (left out by a switch).' })
        $rows['App names'] = $(if ($SkipAppNameRefresh) { 'Read from the IME logs only (-SkipAppNameRefresh).' }
            elseif ($account.Elevated) { 'If the IME logs hold no app list, the Intune Management Extension is restarted so it logs one (up to 5 minutes; -SkipAppNameRefresh turns it off).' }
            else { 'Read from the IME logs only: restarting the Intune Management Extension for them needs an elevated session.' })
        $traffic = @('dsregcmd asks Microsoft Entra ID for this device')
        if (-not $SkipEndpointTest) { $traffic = @('Tests the Microsoft endpoints Intune needs (-SkipEndpointTest turns it off)') + $traffic }
        if ($reports -and -not $NoVersionCheck) { $traffic += 'the PowerShell Gallery is asked for a newer module version (-NoVersionCheck turns it off)' }
        $rows['Online'] = "$($traffic -join '; ')."
        $about = @("Collects on this device what Intune's Collect diagnostics collects: registry keys, command output, event logs and log files.")
        if ($reports) { $about += 'Then it analyses them and writes one HTML report: what went wrong, where it stopped, how sure that is, and what to do next.' }
        $about += "It works in numbered phases, each marked '==', and says what it finds as it goes."
        $about += 'Nothing that is collected leaves this computer, and no AI is used.'
        Write-ITIntroduction -What $about -Row $rows -Mode $(if ($reports) { $chosenMode.Names } else { @() }) -Collects -Slower @($optIns | Where-Object { $_ -cne 'IncludeAutopilot' -and $_ -cne 'IncludeTpm' } | ForEach-Object { "-$_" }) -NoRelaunch:$NoRelaunch
    }
    if (-not $PSCmdlet.ShouldProcess([Environment]::MachineName, $what)) { return }
    if ($changes.Count -and -not $noQuestion) {
        $query = (($changes | ForEach-Object { $_.Text }) -join "`n`n") + $(if ($areasNamed) { "`n`nCollect with $($changeSwitches -join ' ') anyway?" }
            else { "`n`nCollect the Autopilot files$(if ($IncludeTpm) { ' and the TPM details' }) too? With no, everything else is collected." })
        $accepted = $false
        try { $accepted = Confirm-ITLocalChange -Cmdlet $PSCmdlet -Query $query -Caption 'New-IntuneDiagnosticPackage changes this device' }
        catch {
            if (-not $areasNamed) { $areasLeftOut = "the question about the changes to this device could not be asked: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) -Force collects them without the question" }
            else { & $fail "The question whether to go on with $($changeSwitches -join ' ') could not be asked: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) Nothing was collected. Give -Force to collect without the question." 'ConfirmationNotPossible' InvalidOperation }
        }
        if (-not $accepted -and -not $areasNamed) {
            # Collected by default, not asked for by name: the rest of the collection goes on, with item 33 as -out.
            if (-not $areasLeftOut) { $areasLeftOut = 'the changes to this device were not accepted. -SkipAutopilot leaves them out without the question' }
            $IncludeAutopilot = $IncludeTpm = [switch]$false
            $optIns = [string[]]@($optIns | Where-Object { $_ -cne 'IncludeAutopilot' -and $_ -cne 'IncludeTpm' })
            $plan = Get-ITLocalRunPlan -Items $items -OptIn $optIns -Elevated $account.Elevated
        }
        elseif (-not $accepted) {
            Write-Warning "Nothing was collected: the changes that $($changeSwitches -join ' ') $(if ($changeSwitches.Count -eq 1) { 'makes' } else { 'make' }) to this device were not accepted."
            return
        }
    }
    if ($areasLeftOut) { Write-Warning "The Autopilot files and the TPM details are not collected: $areasLeftOut." }
    if (-not $account.Elevated -and $plan.ElevationOnly.Count) {
        Write-Warning "This session is not elevated, so $($plan.ElevationOnly.Count) item(s) that need elevation are not collected: $(($plan.ElevationOnly | ForEach-Object { $_.number }) -join ', '). Run PowerShell as administrator to collect them."
    }

    $moduleVersion = Get-ITModuleVersionText
    $started = [datetime]::UtcNow
    $computer = [regex]::Replace([Environment]::MachineName, '[^A-Za-z0-9-]', '')
    $name = 'LocalDiagLogs-{0}-{1}' -f $computer, $started.ToString("yyyyMMdd'T'HHmmss'Z'", [cultureinfo]::InvariantCulture)
    $temp = New-ITTempFolder -Root $script:ITSettings.TempRoot
    $summary = $null
    $report = $null
    # The whole run, for the line at the end (owner's request, 21 December 2026), and the collection part of it.
    $runClock = [Diagnostics.Stopwatch]::StartNew()
    $collectionMs = $null
    try {
        # One-letter folder names: item names run to about 100 characters and file names inside FoldersFiles items add
        # more, so every character of the temporary path counts against the 260-character path limit (MAX_PATH) that
        # Windows PowerShell's file calls can have where long paths are not enabled. reg.exe and wevtutil.exe have it
        # too, so they write to short names in the work folder (Invoke-ITLocalItem).
        $package = Join-Path $temp.Path 'p'
        $work = Join-Path $temp.Path 'w'
        $ownTemp = Join-Path $temp.Path 't'
        foreach ($folder in $package, $work, $ownTemp, (Join-Path $ownTemp 'MDMDiagnostics')) { $null = [System.IO.Directory]::CreateDirectory($folder) }
        $windows = [Environment]::GetFolderPath('Windows')
        $run = [pscustomobject]@{
            PackagePath  = $package
            WorkPath     = $work
            TempPath     = $ownTemp
            Folder       = @{
                Windows      = $windows
                ProgramData  = [Environment]::GetFolderPath('CommonApplicationData')
                ProgramFiles = [Environment]::GetFolderPath('ProgramFiles')
                SystemTemp   = Join-Path $windows 'Temp'
                OwnTemp      = $ownTemp
                Work         = $work
                ComputerName = [Environment]::MachineName
                Stamp        = $started.ToLocalTime().ToString('yyyy-MM-dd-HH-mm-ss', [cultureinfo]::InvariantCulture)
            }
            Elevated     = $account.Elevated
            OptIn        = $optIns
            Outcomes     = New-Object 'System.Collections.Generic.Dictionary[int,object]'
            MaxItemBytes = 8GB
        }
        $outcomes = New-Object 'System.Collections.Generic.List[object]'
        $index = 0
        # Status: one line as each item that runs starts, and its outcome and reason when it is not Collected. Items
        # that do not run (off by default, never run, or needing elevation) are counted in the line after the loop;
        # -Verbose lists each with its reason.
        $totalClock = [Diagnostics.Stopwatch]::StartNew()
        $planned = @{}
        foreach ($item in $plan.Run) { $planned[[int]$item.number] = $true }
        Write-ITStatus "Collection 1 of 6: running $($plan.Run.Count) of the $($items.Count) items of Intune's Collect diagnostics as $($account.Account)$(if ($account.Elevated) { ' (elevated)' } else { ' (not elevated)' })." -Kind Phase
        $step = 0
        foreach ($item in $items) {
            $index++
            Write-Progress -Activity 'Collecting diagnostics on this device' -Status "($($item.number)) $($item.type) $($item.request)" -PercentComplete ([int](100 * ($index - 1) / $items.Count))
            $runs = [bool]$planned[[int]$item.number]
            if ($runs) {
                $step++
                Write-ITStatus "  ($step/$($plan.Run.Count)) $($item.type): $(Format-ITFoundValue ([string]$item.request) 110)"
            }
            $itemClock = [Diagnostics.Stopwatch]::StartNew()
            $outcome = Invoke-ITLocalItem -Item $item -Run $run
            $run.Outcomes[[int]$item.number] = $outcome
            $outcomes.Add($outcome)
            Write-Verbose "($($outcome.number)) $($outcome.type): $($outcome.outcome)$(if ($outcome.reason) { " - $($outcome.reason)" })"
            # Failed and TimedOut in red; Skipped in yellow (something wanted was not collected); NotFound uncoloured, as a
            # log that a device does not have (Configuration Manager's, for one) is normal.
            $outcomeKind = $(switch ($outcome.outcome) { 'Failed' { 'Failure' } 'TimedOut' { 'Failure' } 'Skipped' { 'Warning' } default { 'Info' } })
            if ($runs -and $outcome.outcome -ne 'Collected') { Write-ITStatus "      $($outcome.outcome)$(if ($outcome.reason) { ": $(Format-ITFoundValue ([string]$outcome.reason) 200)" })" -Kind $outcomeKind }
            elseif ($runs -and $itemClock.ElapsedMilliseconds -ge 10000) { Write-ITStatus "      Collected in $(Format-ITStatusSeconds $itemClock.ElapsedMilliseconds)." }
            # The item can be Collected and still lack what the switches asked for.
            if ($outcome.Contains('retriedAfter')) {
                Write-Warning "The Autopilot files$(if ($IncludeTpm) { ' and the TPM details' }) could not be collected: $(Format-ITFoundValue ([string]$outcome.retriedAfter) 400) $(if ($outcome.outcome -eq 'Collected') { 'The package has the MDM report and three event logs instead.' } else { 'The MDM report could not be collected without them either.' })"
            }
        }
        $tally = [ordered]@{}
        foreach ($outcome in $outcomes) { $tally[[string]$outcome.outcome] = 1 + [int]$tally[[string]$outcome.outcome] }
        Write-ITStatus "  Items: $((@(foreach ($word in $tally.Keys) { "$($tally[$word]) $word" })) -join ', ')."

        $recordFolder = Join-Path $package $script:ITLocalRecordFolder
        $null = [System.IO.Directory]::CreateDirectory($recordFolder)

        # App names: the IME logs the names only in the app list of a check-in, which rolls out of its logs soon after.
        # After the logs are copied, so a restart cannot take away history the package does not hold yet
        # (Update-ITLocalAppNameLog).
        Write-ITStatus 'Collection 2 of 6: making sure the IME logs name the apps.' -Kind Phase
        Write-Progress -Activity 'Collecting diagnostics on this device' -Status 'Making sure the IME logs name the apps' -PercentComplete 97
        $appNames = $null
        try {
            $imeItem = @($items | Where-Object { [string](Get-ITPropertyValue $_ 'path') -like '*\IntuneManagementExtension\Logs\*' }) | Select-Object -First 1
            $logFolder = $null
            if ($imeItem -and $run.Outcomes.ContainsKey([int]$imeItem.number) -and $run.Outcomes[[int]$imeItem.number].outcome -eq 'Collected') {
                $logFolder = @(Get-ChildItem -LiteralPath $package -Directory -ErrorAction Stop | Where-Object { $_.Name.StartsWith("($($imeItem.number)) FoldersFiles ", [System.StringComparison]::Ordinal) } | ForEach-Object { $_.FullName }) | Select-Object -First 1
            }
            $appNames = Update-ITLocalAppNameLog -LogFolder $logFolder -LiveFolder (Join-Path $run.Folder.ProgramData 'Microsoft\IntuneManagementExtension\Logs') -Root $run.Folder.ProgramData -WorkPath $work -Elevated $account.Elevated -Skip:$SkipAppNameRefresh
        }
        catch {
            $appNames = [ordered]@{ state = 'NotRefreshed'; restartedUtc = $null; listSeconds = $null; files = @(); reason = "The app names could not be checked: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
            Write-Warning $appNames.reason
        }

        # The device details the analysis reads, from WMI, in place of msinfo32 (Get-ITLocalDeviceInfo). Each class is
        # read on its own; a class that fails, or a file that cannot be written, is recorded and shown, and the
        # collection goes on.
        Write-Progress -Activity 'Collecting diagnostics on this device' -Status 'Reading the device details from WMI' -PercentComplete 98
        $deviceInfo = [ordered]@{ written = $false; file = $null; summary = $null; reason = $null; errors = @() }
        Write-ITStatus 'Collection 3 of 6: reading the device details from WMI (computer, Windows, BIOS, services).' -Kind Phase
        try {
            $details = Get-ITLocalDeviceInfo -Account $account -ModuleVersion $moduleVersion
            $deviceInfo.summary = $details.Summary
            $deviceInfo.errors = @($details.Errors)
            foreach ($failed in $details.Errors) { Write-Warning "The device details from WMI class $($failed.class) could not be read: $($failed.message)" }
            Write-ITLocalRecord -Path (Join-Path $recordFolder 'device.json') -Record $details.Document
            $deviceInfo.written = $true
            $deviceInfo.file = 'device.json'
            Write-Verbose "Device details: $($details.Summary)"
        }
        catch {
            $deviceInfo.reason = "device.json could not be written: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
            # The record folder is this run's own and new, so a device.json in it is a part this run wrote: never kept.
            $partial = Join-Path $recordFolder 'device.json'
            try { if ([System.IO.File]::Exists($partial)) { [System.IO.File]::Delete($partial) } }
            catch { $deviceInfo.reason += " The part written could not be removed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
            Write-Warning $deviceInfo.reason
        }

        # What Delivery Optimization reports (Get-ITLocalDeliveryOptimization, the collector's reader). As with the device
        # details: a cmdlet that fails is recorded and shown, and the collection goes on.
        Write-Progress -Activity 'Collecting diagnostics on this device' -Status 'Reading Delivery Optimization' -PercentComplete 98
        $delivery = [ordered]@{ written = $false; file = $null; summary = $null; reason = $null; errors = @() }
        try {
            $deliveryRead = Get-ITLocalDeliveryOptimization
            $delivery.summary = $deliveryRead.Summary
            $delivery.errors = @($deliveryRead.Errors)
            foreach ($failed in $deliveryRead.Errors) { Write-Warning "Delivery Optimization's part '$($failed.part)' could not be read: $($failed.message)" }
            Write-ITLocalRecord -Path (Join-Path $recordFolder 'delivery-optimization.json') -Record $deliveryRead.Document
            $delivery.written = $true
            $delivery.file = 'delivery-optimization.json'
            Write-ITStatus "  Delivery Optimization: $($deliveryRead.Summary)"
        }
        catch {
            $delivery.reason = "delivery-optimization.json could not be written: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
            $partial = Join-Path $recordFolder 'delivery-optimization.json'
            try { if ([System.IO.File]::Exists($partial)) { [System.IO.File]::Delete($partial) } }
            catch { $delivery.reason += " The part written could not be removed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
            Write-Warning $delivery.reason
        }

        # Who is a local administrator (Get-ITLocalAdministrator), with the same handling of a part that fails.
        Write-Progress -Activity 'Collecting diagnostics on this device' -Status 'Reading the local administrators' -PercentComplete 98
        $administrators = [ordered]@{ written = $false; file = $null; summary = $null; reason = $null; errors = @() }
        try {
            $administratorRead = Get-ITLocalAdministrator
            $administrators.summary = $administratorRead.Summary
            $administrators.errors = @($administratorRead.Errors)
            foreach ($failed in $administratorRead.Errors) { Write-Warning "The local administrators' part '$($failed.part)' could not be read: $($failed.message)$(if ($failed.part -eq 'accountEvents' -and -not $account.Elevated) { ' The Security log needs an elevated session.' })" }
            Write-ITLocalRecord -Path (Join-Path $recordFolder 'administrators.json') -Record $administratorRead.Document
            $administrators.written = $true
            $administrators.file = 'administrators.json'
            Write-ITStatus "  Local administrators: $($administratorRead.Summary)"
        }
        catch {
            $administrators.reason = "administrators.json could not be written: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
            $partial = Join-Path $recordFolder 'administrators.json'
            try { if ([System.IO.File]::Exists($partial)) { [System.IO.File]::Delete($partial) } }
            catch { $administrators.reason += " The part written could not be removed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
            Write-Warning $administrators.reason
        }

        # How BitLocker protects each drive (Get-ITLocalBitLocker), the same way.
        Write-Progress -Activity 'Collecting diagnostics on this device' -Status 'Reading how the drives are encrypted' -PercentComplete 98
        $bitLocker = [ordered]@{ written = $false; file = $null; summary = $null; reason = $null; errors = @() }
        try {
            $bitLockerRead = Get-ITLocalBitLocker
            $bitLocker.summary = $bitLockerRead.Summary
            $bitLocker.errors = @($bitLockerRead.Errors)
            foreach ($failed in $bitLockerRead.Errors) { Write-Warning "$(if ($failed.part -eq 'volumes') { 'How the drives are encrypted could not be read' } elseif ($failed.part -eq 'tasks') { 'The scheduled tasks of BitLocker could not be read' } elseif ($failed.part -like 'HKLM\*') { "The BitLocker policy in $($failed.part) could not be read" } else { "Part of how drive $($failed.part) is encrypted could not be read" }): $($failed.message)$(if (-not $account.Elevated) { ' It needs an elevated session.' })" }
            Write-ITLocalRecord -Path (Join-Path $recordFolder 'bitlocker.json') -Record $bitLockerRead.Document
            $bitLocker.written = $true
            $bitLocker.file = 'bitlocker.json'
            Write-ITStatus "  BitLocker: $($bitLockerRead.Summary)"
        }
        catch {
            $bitLocker.reason = "bitlocker.json could not be written: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
            $partial = Join-Path $recordFolder 'bitlocker.json'
            try { if ([System.IO.File]::Exists($partial)) { [System.IO.File]::Delete($partial) } }
            catch { $bitLocker.reason += " The part written could not be removed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
            Write-Warning $bitLocker.reason
        }

        # Four records Intune's list has nothing for (27 December 2026), each read the same way as the ones above: the
        # computer's certificates (Get-ITLocalCertificate), the Windows Hello for Business policy keys
        # (Get-ITLocalHelloPolicy), what a hybrid join leaves on the device, with the domain join log beside it
        # (Get-ITLocalHybridJoin), and the updates Windows offers (Get-ITLocalWindowsUpdate).
        Write-Progress -Activity 'Collecting diagnostics on this device' -Status 'Reading the certificates, the Windows Hello policy, the hybrid join and the offered updates' -PercentComplete 98
        $identityParts = [ordered]@{}
        foreach ($reader in @(
                @{ Field = 'certificates'; File = 'certificates.json'; Label = 'The computer''s certificates'; Read = { Get-ITLocalCertificate } },
                @{ Field = 'windowsHello'; File = 'hello.json'; Label = 'The Windows Hello for Business policy'; Read = { Get-ITLocalHelloPolicy } },
                @{ Field = 'hybridJoin'; File = 'hybrid-join.json'; Label = 'The hybrid join'; Read = { Get-ITLocalHybridJoin } },
                @{ Field = 'windowsUpdate'; File = 'windows-update.json'; Label = 'The updates Windows offers'; Read = { Get-ITLocalWindowsUpdate } })) {
            $part = [ordered]@{ written = $false; file = $null; summary = $null; reason = $null; errors = @() }
            # The files this reader may leave in the record folder, removed again when it fails part-way.
            $recordFiles = @($reader.File) + @(if ($reader.Field -eq 'hybridJoin') { 'netsetup.log' })
            try {
                $read = & $reader.Read
                $part.summary = $read.Summary
                $part.errors = @($read.Errors)
                foreach ($failed in $read.Errors) { Write-Warning "$($reader.Label): '$($failed.part)' could not be read: $($failed.message)" }
                if ($reader.Field -eq 'hybridJoin' -and $null -ne $read.Log) {
                    $stream = New-Object System.IO.FileStream((Join-Path $recordFolder 'netsetup.log'), [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                    try { $stream.Write($read.Log, 0, $read.Log.Length) } finally { $stream.Dispose() }
                }
                Write-ITLocalRecord -Path (Join-Path $recordFolder $reader.File) -Record $read.Document
                $part.written = $true
                $part.file = $reader.File
                Write-ITStatus "  $($read.Summary)"
            }
            catch {
                $part.reason = "$($reader.File) could not be written: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
                foreach ($leftover in $recordFiles) {
                    $partial = Join-Path $recordFolder $leftover
                    try { if ([System.IO.File]::Exists($partial)) { [System.IO.File]::Delete($partial) } }
                    catch { $part.reason += " The part written could not be removed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
                }
                Write-Warning $part.reason
            }
            $identityParts[$reader.Field] = $part
        }

        $endpoint = [ordered]@{ ran = $false; file = $null; summary = $null; reason = $null; notes = @() }
        if ($SkipEndpointTest) { $endpoint.reason = '-SkipEndpointTest was used.'; Write-ITStatus 'Collection 4 of 6: the endpoint test is skipped (-SkipEndpointTest).' -Kind Phase }
        else {
            Write-ITStatus 'Collection 4 of 6: testing the Microsoft endpoints Intune and Autopilot need (DNS, TCP, TLS, HTTP).' -Kind Phase
            Write-Progress -Activity 'Collecting diagnostics on this device' -Status 'Testing the Microsoft endpoints' -PercentComplete 99
            try {
                $deviceTest = Import-ITDeviceTest
                # The proxy read is isolated: when netsh cannot be run or read, the test still runs, directly, and its
                # proxy record says why (the test's Get-ITProxySetting writes the error, with mode Unknown).
                try {
                    $proxyRun = Invoke-ITLocalProcess -RelativePath 'System32\netsh.exe' -ArgumentList @('winhttp', 'show', 'proxy') -OutputPath (Join-Path $work 'endpoint-proxy.txt') -WorkingDirectory $work -TempPath $ownTemp -TimeoutSeconds 60
                    if ($proxyRun.TimedOut) { throw 'netsh did not finish within 60 seconds and was ended' }
                    $encoding = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
                    $proxyText = $encoding.GetString([System.IO.File]::ReadAllBytes((Join-Path $work 'endpoint-proxy.txt')))
                    $proxy = [pscustomobject]@{ Text = $proxyText; ExitCode = $proxyRun.ExitCode; Error = $null }
                }
                catch {
                    $proxy = [pscustomobject]@{ Text = ''; ExitCode = 1; Error = (Format-ITFoundValue $_.Exception.GetBaseException().Message 300) }
                    Write-Verbose "The WinHTTP proxy could not be read: $($proxy.Error)"
                }
                $now = [datetime]::UtcNow
                $test = Invoke-ITLocalEndpointTest -Module $deviceTest -Proxy $proxy -ModuleVersion $moduleVersion -Now $now -Account $account
                $connectivity = Join-Path $recordFolder 'connectivity'
                $null = [System.IO.Directory]::CreateDirectory($connectivity)
                $relative = 'connectivity/{0}.json' -f $now.ToString("yyyyMMdd'T'HHmmss'Z'", [cultureinfo]::InvariantCulture)
                $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes((ConvertTo-Json -InputObject $test.Document -Depth 6))
                $stream = New-Object System.IO.FileStream((Join-Path $recordFolder $relative.Replace('/', '\')), [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
                $results = @($test.Document.results)
                $count = { param($o) @($results | Where-Object { $_.outcome -eq $o }).Count }
                $endpoint.ran = $true
                $endpoint.file = $relative
                $endpoint.summary = '{0} reached, {1} failed, {2} not tested, in {3:N1} s; WinHTTP proxy {4}.' -f (& $count 'Success'), (& $count 'Failed'), (& $count 'NotTested'), ($test.Document.durationMs / 1000), $test.Document.proxy.mode
                $endpoint.notes = @($test.Faults | Select-Object -First 20 | ForEach-Object { Format-ITFoundValue $_ 300 })
                Write-Verbose "Endpoint test: $($endpoint.summary)"
                Write-ITStatus "  Endpoints: $($endpoint.summary)"
            }
            catch {
                $endpoint.reason = "The endpoint test could not run: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
                Write-Warning $endpoint.reason
            }
        }
        Write-Progress -Activity 'Collecting diagnostics on this device' -Completed

        $record = [ordered]@{
            schemaVersion = 1
            mode          = 'Local'
            tool          = 'New-IntuneDiagnosticPackage'
            moduleVersion = $moduleVersion
            listDate      = $list.ListDate
            startedUtc    = $started.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [cultureinfo]::InvariantCulture)
            finishedUtc   = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [cultureinfo]::InvariantCulture)
            account       = $account.Account
            elevated      = $account.Elevated
            timeZoneId    = [System.TimeZoneInfo]::Local.Id
            windows       = [Environment]::OSVersion.Version.ToString()
            powerShell    = $PSVersionTable.PSVersion.ToString()
            options       = [ordered]@{ skipEndpointTest = [bool]$SkipEndpointTest; includeDism = [bool]$IncludeDism; includeMsInfo = [bool]$IncludeMsInfo; includeEnergyReport = [bool]$IncludeEnergyReport; includePing = [bool]$IncludePing; includeAutopilot = [bool]$IncludeAutopilot; includeTpm = [bool]$IncludeTpm; skipAppNameRefresh = [bool]$SkipAppNameRefresh; keepFolder = [bool]$KeepFolder; zip = [bool]$Zip }
            deviceInfo    = $deviceInfo
            deliveryOptimization = $delivery
            localAdministrators = $administrators
            bitLocker     = $bitLocker
            certificates  = $identityParts.certificates
            windowsHello  = $identityParts.windowsHello
            hybridJoin    = $identityParts.hybridJoin
            windowsUpdate = $identityParts.windowsUpdate
            appNames      = $appNames
            endpointTest  = $endpoint
            items         = $outcomes.ToArray()
        }
        # Without results.xml nothing in the package can be told from anything else. Without the record of the collection
        # the package is still read, so the run goes on and says what is missing.
        try { Write-ITLocalManifest -Path (Join-Path $package 'results.xml') -Outcome $outcomes.ToArray() }
        catch { & $fail "What was collected could not be listed in results.xml, so the package cannot be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" 'ManifestNotWritten' WriteError }
        try { Write-ITLocalRecord -Path (Join-Path $recordFolder 'collection.json') -Record $record }
        catch { Write-Warning "The record of this collection (collection.json) could not be written, so the package does not say how it was made, and what only the record holds is missing: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }

        $kept = New-Object 'System.Collections.Generic.List[string]'
        if (-not $keep) { Write-ITStatus 'Collection 5 of 6: nothing is kept (give -Zip, -KeepFolder or -OutputPath to keep the package).' -Kind Phase }
        if ($KeepFolder) {
            Write-ITStatus "Collection 5 of 6: keeping the package as a folder in '$outputFolder'." -Kind Phase
            try { $kept.Add((Save-ITLocalPackage -Source $package -OutputFolder $outputFolder -Name $name)); Write-ITStatus "  Kept '$($kept[$kept.Count - 1])'." -Kind Success }
            catch { Write-Error -Message "The package folder could not be kept: $($_.Exception.GetBaseException().Message)" -Category WriteError -ErrorId 'KeepFolderFailed' }
        }
        if ($Zip) {
            Write-ITStatus "Collection 5 of 6: keeping the package as a ZIP in '$outputFolder'." -Kind Phase
            try { $kept.Add((Save-ITLocalPackage -Source $package -OutputFolder $outputFolder -Name $name -Zip)); Write-ITStatus "  Kept '$($kept[$kept.Count - 1])'." -Kind Success }
            catch { Write-Error -Message "The package ZIP could not be kept: $($_.Exception.GetBaseException().Message)" -Category WriteError -ErrorId 'ZipFailed' }
        }
        if ($Redact -and $reports -and $kept.Count) { Write-Warning "-Redact covers the report only. The package kept in '$outputFolder' is not redacted: do not share it in place of the report." }
        $read = $(if ($kept.Count) { $kept[0] } else { $package })
        Write-ITStatus 'Collection 6 of 6: reading the package to make its summary.' -Kind Phase
        $summary = Get-IntuneDiagnosticSummary -Path $read
        Write-ITStatus "Collection finished in $(Format-ITStatusSeconds $totalClock.ElapsedMilliseconds)." -Kind Success
        $collectionMs = $runClock.ElapsedMilliseconds
        if ($summary -and -not $kept.Count) {
            # Read from the private folder, which is removed below and whose name holds no time.
            $summary.Path = $null
            $summary.CollectedAtUtc = [datetime]::SpecifyKind($started.AddTicks(-($started.Ticks % [timespan]::TicksPerSecond)), [System.DateTimeKind]::Utc)
        }
        if ($reports) {
            Write-ITStatus "Analysing what was collected, for the report (mode $($chosenMode.Text))." -Kind Phase
            $report = New-ITLocalReport -PackagePath $read -TempPath $temp.Path -Folder $reportFolder -Name (Get-ITReportFileName -Computer $computer -StartedUtc $started -Mode $chosenMode.Names -Redact:$Redact) -Mode $chosenMode.Names -NoVersionCheck:$NoVersionCheck -NoRelaunch:$NoRelaunch -Redact:$Redact
            if ($report.Path) { Write-ITStatus "The report is kept as '$($report.Path)'." -Kind Success }
            else { Write-ITStatus 'No report was written (see the error).' -Kind Failure }
        }
        elseif ($forPipeline) { Write-ITStatus 'The package goes to Invoke-IntuneTroubleshooter, which makes the analysis.' }
    }
    finally {
        Write-Progress -Activity 'Collecting diagnostics on this device' -Completed
        Remove-ITTempFolder -TempFolder $temp
    }
    if ($summary) { $summary | Add-Member -NotePropertyName 'ReportPath' -NotePropertyValue $(if ($null -ne $report -and $report.Path) { $report.Path } else { $null }) }
    $summary
    if ($null -ne $report) {
        if ($report.Path) {
            if ($opening.Open) { Open-ITReport -Path $report.Path -Private }
            elseif ($opening.Reason) { Write-ITStatus "The report is not opened: $($opening.Reason)." -Kind Warning }
        }
    }
    # How long it all took, as the last line: before the report's errors, which stop here with -ErrorAction Stop.
    if ($null -ne $collectionMs) {
        $parts = @("collection $(Format-ITStatusDuration $collectionMs)")
        if ($null -ne $report) { $parts += "analysis and report $(Format-ITStatusDuration ($runClock.ElapsedMilliseconds - $collectionMs))" }
        Write-ITStatus "Finished in $(Format-ITStatusDuration $runClock.ElapsedMilliseconds): $($parts -join ', ')." -Kind Summary
    }
    if ($null -ne $report) {
        # After the summary and the report, so neither is lost with -ErrorAction Stop.
        foreach ($problem in $report.Problems) { $PSCmdlet.WriteError($problem) }
    }
}
