function Invoke-IntuneTroubleshooter {
    <#
    .SYNOPSIS
        Analyses an Intune diagnostic package and returns what went wrong, where, and how sure that is.
    .DESCRIPTION
        Reads a ZIP from Intune's Collect diagnostics action, the folder it was extracted to, or a package that
        New-IntuneDiagnosticPackage collected on the device, and follows the deployment flows in it: Win32 and Microsoft
        Store apps, line-of-business (MSI) apps, platform scripts, remediations, policy (CSP) settings, compliance
        readings, Windows Update, the IME check-in, MDM sync, enrollment, Autopilot with the Enrollment Status Page, and
        Autopilot device preparation.

        It returns one result object (IntuneTroubleshooter.AnalysisResult, schema in SchemaVersion). Findings each carry
        a severity, a confidence (Confirmed, High confidence, Possible), whether the problem is still present, what
        happened, why it matters, likely causes, recommendations, Microsoft references, and the records that prove it.
        IssueMaps draws the main issue, and the others, as a route through the flow's steps, with "No evidence" where the
        logs do not cover a step. Applications, Scripts and Updates list each deployment with its outcome and the step it
        reached; Coverage says which sources and flows were read, and which could not be. A cause known only from
        timing is never more than Possible, and comes with the further checks to make.

        Facts holds the device and collection facts of the report headline (make, model, connection, who collected the
        package), the settings applied from Intune, the services Intune depends on, and the network facts. Their
        findings (a setting that failed, a service that is disabled) are also among Findings, with a state, so they
        count and can be the main issue; one about the same setting as a policy finding is folded into it.

        The analysis is offline and rule-based: the rules are data in the module (Data/IssueFlows.json and
        Data/AnalysisRules.json, versions in DataVersions). Nothing is sent anywhere, and nothing in the package is run.
        The result holds the package's own names, IDs and log lines, so handle it as you would the package. With -Redact
        the files it writes hold tokens in place of what names a person, a device or your organisation.

        It starts with an introduction: what it is about to do, the files it writes, which PowerShell does the work, and
        the estimated time for the chosen mode. The introduction and the status lines after it are not output; 6>$null hides
        them.

        With -ReportPath it also writes the HTML report, one self-contained page that loads nothing, opens it when it is
        finished (-NoOpen leaves it closed), and with -PdfPath writes
        the shorter report printed to PDF with headless Microsoft Edge (or Google Chrome); see
        Export-IntuneTroubleshooterReport, which writes the same report from a result. Writing a report asks the
        PowerShell Gallery once whether a newer version of this module exists, sending only the module name;
        -NoVersionCheck turns that off. A report or PDF that cannot be written is an error, and the result is still
        returned.

        In Windows PowerShell 5.1 the command runs itself in PowerShell 7 when a trusted PowerShell 7 is installed,
        which reads the logs in parallel; -NoRelaunch keeps it in the current session. The result is the same in both.
    .PARAMETER Path
        The diagnostic ZIP, the folder it was extracted to, or the package folder or ZIP of New-IntuneDiagnosticPackage.
        Accepts the output of New-IntuneDiagnosticPackage and Get-IntuneDiagnosticSummary, and files from Get-ChildItem,
        from the pipeline.
    .PARAMETER Mode
        Which flows to follow, one mode or several: All (the default), Applications, Scripts, Policies, Updates, Agent,
        Enrollment or Setup, for a package from Windows and from a Mac. IME and Autopilot are the Windows names of Agent and
        Setup and work for both; the report of a Mac then says Agent and Setup. Anything but All also limits the report: the pages the chosen modes do not need are left
        out, as are the facts and findings behind them, and the report says so.
        On Windows, Setup (or Autopilot) also makes the Autopilot flows candidates for the main issue whatever their age.
    .PARAMETER MacLapsAccount
        The name of the local administrator account Intune creates on a Mac during Automated Device Enrollment (macOS
        LAPS), as it is in the enrollment profile, for example 'Admin' or '{{serialNumber}}-admin'. A package never holds
        that name, so without it the report cannot say whether an administrator made during Setup Assistant is that
        account. With it, the account is shown as expected when it was also made at that moment, on a Mac enrolled that way;
        an account with the same name that was made later is still a finding. {{serialNumber}} is filled in from the package;
        for the other variables of Intune, give the name as it is on the Mac. It changes nothing in a package from
        Windows, and a warning says so.
    .PARAMETER JsonPath
        Also writes the result as JSON (UTF-8) to this file. The JSON is the same, byte for byte, in Windows PowerShell 5.1
        and PowerShell 7, apart from Run (the timings of the run). An existing file is not replaced unless -Force is given.
    .PARAMETER ReportPath
        Also writes the HTML report to this file, and opens it when it is finished. An existing file is not replaced
        unless -Force is given.
    .PARAMETER NoOpen
        Does not open the HTML report. It is never opened where nobody can see it (a service, a scheduled task,
        PowerShell started with -NonInteractive) or as SYSTEM. It opens in the default browser without administrator
        rights, also from an elevated session.
    .PARAMETER PdfPath
        Also prints the report to this PDF file, with headless Microsoft Edge or, without it, Google Chrome. Works with or
        without -ReportPath. An existing file is not replaced unless -Force is given.

        The report itself loads nothing, but the browser may try its own background traffic while it prints. The module
        turns off what it can and blocks name lookups and proxies; Edge can still try to send UDP traffic to a fixed IPv6
        address for its experimentation service, which needs no name lookup and carries nothing from the report. Leave out
        -PdfPath to start no browser at all.
    .PARAMETER NoVersionCheck
        Does not ask the PowerShell Gallery for a newer version when writing a report; the report says the check was
        turned off.
    .PARAMETER Redact
        Writes the files at -ReportPath, -PdfPath and -JsonPath from a redacted copy, to share with somebody outside
        your organisation. The result this command returns is not redacted, and neither is the package. In the files,
        user names, display names, mail addresses, device names, serial numbers, SIDs, the IDs of the tenant, the device
        and accounts, IP and MAC addresses, Wi-Fi names, the name of the organisation in the fields and settings that
        hold it, its own domains and servers, its support contacts and sign-in messages, user names in paths, the names
        of files that a policy or the antivirus blocked, and passwords, keys and tokens are replaced by tokens such as
        DEVICE-0001 and user0001: one value has the same token in all of the files. The Autopilot hardware hash and the
        Windows product ID are taken out.

        The names and Intune IDs of apps, scripts, policies and profiles stay, because without them nobody can say what
        failed. Such a name can hold the name of your organisation or of a person. So can the value of a setting: only
        settings that are known to hold such a name have their value replaced.

        Values are found by where they stand and by their form, so something in free text can be missed: read the file
        before you share it. When a value that should be gone is still found, or the redaction fails, none of these
        files is written, and the error names the kind of value and the place, never the value.
    .PARAMETER Force
        Replaces the files at -JsonPath, -ReportPath and -PdfPath if they exist.
    .PARAMETER NoRelaunch
        Runs in the current session, also in Windows PowerShell 5.1.
    .EXAMPLE
        Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DiagLogs-PC01-20260115T101500Z.zip

        Shows the main issue, the counts of findings and deployments, and the package's limits.
    .EXAMPLE
        $result = Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DeviceLogs.zip
        $result.Findings | Format-Table
        $result.Applications | Where-Object Outcome -ne 'Installed'

        Lists the findings, then the app deployments that did not end installed.
    .EXAMPLE
        Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DeviceLogs.zip -Mode Applications -JsonPath C:\Diagnostics\analysis.json

        Follows the app flows only, and keeps the result as JSON.
    .EXAMPLE
        Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DeviceLogs.zip -Mode Applications, Updates -ReportPath C:\Diagnostics\report.html

        Writes a report on apps and updates only, and opens it.
    .EXAMPLE
        Invoke-IntuneTroubleshooter -Path ./MacDiagnostics.zip -MacLapsAccount '{{serialNumber}}-admin' -ReportPath ./report.html

        Reports on a package from a Mac, and says which administrator is the account Intune created.
    .EXAMPLE
        New-IntuneDiagnosticPackage -Zip -OutputPath C:\Diagnostics | Invoke-IntuneTroubleshooter

        Collects a package on this device, keeps it as a ZIP (without -Zip or -KeepFolder nothing is kept to analyse),
        then analyses it.
    .EXAMPLE
        New-IntuneDiagnosticPackage -Zip -OutputPath C:\Diagnostics | Invoke-IntuneTroubleshooter -ReportPath C:\Diagnostics\report.html

        Collects a package on this device, analyses it, and writes the HTML report to a file of your choice.
        New-IntuneDiagnosticPackage on its own also reports, to C:\ProgramData\IntuneTroubleshooter\Reports.
    .EXAMPLE
        Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DeviceLogs.zip -ReportPath C:\Diagnostics\report.html -PdfPath C:\Diagnostics\report.pdf -NoVersionCheck

        Writes the HTML report and the PDF, without asking the PowerShell Gallery for a newer version.
    .EXAMPLE
        $result = Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DeviceLogs.zip -ReportPath C:\Diagnostics\report.html -Redact

        Writes a report to share: names of people, devices and the organisation are tokens in it. $result still holds them.
    .OUTPUTS
        IntuneTroubleshooter.AnalysisResult
    .LINK
        https://learn.microsoft.com/intune/device-management/actions/collect-diagnostics
    #>
    [CmdletBinding()]
    [OutputType('IntuneTroubleshooter.AnalysisResult')]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        # Tab completes the modes of Data/AnalysisRules.json, so a mode added there needs no change here. The modes are
        # still checked when the command runs (UnknownMode). A completer must never throw into the prompt: when the
        # data cannot be read it offers nothing, and running the command gives the error (AnalysisDataNotReadable).
        [ArgumentCompleter({
                param($commandName, $parameterName, $wordToComplete, $commandAst, $fakeBoundParameters)
                $names = [string[]]@()
                # A completer's script block does not run in the module, so the private reader is called through it.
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

        [ValidateNotNullOrEmpty()]
        [string] $MacLapsAccount,

        [ValidateNotNullOrEmpty()]
        [string] $JsonPath,

        [ValidateNotNullOrEmpty()]
        [string] $ReportPath,

        [ValidateNotNullOrEmpty()]
        [string] $PdfPath,

        [switch] $NoOpen,

        [switch] $NoVersionCheck,

        [switch] $Redact,

        [switch] $Force,

        [switch] $NoRelaunch
    )
    begin {
        # What can be checked without the package is checked here, before anything in the pipeline has run: the files
        # to write and the mode. In "New-IntuneDiagnosticPackage ... | Invoke-IntuneTroubleshooter ..." this block runs
        # before the collection starts, so a file that exists or a mode that is not known stops the pipeline at once,
        # not after minutes of collecting (owner request, 21 December 2026). With input from the pipeline the error is
        # terminating, which is what stops the commands before this one; called on its own, the command writes the same
        # error as before and does nothing. The process block makes the same checks again: a file can appear meanwhile.
        $ready = $true
        $early = $null
        # Set in the process block when the HTML report was written; the end block then opens it, once.
        $reportToOpen = $null
        $chosenMode = $null
        $opening = Test-ITReportOpening -NoOpen:$NoOpen
        try {
            $earlyPaths = [ordered]@{ JsonPath = $null; ReportPath = $null; PdfPath = $null }
            foreach ($name in @($earlyPaths.Keys)) {
                $given = $PSBoundParameters[$name]
                if ($given) { $earlyPaths[$name] = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath([string]$given) }
            }
        }
        catch { $early = New-Object System.Management.Automation.ErrorRecord($_.Exception, 'PathNotValid', 'InvalidArgument', $given) }
        if ($null -eq $early) {
            # The mode names alone, without compiling the flows. When they cannot be read here, the process block reads
            # the data in full and reports it (AnalysisDataNotReadable).
            $modeNames = $null
            try { $modeNames = [string[]]@(Get-ITAnalysisModeName) } catch { Write-Verbose "The modes could not be read before the package: $($_.Exception.GetBaseException().Message)" }
            if ($null -ne $modeNames) { $chosenMode = Resolve-ITAnalysisMode -Mode $Mode -Names $modeNames }
            if ($null -ne $chosenMode -and $null -ne $chosenMode.Unknown) {
                $known = [string[]]@($modeNames)
                [Array]::Sort($known, [System.StringComparer]::Ordinal)
                $known = [string[]]@(@($known | Where-Object { $_ -ceq 'All' }) + @($known | Where-Object { $_ -cne 'All' }))
                $exception = New-Object System.ArgumentException("The mode '$($chosenMode.Unknown)' is not known. Modes: $($known -join ', ').")
                $early = New-Object System.Management.Automation.ErrorRecord($exception, 'UnknownMode', 'InvalidArgument', $chosenMode.Unknown)
            }
        }
        if ($null -eq $early -and $earlyPaths['JsonPath'] -and (Test-Path -LiteralPath $earlyPaths['JsonPath'] -PathType Leaf) -and -not $Force) {
            $exception = New-Object System.IO.IOException("'$($earlyPaths['JsonPath'])' exists. Use -Force to replace it.")
            $early = New-Object System.Management.Automation.ErrorRecord($exception, 'JsonFileExists', 'ResourceExists', $earlyPaths['JsonPath'])
        }
        if ($null -eq $early) { $early = Test-ITReportPath -Paths $earlyPaths -Check 'ReportPath', 'PdfPath' -Force:$Force }
        if ($null -ne $early) {
            $ready = $false
            if ($PSCmdlet.MyInvocation.ExpectingInput) {
                Write-ITStatus "Stopped before anything ran: $($early.Exception.Message)" -Kind Failure
                $PSCmdlet.ThrowTerminatingError($early)
            }
            $PSCmdlet.WriteError($early)
        }
        $fromPipeline = [bool]$PSCmdlet.MyInvocation.ExpectingInput
        $writesFile = [bool]($earlyPaths['JsonPath'] -or $earlyPaths['ReportPath'] -or $earlyPaths['PdfPath'])
        if ($ready -and $Redact -and -not $writesFile) { Write-Warning '-Redact changes nothing here: it is for the files of -ReportPath, -PdfPath and -JsonPath, and none was given. The result this command returns is not redacted.' }
        # A New-IntuneDiagnosticPackage in front of this command reads this when it starts, and leaves the report to it.
        $script:ITPipelineAnalysis = $(if ($ready -and $fromPipeline) { [pscustomobject]@{ Position = $MyInvocation.PipelinePosition; Length = $MyInvocation.PipelineLength; HistoryId = $MyInvocation.HistoryId; ScriptName = $MyInvocation.ScriptName } })
        # The introduction, before anything runs: with a collection in front, before the collection.
        if ($ready -and (Test-ITIntroduction)) {
            $rows = [ordered]@{}
            $zipBytes = [long]0
            if ($fromPipeline) { $rows['Package'] = 'From the pipeline. If it is collected now, that comes first and takes extra time.' }
            else {
                $rows['Package'] = $Path
                try {
                    $file = New-Object System.IO.FileInfo($PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
                    if ($file.Exists) { $zipBytes = $file.Length; $rows['Package'] = "$($file.FullName) ($(Format-ITMegabyte $zipBytes))" }
                }
                catch { Write-Verbose "The size of the package could not be read: $($_.Exception.GetBaseException().Message)" }
            }
            $rows['Mode'] = $(if ($null -ne $chosenMode) { $chosenMode.Text } else { $Mode -join ', ' })
            if ($earlyPaths['ReportPath']) { $rows['Report'] = "$($earlyPaths['ReportPath'])$(if ($opening.Open) { ' (opens when it is finished; -NoOpen leaves it closed)' })" }
            else { $rows['Report'] = 'None. Add -ReportPath <file.html> to write one.' }
            if ($earlyPaths['PdfPath']) { $rows['PDF'] = $earlyPaths['PdfPath'] }
            if ($earlyPaths['JsonPath']) { $rows['JSON'] = $earlyPaths['JsonPath'] }
            if ($Redact -and $writesFile) { $rows['Redacted'] = 'The files: names, addresses and IDs become tokens. Names of apps, scripts and policies stay. The result on the screen is not redacted.' }
            if ($earlyPaths['ReportPath'] -or $earlyPaths['PdfPath']) { $rows['Online'] = $(if ($NoVersionCheck) { 'Nothing (-NoVersionCheck).' } else { 'Asks the PowerShell Gallery for a newer module version (-NoVersionCheck turns it off).' }) }
            Write-ITIntroduction -What 'Reads an Intune diagnostic package and reports what went wrong on the device, where, and how sure that is.', 'Nothing in the package is run or changed, and nothing from it leaves this computer.' -Row $rows -Mode $(if ($null -ne $chosenMode) { $chosenMode.Names } else { $Mode }) -PerPackage:$fromPipeline -Pdf:([bool]$earlyPaths['PdfPath']) -NoRelaunch:$NoRelaunch -ZipBytes $zipBytes
        }
    }
    process {
        if (-not $ready) { return }
        # Paths are made full here: a relaunched PowerShell 7 starts in another folder, and PowerShell's current location
        # is not the process's.
        $parameters = @{}
        foreach ($key in $PSBoundParameters.Keys) { $parameters[$key] = $PSBoundParameters[$key] }
        try {
            $Path = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
            $parameters['Path'] = $Path
            if ($JsonPath) {
                $JsonPath = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonPath)
                $parameters['JsonPath'] = $JsonPath
            }
            if ($ReportPath) {
                $ReportPath = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)
                $parameters['ReportPath'] = $ReportPath
            }
            if ($PdfPath) {
                $PdfPath = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PdfPath)
                $parameters['PdfPath'] = $PdfPath
            }
        }
        catch {
            $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($_.Exception, 'PathNotValid', 'InvalidArgument', $Path)))
            return
        }
        # Whether this run writes the report is told from the file itself, so it is the same after a relaunch.
        $reportBefore = $(if ($ReportPath) { Get-ITFileStamp -Path $ReportPath })
        $relaunch = Invoke-ITRelaunch -CommandName $MyInvocation.MyCommand.Name -Parameters $parameters -NoRelaunch:$NoRelaunch
        if ($relaunch.Relaunched) {
            if ($ReportPath -and (Get-ITFileStamp -Path $ReportPath) -ne $reportBefore) { $reportToOpen = $ReportPath }
            return $relaunch.Output
        }

        try { $knowledge = Get-ITAnalysisKnowledge }
        catch {
            $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($_.Exception, 'AnalysisDataNotReadable', 'InvalidData', 'Data/IssueFlows.json, Data/AnalysisRules.json')))
            return
        }
        $chosenMode = Resolve-ITAnalysisMode -Mode $Mode -Names ([string[]]@($knowledge.Modes.Keys))
        if ($null -ne $chosenMode.Unknown) {
            $known = [string[]]@($knowledge.Modes.Keys)
            [Array]::Sort($known, [System.StringComparer]::Ordinal)
            $known = [string[]]@(@($known | Where-Object { $_ -ceq 'All' }) + @($known | Where-Object { $_ -cne 'All' }))
            $exception = New-Object System.ArgumentException("The mode '$($chosenMode.Unknown)' is not known. Modes: $($known -join ', ').")
            $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($exception, 'UnknownMode', 'InvalidArgument', $chosenMode.Unknown)))
            return
        }
        $jsonFull = $JsonPath
        if ($JsonPath) {
            if ((Test-Path -LiteralPath $jsonFull -PathType Leaf) -and -not $Force) {
                $exception = New-Object System.IO.IOException("'$jsonFull' exists. Use -Force to replace it.")
                $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($exception, 'JsonFileExists', 'ResourceExists', $jsonFull)))
                return
            }
        }
        # The report files are checked before the analysis, which can take minutes.
        $problem = Test-ITReportPath -Paths ([ordered]@{ JsonPath = $JsonPath; ReportPath = $ReportPath; PdfPath = $PdfPath }) -Check 'ReportPath', 'PdfPath' -Force:$Force
        if ($null -ne $problem) { $PSCmdlet.WriteError($problem); return }

        $session = $null
        try {
            try {
                $resolved = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName
                Write-Verbose "Reading '$resolved'."
                Write-ITStatus "Opening the package '$resolved' (PowerShell $($PSVersionTable.PSVersion), mode $($chosenMode.Text))." -Kind Phase
                $openClock = [Diagnostics.Stopwatch]::StartNew()
                $session = New-ITSession -Path $resolved
                Write-ITStatus "Package opened in $(Format-ITStatusSeconds $openClock.ElapsedMilliseconds)."
            }
            catch {
                $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($_.Exception, 'PackageNotReadable', 'InvalidData', $Path)))
                return
            }
            $result = $null
            # A package from a Mac has its own analysis (Invoke-ITMacAnalysis); the result has the same shape.
            $fromMac = Test-ITMacSession -Session $session
            if ($MacLapsAccount -and -not $fromMac) { Write-Warning "-MacLapsAccount is not used for '$resolved': the package is not from a Mac." }
            try { $result = $(if ($fromMac) { Invoke-ITMacAnalysis -Session $session -Mode $chosenMode.Names -Knowledge $knowledge -LapsAccount $MacLapsAccount } else { Invoke-ITAnalysis -Session $session -Mode $chosenMode.Names -Knowledge $knowledge }) }
            catch {
                $exception = New-Object System.InvalidOperationException("The analysis of '$resolved' failed: $($_.Exception.GetBaseException().Message)", $_.Exception)
                $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($exception, 'AnalysisFailed', 'NotSpecified', $Path)))
                return
            }
            # Empty values made by expressions that wrote nothing become real nulls, so the result survives the
            # PowerShell 7 relaunch and Export-Clixml without turning them into empty objects ({} in JSON).
            try { Clear-ITAutomationNull -InputObject $result }
            catch { Write-Warning "Some empty values in the result could not be set to null, so they may be saved as {} by Export-Clixml or after the PowerShell 7 relaunch: $($_.Exception.Message)" }
            # One redacted copy for all files, so a value has the same token in each. Without it nothing is written.
            $redaction = $null
            $redactionError = $null
            if ($Redact -and ($JsonPath -or $ReportPath -or $PdfPath)) {
                Write-ITStatus 'Redacting a copy of the result for the files.' -Kind Phase
                $redactedJson = $null
                try {
                    $redaction = Protect-ITAnalysisResult -InputObject $result
                    if ($JsonPath) {
                        $redactedJson = ConvertTo-ITAnalysisJson -InputObject $redaction.Result
                        Assert-ITRedacted -Map $redaction.Map -Json $redactedJson
                    }
                }
                catch {
                    $redactionError = New-Object System.Management.Automation.ErrorRecord($_.Exception, 'RedactionFailed', 'SecurityError', $Path)
                    Write-ITStatus 'No file was written: the redaction did not succeed (see the error).' -Kind Failure
                }
            }
            if ($JsonPath -and $null -eq $redactionError) {
                Write-ITStatus "Writing the result as JSON to '$jsonFull'."
                try {
                    $json = $(if ($null -ne $redaction) { $redactedJson } else { ConvertTo-ITAnalysisJson -InputObject $result })
                    $fileMode = $(if ($Force) { [System.IO.FileMode]::Create } else { [System.IO.FileMode]::CreateNew })
                    $stream = New-Object System.IO.FileStream($jsonFull, $fileMode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                    try {
                        $writer = New-Object System.IO.StreamWriter($stream, (New-Object System.Text.UTF8Encoding($false)))
                        try { $writer.Write($json) } finally { $writer.Dispose() }
                    }
                    finally { $stream.Dispose() }
                    Write-Verbose "Wrote the result as JSON to '$jsonFull'."
                }
                catch {
                    $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($_.Exception, 'JsonNotWritten', 'WriteError', $jsonFull)))
                }
            }
            $result
            # After the result, so a report that cannot be written never loses it.
            if ($null -ne $redactionError) { $PSCmdlet.WriteError($redactionError) }
            elseif ($ReportPath -or $PdfPath) {
                $outcome = Export-ITReportFile -Result $result -HtmlPath $ReportPath -PdfPath $PdfPath -Force:$Force -NoVersionCheck:$NoVersionCheck -Redact:$Redact -Redaction $redaction
                # The end block opens it, once, also when several packages were read.
                if ($ReportPath -and (Get-ITFileStamp -Path $ReportPath) -ne $reportBefore) { $reportToOpen = $ReportPath }
                foreach ($record in $outcome.Errors) { $PSCmdlet.WriteError($record) }
            }
            Write-ITStatus 'Done. Removing the temporary files of the package.' -Kind Success
        }
        finally {
            if ($null -ne $session) { Close-ITSession -Session $session }
        }
    }
    end {
        $script:ITPipelineAnalysis = $null
        if ($reportToOpen) {
            if ($opening.Open) { Open-ITReport -Path $reportToOpen }
            elseif ($opening.Reason) { Write-ITStatus "The report is not opened: $($opening.Reason)." -Kind Warning }
        }
    }
}
