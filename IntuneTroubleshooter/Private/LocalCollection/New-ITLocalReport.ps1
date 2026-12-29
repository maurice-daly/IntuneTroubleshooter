function Get-ITReportFolder {
    <#
    .SYNOPSIS
        The folder New-IntuneDiagnosticPackage writes its reports to: IntuneTroubleshooter\Reports in the common
        application data folder (C:\ProgramData), or the folder tests set in $script:ITSettings.
    .DESCRIPTION
        On a Mac the command runs as the signed-in account, which cannot write to a folder of the whole Mac: the folder
        is IntuneTroubleshooter/Reports in that account's own application data (~/Library/Application Support).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    if ($script:ITSettings['ReportFolder']) { return [string]$script:ITSettings['ReportFolder'] }
    if (-not (Test-ITWindowsHost)) { return (Join-Path (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) 'IntuneTroubleshooter') 'Reports') }
    Join-Path -Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) -ChildPath 'IntuneTroubleshooter\Reports'
}

function Get-ITReportFileName {
    <#
    .SYNOPSIS
        The name of a local run's report: IntuneReport-<computer>-<yyyyMMddTHHmmssZ>.html, with the modes before the time
        when they limit it. The time is the start of the collection in UTC, as in the name of a kept package, so the two
        can be matched, and names sort by time. The name of a redacted report holds no computer:
        IntuneReport-Redacted-<yyyyMMddTHHmmssZ>.html.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Computer, [Parameter(Mandatory)][datetime] $StartedUtc, [Parameter(Mandatory)][string[]] $Mode, [switch] $Redact)
    if ($Redact) { $Computer = 'Redacted' }
    $limit = $(if ($Mode -contains 'All') { '' } else { "$($Mode -join '-')-" })
    'IntuneReport-{0}-{1}{2}.html' -f $Computer, $limit, $StartedUtc.ToString("yyyyMMdd'T'HHmmss'Z'", [cultureinfo]::InvariantCulture)
}

function New-ITLocalReport {
    <#
    .SYNOPSIS
        Analyses the package New-IntuneDiagnosticPackage has just collected, and keeps the HTML report in the report
        folder.
    .DESCRIPTION
        Runs Invoke-IntuneTroubleshooter as a step of the collection: no second introduction, and it does not open the
        report. That command writes the report in the run's private temporary folder, and only a finished report is
        copied to the report folder, as a kept ZIP is (Save-ITLocalFile): a new file, checked for links, that only the
        account of the run, SYSTEM and Administrators can read. A name that is taken (two runs that started in the same
        second) gets a number.

        Nothing here throws. Every error is returned in Problems, so the caller can return its summary first and write
        the errors after it, also with -ErrorAction Stop.
    .OUTPUTS
        An object with Path (the report, or empty) and Problems (ErrorRecord).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-IntuneDiagnosticPackage asks ShouldProcess.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $PackagePath,
        [Parameter(Mandatory)][string] $TempPath,
        [Parameter(Mandatory)][string] $Folder,
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string[]] $Mode,
        [AllowNull()][AllowEmptyString()][string] $MacLapsAccount,
        [switch] $NoVersionCheck,
        [switch] $NoRelaunch,
        [switch] $Redact
    )
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $path = $null
    $staged = Join-Path $TempPath $Name
    $before = $script:ITStepOfCommand
    $script:ITStepOfCommand = $true
    $more = @{}
    if ($MacLapsAccount) { $more['MacLapsAccount'] = $MacLapsAccount }
    try {
        # The errors it writes are taken from its output (2>&1), not from -ErrorVariable, which also holds errors that
        # were handled inside it. The result itself is not returned: the report holds it.
        Invoke-IntuneTroubleshooter -Path $PackagePath -Mode $Mode -ReportPath $staged -NoOpen -NoVersionCheck:$NoVersionCheck -NoRelaunch:$NoRelaunch -Redact:$Redact @more -ErrorAction Continue 2>&1 |
            ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $problems.Add($_) } }
    }
    catch { $problems.Add($_) }
    finally { $script:ITStepOfCommand = $before }

    if ([System.IO.File]::Exists($staged)) {
        try {
            $base = [System.IO.Path]::GetFileNameWithoutExtension($Name)
            $target = $Name
            for ($number = 2; [System.IO.File]::Exists((Join-Path $Folder $target)); $number++) { $target = "$base-$number.html" }
            $path = Save-ITLocalFile -Source $staged -OutputFolder $Folder -Name $target -What 'report'
        }
        catch {
            $exception = New-Object System.IO.IOException("The report could not be kept in '$Folder': $($_.Exception.GetBaseException().Message)", $_.Exception)
            $problems.Add((New-Object System.Management.Automation.ErrorRecord($exception, 'ReportNotKept', 'WriteError', $Folder)))
        }
    }
    elseif ($problems.Count -eq 0) {
        $exception = New-Object System.InvalidOperationException('The analysis ended without a report and without an error.')
        $problems.Add((New-Object System.Management.Automation.ErrorRecord($exception, 'ReportNotMade', 'NotSpecified', $Folder)))
    }
    [pscustomobject]@{ Path = $path; Problems = $problems.ToArray() }
}

function Test-ITPipelineAnalysis {
    <#
    .SYNOPSIS
        Whether an Invoke-IntuneTroubleshooter further down the same pipeline waits for this command's package.
    .DESCRIPTION
        The begin blocks of a pipeline run before New-IntuneDiagnosticPackage collects, and Invoke-IntuneTroubleshooter
        leaves its place there ($script:ITPipelineAnalysis). It counts only when it fits this pipeline (the same command
        line of the session, the same script, the same length, a later place), so one left by a pipeline that was stopped
        does not turn off the report of a later run.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][System.Management.Automation.InvocationInfo] $Invocation)
    $waiting = $script:ITPipelineAnalysis
    $null -ne $waiting -and $waiting.HistoryId -eq $Invocation.HistoryId -and $waiting.ScriptName -eq $Invocation.ScriptName -and
    $waiting.Length -eq $Invocation.PipelineLength -and $Invocation.PipelinePosition -lt $waiting.Position
}
