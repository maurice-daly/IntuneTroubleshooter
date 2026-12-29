function Export-IntuneTroubleshooterReport {
    <#
    .SYNOPSIS
        Writes the HTML report, and optionally a PDF, of an analysis result.
    .DESCRIPTION
        Takes the result of Invoke-IntuneTroubleshooter from the pipeline, or a result saved with its -JsonPath, and
        writes one self-contained HTML file: the module's report page with the result embedded as data. The page loads
        nothing from anywhere, has a content security policy that blocks all network access, and shows every value from
        the package as text. It opens in the device's time zone (as the package gives it), with a switch to UTC.

        With -PdfPath it also prints the page to PDF with headless Microsoft Edge, or Google Chrome when Edge is not
        installed: the shorter printed report (device details, the issue map, the summary, findings with their key log
        lines, the timeline). Without either browser the HTML is still written, with an error for the PDF.

        To show whether a newer version of this module exists, it asks the PowerShell Gallery once, sending the module
        name only (no device, package, tenant or user data), and waits at most 5 seconds. -NoVersionCheck turns that
        off. A check that cannot be made never stops the report: the page says the check was not made, and why.

        The report holds the package's own names, IDs and log lines. Handle it as you would the package, or give -Redact
        to write tokens in place of what names a person, a device or your organisation. A saved result gives the same
        report data as the result object it was saved from. A result saved by a newer version of the module with a new
        major schema version cannot be read; update the module. An older result, or one with parts missing, is written
        as it is, and the page shows what it holds.

        Returns the files written.
    .PARAMETER InputObject
        The result of Invoke-IntuneTroubleshooter (IntuneTroubleshooter.AnalysisResult). Accepts pipeline input; one
        result per report.
    .PARAMETER JsonPath
        A result saved with Invoke-IntuneTroubleshooter -JsonPath.
    .PARAMETER Path
        The HTML file to write. An existing file is not replaced unless -Force is given.
    .PARAMETER PdfPath
        Also prints the report to this PDF file, with headless Microsoft Edge or, without it, Google Chrome. An existing
        file is not replaced unless -Force is given.

        The report itself loads nothing, but the browser may try its own background traffic while it prints. The module
        turns off what it can and blocks name lookups and proxies; Edge can still try to send UDP traffic to a fixed IPv6
        address for its experimentation service, which needs no name lookup and carries nothing from the report. Leave out
        -PdfPath to start no browser at all.
    .PARAMETER Redact
        Writes the report, and the PDF, from a redacted copy of the result, to share with somebody outside your
        organisation. The result itself, and the JSON file it came from, are not changed. In the files, user names,
        display names, mail addresses, device names, serial numbers, SIDs, the IDs of the tenant, the device and
        accounts, IP and MAC addresses, Wi-Fi names, the name of the organisation in the fields and settings that hold
        it, its own domains and servers, its support contacts and sign-in messages, user names in paths, the names of
        files that a policy or the antivirus blocked, and passwords, keys and tokens are replaced by tokens such as
        DEVICE-0001 and user0001: one value has the same token all through the report. The Autopilot hardware hash and
        the Windows product ID are taken out.

        The names and Intune IDs of apps, scripts, policies and profiles stay, because without them nobody can say what
        failed. Such a name can hold the name of your organisation or of a person. So can the value of a setting: only
        settings that are known to hold such a name have their value replaced.

        Values are found by where they stand and by their form, so something in free text can be missed: read the file
        before you share it. When a value that should be gone is still found, or the redaction fails, no file is
        written, and the error names the kind of value and the place, never the value.

        The report of a result that was saved with -Redact always says that it is redacted, also without this switch.
    .PARAMETER Force
        Replaces the files at -Path and -PdfPath if they exist.
    .PARAMETER NoVersionCheck
        Does not ask the PowerShell Gallery for a newer version; the report says the check was turned off.
    .EXAMPLE
        Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DeviceLogs.zip | Export-IntuneTroubleshooterReport -Path C:\Diagnostics\report.html

        Analyses a package and writes its HTML report.
    .EXAMPLE
        Export-IntuneTroubleshooterReport -JsonPath C:\Diagnostics\analysis.json -Path C:\Diagnostics\report.html -PdfPath C:\Diagnostics\report.pdf

        Writes the HTML and PDF reports of a result saved earlier with Invoke-IntuneTroubleshooter -JsonPath.
    .EXAMPLE
        $result | Export-IntuneTroubleshooterReport -Path .\report.html -NoVersionCheck -Force

        Writes the report without asking the PowerShell Gallery for a newer version, replacing report.html.
    .EXAMPLE
        Export-IntuneTroubleshooterReport -JsonPath C:\Diagnostics\analysis.json -Path C:\Diagnostics\to-share.html -Redact

        Writes a report to share of a result saved earlier: names of people, devices and the organisation are tokens in it.
    .OUTPUTS
        System.IO.FileInfo
    .LINK
        Invoke-IntuneTroubleshooter
    #>
    [CmdletBinding(DefaultParameterSetName = 'Object')]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Object', ValueFromPipeline)]
        [AllowNull()]
        [object] $InputObject,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $JsonPath,

        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [ValidateNotNullOrEmpty()]
        [string] $PdfPath,

        [switch] $Force,

        [switch] $NoVersionCheck,

        [switch] $Redact
    )
    begin {
        $ready = $false
        $count = 0
        try {
            $Path = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
            if ($PdfPath) { $PdfPath = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PdfPath) }
            if ($JsonPath) { $JsonPath = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonPath) }
        }
        catch {
            $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($_.Exception, 'PathNotValid', 'InvalidArgument', $Path)))
            return
        }
        $problem = Test-ITReportPath -Paths ([ordered]@{ JsonPath = $JsonPath; Path = $Path; PdfPath = $PdfPath }) -Check 'Path', 'PdfPath' -Force:$Force
        if ($null -ne $problem) { $PSCmdlet.WriteError($problem); return }
        $ready = $true
    }
    process {
        if (-not $ready) { return }
        $count++
        if ($count -gt 1) {
            $exception = New-Object System.ArgumentException("Only one result can be written to '$Path'; this result was not written. Write each result to its own file.")
            $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($exception, 'MoreThanOneResult', 'InvalidArgument', $Path)))
            return
        }
        $result = $InputObject
        $source = 'The input'
        if ($PSCmdlet.ParameterSetName -eq 'Json') {
            $source = "'$JsonPath'"
            Write-ITStatus "Reading the saved result '$JsonPath'." -Kind Phase
            try { $result = Read-ITReportResult -Path $JsonPath }
            catch {
                $exception = $_.Exception
                $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($exception, [string]$exception.Data['ITErrorId'], [string]$exception.Data['ITCategory'], $JsonPath)))
                return
            }
        }
        $check = Test-ITReportResult -InputObject $result -Source $source
        if ($null -ne $check.Error) { $PSCmdlet.WriteError($check.Error); return }
        if ($check.Warning) { Write-Warning $check.Warning }
        $outcome = Export-ITReportFile -Result $result -HtmlPath $Path -PdfPath $PdfPath -Force:$Force -NoVersionCheck:$NoVersionCheck -Redact:$Redact
        foreach ($file in $outcome.Files) { $file }
        foreach ($record in $outcome.Errors) { $PSCmdlet.WriteError($record) }
    }
}
