function Export-ITReportFile {
    <#
    .SYNOPSIS
        Writes the HTML report of an analysis result, and the PDF printed from it; shared by Invoke-IntuneTroubleshooter
        and Export-IntuneTroubleshooterReport.
    .DESCRIPTION
        1. Asks the PowerShell Gallery for the newest version (Get-ITVersionCheck), unless -NoVersionCheck.
        2. Puts the envelope together (New-ITReportEnvelope). With -Redact, or when the result was redacted before, from
           the redacted copy (Protect-ITAnalysisResult), and the finished data is checked once more
           (Get-ITRedactionLeak). When that fails, no file is written.
        3. Writes the HTML to -HtmlPath (Write-ITReportHtml). With only -PdfPath, the HTML is written in a private
           temporary folder, printed and deleted.
        4. Prints the PDF to -PdfPath (ConvertTo-ITReportPdf).
        Nothing here throws: each step that fails becomes an error record with its own error ID and the path, and the
        steps after it that depend on it are not run. A PDF that fails leaves the HTML written.
    .PARAMETER Redact
        Write the report from a redacted copy of the result.
    .PARAMETER Redaction
        The answer of Protect-ITAnalysisResult for this result, when the caller has made it already.
    .OUTPUTS
        An object with Files (System.IO.FileInfo of each file written), Errors (ErrorRecord) and Envelope (the object
        from New-ITReportEnvelope, or empty).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Result,
        [string] $HtmlPath,
        [string] $PdfPath,
        [switch] $Force,
        [switch] $NoVersionCheck,
        [switch] $Redact,
        [AllowNull()] $Redaction
    )
    $files = [System.Collections.Generic.List[object]]::new()
    $errors = [System.Collections.Generic.List[object]]::new()
    $outcome = [pscustomobject]@{ Files = @(); Errors = @(); Envelope = $null }
    $toRecord = {
        param($ErrorRecord, [string] $DefaultId, [string] $DefaultTarget)
        $exception = $ErrorRecord.Exception
        $id = [string]$exception.Data['ITErrorId']
        $category = [System.Management.Automation.ErrorCategory]::NotSpecified
        if ($id) {
            $name = [string]$exception.Data['ITCategory']
            if ($name -and [Enum]::IsDefined([System.Management.Automation.ErrorCategory], $name)) { $category = [System.Management.Automation.ErrorCategory]$name }
            $target = $exception.Data['ITTarget']
            if (-not $target) { $target = $DefaultTarget }
        }
        else {
            $id = $DefaultId
            $category = [System.Management.Automation.ErrorCategory]::WriteError
            $exception = New-Object System.InvalidOperationException("$($exception.GetBaseException().Message)", $exception)
            $target = $DefaultTarget
        }
        $errors.Add((New-Object System.Management.Automation.ErrorRecord($exception, $id, $category, $target)))
    }
    if (-not $HtmlPath -and -not $PdfPath) { return $outcome }

    $check = $null
    if ($NoVersionCheck) { Write-ITStatus 'Report: the check for a newer module version is turned off (-NoVersionCheck).' }
    else { Write-ITStatus "Report: asking the PowerShell Gallery whether a newer module version exists (at most $($script:ITSettings['VersionCheckTimeoutSeconds']) s; -NoVersionCheck turns it off)." }
    try {
        $check = Get-ITVersionCheck -NoVersionCheck:$NoVersionCheck -TimeoutSeconds $script:ITSettings['VersionCheckTimeoutSeconds']
    }
    catch {
        # Get-ITVersionCheck does not throw; this is a fault in the module, kept as the reason the check was not made.
        $check = [ordered]@{ State = 'NotChecked'; Current = $null; Latest = $null; LatestPublishedUtc = $null; CheckedUtc = $null; Reason = "The version check failed: $($_.Exception.GetBaseException().Message)" }
        try { $check.Current = Get-ITModuleVersionText } catch { $check.Reason += " The module version could not be read: $($_.Exception.GetBaseException().Message)" }
    }
    if ($check.State -eq 'NotChecked' -and -not $NoVersionCheck) { Write-Verbose "The version check was not made: $($check.Reason)" }
    $target = $(if ($HtmlPath) { $HtmlPath } else { $PdfPath })
    Write-ITStatus 'Report: putting the report data together.' -Kind Phase
    try {
        # A result that says it is redacted (a saved one, opened again) is redacted and checked again, so the page never
        # says "Redacted" of a result that somebody changed.
        $marked = Get-ITPropertyValue $Result 'Redacted'
        if ($null -eq $Redaction -and ($Redact -or ($marked -is [bool] -and $marked))) {
            Write-ITStatus 'Report: redacting a copy of the result.'
            $Redaction = Protect-ITAnalysisResult -InputObject $Result
        }
        if ($null -ne $Redaction) {
            if ($check['Reason']) { $check['Reason'] = ConvertTo-ITRedactedText -Map $Redaction.Map -Text $check['Reason'] }
            $envelope = New-ITReportEnvelope -Result $Redaction.Result -VersionCheck $check -Redacted
            Assert-ITRedacted -Map $Redaction.Map -Json $envelope.Json.Replace($envelope.ProjectJson, '"Project":null')
            $outcome.Envelope = $envelope
        }
        else {
            $repaired = Repair-ITDeserializedNull -InputObject $Result
            if ($repaired) { Write-Verbose "The result came from another PowerShell process; $repaired empty values it had turned into empty objects were read as empty again." }
            $outcome.Envelope = New-ITReportEnvelope -Result $Result -VersionCheck $check
        }
    }
    catch {
        $problem = $_
        if (($Redact -or $null -ne $Redaction) -and -not $problem.Exception.Data['ITErrorId']) {
            # The message can quote a value that the redacted report must not hold, so only the type of the error is told.
            $problem = New-Object System.Management.Automation.ErrorRecord((New-ITReportException -Message "Nothing was written: the data of the redacted report could not be put together ($($_.Exception.GetBaseException().GetType().Name))." -ErrorId 'RedactionFailed' -Category SecurityError), 'RedactionFailed', 'SecurityError', $target)
        }
        & $toRecord $problem 'ReportDataNotMade' $target
        Write-ITStatus 'Report: nothing was written (see the error).' -Kind Failure
        $outcome.Errors = $errors.ToArray()
        return $outcome
    }

    $temp = $null
    try {
        $htmlTarget = $HtmlPath
        if (-not $htmlTarget) {
            try {
                $temp = New-ITTempFolder -Root $script:ITSettings['TempRoot']
                $htmlTarget = Join-Path $temp.Path 'report.html'
            }
            catch {
                & $toRecord $_ 'PdfNotWritten' $PdfPath
                $outcome.Errors = $errors.ToArray()
                return $outcome
            }
        }
        $html = $null
        try {
            $html = Write-ITReportHtml -DataJson $outcome.Envelope.Json -Path $htmlTarget -Force:($Force -or -not $HtmlPath)
            if ($HtmlPath) { $files.Add($html); Write-Verbose "Wrote the HTML report to '$HtmlPath'."; Write-ITStatus "Report: wrote the HTML report to '$HtmlPath'." -Kind Success }
        }
        catch { & $toRecord $_ 'ReportNotWritten' $htmlTarget; Write-ITStatus 'Report: the HTML report could not be written (see the error).' -Kind Failure }
        if ($PdfPath -and $null -ne $html) {
            Write-ITStatus "Report: printing the PDF with Microsoft Edge or Google Chrome, without a window (at most $($script:ITSettings['ReportBrowserTimeoutSeconds']) s)."
            try {
                $files.Add((ConvertTo-ITReportPdf -HtmlPath $html.FullName -PdfPath $PdfPath -Force:$Force -TimeoutSeconds $script:ITSettings['ReportBrowserTimeoutSeconds']))
                Write-Verbose "Wrote the PDF report to '$PdfPath'."
                Write-ITStatus "Report: wrote the PDF to '$PdfPath'." -Kind Success
            }
            catch { & $toRecord $_ 'PdfNotWritten' $PdfPath; Write-ITStatus 'Report: the PDF could not be written (see the error).' -Kind Failure }
        }
    }
    finally {
        if ($null -ne $temp) { Remove-ITTempFolder -TempFolder $temp }
    }
    $outcome.Files = $files.ToArray()
    $outcome.Errors = $errors.ToArray()
    $outcome
}

function Repair-ITDeserializedNull {
    <#
    .SYNOPSIS
        In a result that came back from another PowerShell process (the PowerShell 7 relaunch, or Import-Clixml), sets
        back to null the values that were empty when the result was made.
    .DESCRIPTION
        A property set from an expression that wrote nothing holds no value (AutomationNull), which the JSON writer
        writes as null. Export-Clixml writes it as an empty object instead, so after the relaunch such a value comes back
        as an empty 'Deserialized.System.Management.Automation.PSCustomObject', which would be written as {}.
        Invoke-IntuneTroubleshooter now sets those values to null before it returns the result (Clear-ITAutomationNull),
        so this finds nothing in its results; it stays for a result made by an earlier version, or by the analysis
        without that command, and saved with Export-Clixml. This finds those (no properties, that type name first) and sets them to null in place, in objects, dictionaries and
        lists. It does nothing to a result that was not deserialised (no type name starting with 'Deserialized.'),
        which is every result made in this process or read from a saved JSON file. An empty object without a type name
        of its own is taken as such a value: the analysis makes none (an empty dictionary comes back as a hashtable and
        is left alone). On a result of real size it takes 1.5 to 2 seconds.

        The order of keys in dictionaries is not restored: Export-Clixml turns an ordered dictionary into a hashtable.
    .OUTPUTS
        The number of values set to null.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()] $InputObject)
    if ($null -eq $InputObject -or $InputObject -is [string] -or $InputObject -is [ValueType]) { return 0 }
    $deserialised = @($InputObject.PSObject.TypeNames | Where-Object { $_.StartsWith('Deserialized.', [StringComparison]::Ordinal) }).Count -gt 0
    if (-not $deserialised) { return 0 }
    $isEmpty = {
        param($Value)
        $null -ne $Value -and $Value -isnot [string] -and $Value -isnot [ValueType] -and $Value -isnot [System.Collections.IEnumerable] -and
        $Value.PSObject.TypeNames.Count -gt 0 -and $Value.PSObject.TypeNames[0] -eq 'Deserialized.System.Management.Automation.PSCustomObject' -and
        @($Value.PSObject.Properties).Count -eq 0
    }
    $count = 0
    $visited = 0
    $pending = [System.Collections.Generic.Stack[object]]::new()
    $pending.Push($InputObject)
    while ($pending.Count -gt 0) {
        # A result has no cycles; this stops one that has (shared references can make one) instead of running forever.
        if (++$visited -gt 5000000) { throw 'The result could not be checked for empty values: it has more than 5,000,000 values, or a cycle.' }
        $item = $pending.Pop()
        if ($null -eq $item -or $item -is [string] -or $item -is [ValueType]) { continue }
        if ($item -is [System.Collections.IDictionary]) {
            foreach ($key in @($item.Keys)) {
                if (& $isEmpty $item[$key]) { $item[$key] = $null; $count++ } else { $pending.Push($item[$key]) }
            }
            continue
        }
        if ($item -is [System.Collections.IList]) {
            for ($index = 0; $index -lt $item.Count; $index++) {
                if (& $isEmpty $item[$index]) { $item[$index] = $null; $count++ } else { $pending.Push($item[$index]) }
            }
            continue
        }
        if ($item -is [System.Collections.IEnumerable]) { continue }
        foreach ($property in @($item.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' })) {
            if (& $isEmpty $property.Value) { $property.Value = $null; $count++ } else { $pending.Push($property.Value) }
        }
    }
    $count
}

function Test-ITReportPath {
    <#
    .SYNOPSIS
        Checks the file paths of a command before any work: no two of -Paths the same (full paths, compared without
        regard to case), and each one named in -Check not a folder, not an existing file unless -Force, and in a folder
        that exists. Returns an ErrorRecord for the first problem, or nothing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary] $Paths,
        [string[]] $Check = @(),
        [switch] $Force
    )
    $seen = @{}
    foreach ($name in @($Paths.Keys)) {
        $path = [string]$Paths[$name]
        if (-not $path) { continue }
        $key = $path.ToUpperInvariant()
        if ($seen.ContainsKey($key)) {
            $exception = New-Object System.ArgumentException("-$($seen[$key]) and -$name name the same file, '$path'.")
            return (New-Object System.Management.Automation.ErrorRecord($exception, 'ReportPathsTheSame', 'InvalidArgument', $path))
        }
        $seen[$key] = $name
    }
    foreach ($name in $Check) {
        $path = [string]$Paths[$name]
        if (-not $path) { continue }
        if ([System.IO.Directory]::Exists($path)) {
            $exception = New-Object System.ArgumentException("-$name '$path' is a folder; give the path of the file to write.")
            return (New-Object System.Management.Automation.ErrorRecord($exception, 'ReportPathIsFolder', 'InvalidArgument', $path))
        }
        if ([System.IO.File]::Exists($path) -and -not $Force) {
            $exception = New-Object System.IO.IOException("'$path' exists. Use -Force to replace it.")
            return (New-Object System.Management.Automation.ErrorRecord($exception, 'ReportFileExists', 'ResourceExists', $path))
        }
        $folder = [System.IO.Path]::GetDirectoryName($path)
        if ($folder -and -not [System.IO.Directory]::Exists($folder)) {
            $exception = New-Object System.IO.DirectoryNotFoundException("The folder of -$name '$path' does not exist.")
            return (New-Object System.Management.Automation.ErrorRecord($exception, 'ReportFolderNotFound', 'ObjectNotFound', $path))
        }
    }
}
