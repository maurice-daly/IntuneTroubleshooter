function ConvertFrom-ITMsInfoReport {
    <#
    .SYNOPSIS
        Reads the text report msinfo32 /report writes (MDMDiagnostics\msinfo32.log): the System Summary items and the
        Services table.
    .DESCRIPTION
        The report is two header lines ('System Information report written at: ...', 'System Name: ...'), then
        sections, each a line '[Name]' followed by a tab-separated table whose first row names the columns. The layout
        is Observed in the real packages, not documented. Labels are in the language of the device.

        Nothing is guessed:
        - A report with no '[System Summary]' section, or whose summary table does not start 'Item<tab>Value', is not
          recognised (Recognised false, with the reason in Warnings): it may be in another language.
        - The Services table is read only when its header names the columns this module reads (Display Name, Name, State,
          Start Mode). ServicesComplete is true only when another section follows it, so a report cut short while
          msinfo32 was writing, or truncated later, is not read as a complete list of services.
        - A row with fewer columns than the header is listed in Warnings and kept out.
        Every row keeps its line number (1-based, in the file as read) and its text, for evidence.

        Rows are read without a function call per row (DEVELOPING.md, performance).
    .OUTPUTS
        An object with SourceFile, WrittenAt and SystemName (as written), Sections (names in file order), Summary
        (label to an object with Value and Line), SummaryFound, Services, ServicesFound, ServicesComplete, Recognised and
        Warnings.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Labels are compared ordinally, as written.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string] $Text,
        [Parameter(Mandatory)][string] $SourceFile,
        [Parameter(Mandatory)] $Catalog
    )
    $labels = $Catalog.msinfo
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $summary = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $sections = New-Object 'System.Collections.Generic.List[string]'
    $writtenAt = $null
    $systemName = $null
    $lines = $Text.Replace("`r`n", "`n").Replace("`r", "`n").Split([char]"`n")

    $section = $null
    $header = $null
    $servicesFound = $false
    $servicesComplete = $false
    $summaryFound = $false
    $summaryHeaderOk = $false
    $short = 0
    $firstShort = $null
    $columns = $null
    $need = $null
    $servicesHeader = $null
    $template = [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.MsInfoService'
        DisplayName = $null
        Name        = $null
        State       = $null
        StartMode   = $null
        ServiceType = $null
        StartName   = $null
        Line        = 0
        Text        = $null
    }
    $writtenPrefix = $labels.header.writtenAt
    $namePrefix = $labels.header.systemName
    $services = @(
        for ($index = 0; $index -lt $lines.Length; $index++) {
            $line = $lines[$index]
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq [char]'[' -and $line.EndsWith(']')) {
                $name = $line.Substring(1, $line.Length - 2)
                if ($section -eq $labels.servicesSection) { $servicesComplete = $true }
                $section = $name
                $header = $null
                $sections.Add($name)
                if ($name -eq $labels.summarySection) { $summaryFound = $true }
                if ($name -eq $labels.servicesSection) { $servicesFound = $true }
                continue
            }
            if ($null -eq $section) {
                if ($null -eq $writtenAt -and $line.StartsWith($writtenPrefix, [System.StringComparison]::Ordinal)) { $writtenAt = $line.Substring($writtenPrefix.Length).Trim() }
                elseif ($null -eq $systemName -and $line.StartsWith($namePrefix, [System.StringComparison]::Ordinal)) { $systemName = $line.Substring($namePrefix.Length).Trim() }
                continue
            }
            if ($section -eq $labels.summarySection) {
                $cells = $line.Split([char]"`t")
                if ($null -eq $header) {
                    $header = $cells
                    $summaryHeaderOk = $cells.Length -ge 2 -and $cells[0] -eq 'Item' -and $cells[1] -eq 'Value'
                    continue
                }
                if ($cells.Length -ge 2) {
                    $label = $cells[0].Trim()
                    if ($label -and -not $summary.ContainsKey($label)) { $summary[$label] = [pscustomobject]@{ Value = $cells[1].Trim(); Line = $index + 1 } }
                }
                continue
            }
            if ($section -eq $labels.servicesSection) {
                $cells = $line.Split([char]"`t")
                if ($null -eq $header) {
                    $header = $cells
                    $servicesHeader = $cells
                    $columns = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
                    for ($c = 0; $c -lt $cells.Length; $c++) { if ($cells[$c]) { $columns[$cells[$c]] = $c } }
                    $need = -1
                    foreach ($column in 'Display Name', 'Name', 'State', 'Start Mode') {
                        if ($null -eq $columns[$column]) { $need = $null; break }
                        if ($columns[$column] -gt $need) { $need = $columns[$column] }
                    }
                    continue
                }
                if ($null -eq $need) { continue }
                if ($cells.Length -le $need) {
                    $short++
                    if ($null -eq $firstShort) { $firstShort = $index + 1 }
                    continue
                }
                $row = $template.PSObject.Copy()
                $row.DisplayName = $cells[$columns['Display Name']]
                $row.Name = $cells[$columns['Name']]
                $row.State = $cells[$columns['State']]
                $row.StartMode = $cells[$columns['Start Mode']]
                if ($null -ne $columns['Service Type'] -and $cells.Length -gt $columns['Service Type']) { $row.ServiceType = $cells[$columns['Service Type']] }
                if ($null -ne $columns['Start Name'] -and $cells.Length -gt $columns['Start Name']) { $row.StartName = $cells[$columns['Start Name']] }
                $row.Line = $index + 1
                $row.Text = $line.TrimEnd([char]"`t")
                $row
            }
        }
    )
    $servicesHeaderOk = $null -ne $need
    $recognised = $true
    if (-not $summaryFound) {
        $recognised = $false
        $warnings.Add("$SourceFile has no '[$($labels.summarySection)]' section$(if ($sections.Count) { " (sections found: $(Format-ITFoundValue (($sections | Select-Object -First 5) -join ', ')))" }); it may be in another language or not a msinfo32 report.")
    }
    elseif (-not $summaryHeaderOk) {
        $recognised = $false
        $warnings.Add("The '[$($labels.summarySection)]' table of $SourceFile does not start with the columns Item and Value.")
    }
    if ($servicesFound -and -not $servicesHeaderOk) {
        $warnings.Add("The '[$($labels.servicesSection)]' table of $SourceFile does not have the columns Display Name, Name, State and Start Mode$(if ($null -ne $servicesHeader) { " (found: $(Format-ITFoundValue (($servicesHeader | Where-Object { $_ }) -join ', ')))" }), so its services were not read.")
    }
    if ($servicesFound -and -not $servicesComplete) {
        $warnings.Add("The '[$($labels.servicesSection)]' section is the last in $SourceFile, so the report may have been cut short and the list of services may be incomplete.")
    }
    if ($short) { $warnings.Add("$short row(s) of the services table in $SourceFile have fewer columns than its header and were not read; the first is line $firstShort.") }

    [pscustomobject]@{
        PSTypeName       = 'IntuneTroubleshooter.MsInfoReport'
        SourceFile       = $SourceFile
        WrittenAt        = $writtenAt
        SystemName       = $systemName
        Sections         = $sections.ToArray()
        Summary          = $summary
        SummaryFound     = $summaryFound -and $summaryHeaderOk
        Services         = [object[]]$services
        ServicesFound    = $servicesFound -and $servicesHeaderOk
        ServicesComplete = $servicesFound -and $servicesHeaderOk -and $servicesComplete
        Recognised       = $recognised
        Warnings         = $warnings.ToArray()
    }
}
