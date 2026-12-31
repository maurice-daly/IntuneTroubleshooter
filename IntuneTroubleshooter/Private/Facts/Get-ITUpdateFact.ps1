function Get-ITUpdateFact {
    <#
    .SYNOPSIS
        Which updates Windows offered the device when the package was collected, when it last scanned, and its build.
    .DESCRIPTION
        From IntuneTroubleshooter-LocalCollection/windows-update.json (Local:WindowsUpdate, Get-ITLocalWindowsUpdate), which
        a package collected on the device from 27 December 2026 holds; Intune collects nothing like it. The build with its
        revision is taken from that file, else from MDMDiagReport.xml (SystemInformation/OSVersion).

        Evidence is Read (the list is whole), Partial (the file is there, but the list was not read or may lack updates;
        Reason says why) or NoEvidence (Reason says why). Only a list that was Read says what Windows does not offer.
        UpdateSource has its own Evidence and Reason: where updates come from (Get-ITUpdateSource). Findings are about that
        (ConvertTo-ITUpdateSourceFinding), and need -Settings.
    .PARAMETER Settings
        The applied settings (Get-ITAppliedSetting), for the update policies from Intune.
    .OUTPUTS
        IntuneTroubleshooter.UpdateFact.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Settings)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $name = 'Local:WindowsUpdate'
    $file = "$($script:ITLocalRecordFolder)/windows-update.json"
    $what = 'the list of updates Windows offers'
    $document = $null
    $present = $false
    $evidence = 'NoEvidence'
    $reason = $null
    try {
        $present = [bool]@(Get-ITSourceStatus -Session $Session -Name $name)[0].Present
        if ($present) {
            $document = Get-ITSourceData -Session $Session -Name $name
            foreach ($text in @(Get-ITPropertyList @(Get-ITSourceStatus -Session $Session -Name $name)[0] 'Errors')) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $name -Message ([string]$text) }
        }
    }
    catch { $present = $true; Add-ITFactProblem -List $problems -Area 'Updates' -Source $name -Message (Get-ITErrorText $_) }

    $offered = New-Object 'System.Collections.Generic.List[object]'
    $total = $null
    $scanned = $null
    $read = $null
    $build = $null
    $buildSource = $null
    if (-not $present) {
        $said = [string](Get-ITPropertyValue $(if ($Session.PSObject.Properties['LocalCollection']) { $Session.LocalCollection }) 'WindowsUpdate')
        $reason = $(if ($said) { "The package does not hold $what. The local collection recorded: $said" } else { "The package does not hold ${what}: Intune does not collect it. Packages collected with New-IntuneDiagnosticPackage do, from 27 December 2026." })
    }
    elseif ($document -isnot [System.Management.Automation.PSCustomObject]) { $evidence = 'Partial'; $reason = "windows-update.json could not be read, so $what is not known." }
    elseif ((Get-ITPropertyValue $document 'schemaVersion') -ne 1) {
        $evidence = 'Partial'
        $reason = "windows-update.json has a layout this version of the module does not read, so $what is not known."
        Add-ITFactProblem -List $problems -Area 'Updates' -Source $name -Message "windows-update.json has schemaVersion '$(Format-ITFoundValue (Get-ITPropertyValue $document 'schemaVersion'))', which this version of the module does not read." -Kind Unrecognised
    }
    else {
        $time = {
            param($Value, [string] $Field)
            $parsed = ConvertTo-ITUtcValue $Value
            if ($null -eq $parsed -and $Value) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $name -Message "$Field '$(Format-ITFoundValue $Value)' is not a time." -Kind Unrecognised }
            $parsed
        }
        $read = & $time (Get-ITPropertyValue $document 'capturedUtc') 'capturedUtc'
        $scan = Get-ITPropertyValue $document 'scan'
        $scanned = & $time (Get-ITPropertyValue $scan 'lastSuccessUtc') 'scan.lastSuccessUtc'
        $value = [string](Get-ITPropertyValue (Get-ITPropertyValue $document 'build') 'value')
        if ($value -match '^\d+\.\d+$') { $build = $value; $buildSource = $file }
        elseif ($value) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $name -Message "build.value '$(Format-ITFoundValue $value)' is not a build and its revision." -Kind Unrecognised }
        $list = Get-ITPropertyValue $document 'offered'
        $failed = [string](Get-ITPropertyValue $list 'error')
        $code = Get-ITPropertyValue $list 'resultCode'
        if ($failed) { $evidence = 'Partial'; $reason = "$($what.Substring(0, 1).ToUpperInvariant())$($what.Substring(1)) could not be read on the device: $(Format-ITFoundValue $failed 300)" }
        else {
            $total = Get-ITPropertyValue $list 'total'
            $unnamed = 0
            foreach ($item in @(Get-ITPropertyList $list 'items')) {
                $id = Get-ITGuidText ([string](Get-ITPropertyValue $item 'updateId'))
                $title = [string](Get-ITPropertyValue $item 'title')
                if (-not $id -and -not $title) { $unnamed++; continue }
                $offered.Add([pscustomobject]@{ Title = $title; UpdateId = $id; Revision = (Get-ITPropertyValue $item 'revision'); Type = [string](Get-ITPropertyValue $item 'type') })
            }
            if ($unnamed) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $name -Message "$unnamed offered update(s) have no ID and no title." -Kind Unrecognised }
            # orcSucceeded is 2; anything else, or fewer entries than were counted, can lack updates.
            # A total that is not a number is not compared (-as gives nothing for it): the list then counts as not complete.
            $count = $total -as [int]
            if ($null -ne $total -and $null -eq $count) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $name -Message "offered.total '$(Format-ITFoundValue $total)' is not a count of updates this module can read, so whether the list of offered updates is complete is not known." -Kind Unrecognised }
            if ($code -ne 2) { $evidence = 'Partial'; $reason = "Windows ended the search with result code $(Format-ITFoundValue $code), so $what may not be complete." }
            elseif ($null -eq $total -or $null -eq $count -or $offered.Count -ne $count) { $evidence = 'Partial'; $reason = "windows-update.json holds $($offered.Count) of $(Format-ITFoundValue $total) offered updates, so the list is not complete." }
            else { $evidence = 'Read' }
        }
    }
    if (-not $build) {
        try {
            $report = Get-ITSourceData -Session $Session -Name 'Xml:MDMDiagReport'
            if ($report -is [System.Xml.XmlDocument] -and $null -ne $report.DocumentElement) {
                $node = $report.DocumentElement.SelectSingleNode('SystemInformation/OSVersion')
                # '10.0.26300.9911': the build and its revision are the last two parts.
                if ($null -ne $node -and $node.InnerText.Trim() -match '^\d+\.\d+\.(\d+\.\d+)$') { $build = $Matches[1]; $buildSource = 'MDMDiagReport.xml (SystemInformation/OSVersion)' }
            }
        }
        # The Device facts report a file that cannot be read; here it only means that the build is not known.
        catch { Write-Verbose "The build could not be read from MDMDiagReport.xml: $(Get-ITErrorText $_)" }
    }
    $source = $null
    $findings = @()
    try {
        $source = Get-ITUpdateSource -Document $(if ((Get-ITPropertyValue $document 'schemaVersion') -eq 1) { $document }) -Settings $Settings -Build $build -Problems $problems
        if ($present -and $source.Evidence -eq 'NoEvidence' -and (Get-ITPropertyValue $document 'schemaVersion') -ne 1) { $source.Reason = 'windows-update.json could not be read, so where updates come from is not known.' }
        $findings = @(ConvertTo-ITUpdateSourceFinding -Source $source -ReadUtc $read -OfferedCount $(if ($evidence -eq 'Read') { $offered.Count }))
    }
    catch { Add-ITFactProblem -List $problems -Area 'Updates' -Source 'Data/Facts/Updates.json' -Message "Where updates come from could not be worked out: $(Get-ITErrorText $_)" }
    [pscustomobject]@{
        PSTypeName   = 'IntuneTroubleshooter.UpdateFact'
        Evidence     = $evidence
        Reason       = $reason
        Source       = $(if ($present) { $file })
        ReadUtc      = $read
        LastScanUtc  = $scanned
        OfferedTotal = $total
        Offered      = [object[]]$offered.ToArray()
        Build        = $build
        BuildSource  = $buildSource
        UpdateSource = $source
        Findings     = [object[]]$findings
        Problems     = [object[]]$problems.ToArray()
    }
}

function ConvertFrom-ITDriverList {
    <#
    .SYNOPSIS
        The drivers in the output of pnputil /enum-drivers: provider, class and version.
    .DESCRIPTION
        pnputil writes its labels in the language of Windows, so the lines are read by their place: a block holds a line
        with the class GUID, the class name is the line above it and the provider the line above that; the version is the
        first line after it that ends in a date and a version number.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $Text)
    if (-not $Text) { return }
    foreach ($block in [regex]::Split($Text, '(?:\r?\n[ \t]*){2,}')) {
        $lines = @($block -split '\r?\n' | Where-Object { $_.Trim() })
        for ($i = 2; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -notmatch ':\s*\{[0-9a-fA-F-]{36}\}\s*$') { continue }
            $values = @(foreach ($line in $lines[$i - 2], $lines[$i - 1]) { ($line -split ':', 2)[-1].Trim() })
            for ($j = $i + 1; $j -lt $lines.Count; $j++) {
                if ($lines[$j] -match ':\s*\S+\s+(\d+(?:\.\d+){1,3})\s*$') { [pscustomobject]@{ Provider = $values[0]; Class = $values[1]; Version = $Matches[1] }; break }
            }
            break
        }
    }
}
