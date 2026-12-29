function Get-ITPackageArtifact {
    <#
    .SYNOPSIS
        Pairs a package's items with its manifest entries and identifies each from the artifact catalogue.
    .DESCRIPTION
        Item '(n)' is paired with the nth entry in results.xml and identified by the entry's text, never by n
        (ADR-0003). The item's name decides whether data is present: 'No Results' means not collected, and a failing
        HRESULT alone does not.

        Returns Artifacts (records holding the public artifact object, the listing item and the catalogue entry),
        Limitations, ManifestFound, and LocalRecord: the listing item 'IntuneTroubleshooter-LocalCollection' that
        New-IntuneDiagnosticPackage writes into a package it collected on the device, or nothing. Returns nothing in
        Artifacts when the listing is not a diagnostic package.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Listing)

    $limitations = New-Object 'System.Collections.Generic.List[string]'
    # What the listing could not read (folders it could not list, a results.xml it could not open).
    foreach ($problem in (Get-ITPropertyValue $Listing 'Problems')) { if ($problem) { $limitations.Add($problem) } }

    # Item names look like '(64) FoldersFiles ...' or '(8) No Results - Error [0x80070001] RegistryKey ...'. Any word is
    # taken as the type, so an item of a type this module does not know is still paired with its results.xml entry
    # (and shown as unrecognised) rather than reported missing; the HRESULT is taken as written and checked below.
    $namePattern = '^\((?<n>\d+)\) (?<none>No Results - Error \[(?<hr>[^\]]*)\] )?(?<type>[A-Za-z]+) (?<what>.+)$'
    $byNumber = @{}
    # Items not paired by number: those not named as above, and those whose number an earlier item already has.
    $other = New-Object 'System.Collections.Generic.List[object]'
    $unnamed = New-Object 'System.Collections.Generic.List[object]'
    $repeated = New-Object 'System.Collections.Generic.List[object]'
    # The record New-IntuneDiagnosticPackage writes into a package it collected on the device (ADR-0020). It is not an
    # item of the collection, so it is returned apart and never paired with results.xml or reported as unnamed.
    $localRecord = $null
    foreach ($item in $Listing.Items) {
        if ($item.Name -ceq $script:ITLocalRecordFolder) { $localRecord = $item; continue }
        $match = [regex]::Match($item.Name, $namePattern)
        $number = 0
        if ($match.Success -and [int]::TryParse($match.Groups['n'].Value, [ref] $number) -and $byNumber.ContainsKey($number)) {
            $other.Add($item)
            $repeated.Add($item)
        }
        elseif ($match.Success -and [int]::TryParse($match.Groups['n'].Value, [ref] $number)) {
            $hresult = $null
            if ($match.Groups['hr'].Success) {
                $hresult = ConvertTo-ITHResult -Text $match.Groups['hr'].Value
                if ($null -eq $hresult) { $limitations.Add("The item '$(Format-ITFoundValue $item.Name 300)' has an HRESULT '$(Format-ITFoundValue $match.Groups['hr'].Value)' that is not a recognised number.") }
            }
            $byNumber[$number] = [pscustomobject]@{
                Item    = $item
                Absent  = $match.Groups['none'].Success
                Type    = $match.Groups['type'].Value
                What    = $match.Groups['what'].Value
                HResult = $hresult
            }
        }
        else {
            $other.Add($item)
            $unnamed.Add($item)
        }
    }
    if ($unnamed.Count) {
        $names = @($unnamed | Select-Object -First 3 | ForEach-Object { "'$(Format-ITFoundValue $_.Name 300)'" }) -join ', '
        $limitations.Add("$($unnamed.Count) item(s) are not named '(<number>) <type> <request>', so they could not be paired with results.xml: $names$(if ($unnamed.Count -gt 3) { ', ...' }).")
    }
    if ($repeated.Count) {
        $names = @($repeated | Select-Object -First 3 | ForEach-Object { "'$(Format-ITFoundValue $_.Name 300)'" }) -join ', '
        $limitations.Add("$($repeated.Count) item(s) have a number that an earlier item already has, so only the first item with each number was paired with results.xml: $names$(if ($repeated.Count -gt 3) { ', ...' }).")
    }

    $entries = @()
    if ($Listing.Manifest) {
        try {
            $entries = @(ConvertFrom-ITManifest -Xml $Listing.Manifest)
            if ($entries.Count -eq 0) { $limitations.Add('results.xml has no entries with an HRESULT, the form this module reads, so items could not be identified.') }
            foreach ($entry in $entries) {
                if ($null -eq $entry.HResult -and $null -ne $entry.HResultText) {
                    $limitations.Add("results.xml entry $($entry.Number) ($(Format-ITFoundValue $entry.Type)) has an HRESULT '$(Format-ITFoundValue $entry.HResultText)' that is not a recognised number.")
                }
            }
        }
        catch { $limitations.Add("results.xml could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)") }
    }
    else { $limitations.Add('results.xml was not found, so items could not be identified.') }

    $records = New-Object 'System.Collections.Generic.List[object]'
    if ($entries.Count -eq 0 -and $byNumber.Count -eq 0) {
        return [pscustomobject]@{ Artifacts = $records.ToArray(); Limitations = $limitations.ToArray(); ManifestFound = [bool]$Listing.Manifest; LocalRecord = $localRecord }
    }

    $newRecord = {
        param($Number, $Type, $Request, $HResult, $Item, [bool] $Absent)
        $known = $null
        if ($Type) { $known = Resolve-ITCatalogEntry -Type $Type -Request $Request }
        $status = $(if (-not $Item) { 'Missing' } elseif ($Absent) { 'NotCollected' } else { 'Collected' })
        $hasData = $status -eq 'Collected'
        $artifact = [pscustomobject]@{
            PSTypeName  = 'IntuneTroubleshooter.Artifact'
            Number      = $Number
            Type        = $Type
            Status      = $status
            Category    = $(if ($known) { $known.category } else { 'Unrecognised' })
            Description = $(if ($known) { $known.description })
            Request     = $Request
            ItemName    = $(if ($Item) { $Item.Name })
            FileCount   = $(if ($hasData) { $Item.FileCount } else { 0 })
            SizeBytes   = $(if ($hasData) { $Item.SizeBytes } else { [long]0 })
            HResult     = $HResult
        }
        [pscustomobject]@{ Artifact = $artifact; Item = $(if ($hasData) { $Item }); Catalog = $known }
    }

    $used = @{}
    foreach ($entry in $entries) {
        $found = $byNumber[$entry.Number]
        if ($found -and $found.Type -eq $entry.Type) {
            $used[$entry.Number] = $true
            $records.Add((& $newRecord $entry.Number $entry.Type $entry.Request $entry.HResult $found.Item $found.Absent))
        }
        else {
            if ($found) { $limitations.Add("The item '$(Format-ITFoundValue $found.Item.Name 300)' has type '$(Format-ITFoundValue $found.Type)', but results.xml entry $($entry.Number) is '$(Format-ITFoundValue $entry.Type)', so they were not paired.") }
            $records.Add((& $newRecord $entry.Number $entry.Type $entry.Request $entry.HResult $null $false))
        }
    }
    # Items the manifest does not explain.
    foreach ($number in ($byNumber.Keys | Sort-Object)) {
        if ($used.ContainsKey($number)) { continue }
        $found = $byNumber[$number]
        $records.Add((& $newRecord $number $found.Type $found.What $found.HResult $found.Item $found.Absent))
    }
    foreach ($item in $other) { $records.Add((& $newRecord $null $null $item.Name $null $item $false)) }

    $missing = @($records | Where-Object { $_.Artifact.Status -eq 'Missing' }).Count
    if ($missing -gt 0) { $limitations.Add("$missing item(s) listed in results.xml are not in the package.") }
    if ($Listing.UnsafeEntries.Count -gt 0) {
        $limitations.Add("$($Listing.UnsafeEntries.Count) archive entr$(if ($Listing.UnsafeEntries.Count -eq 1) { 'y' } else { 'ies' }) with unsafe names were ignored.")
    }

    [pscustomobject]@{ Artifacts = $records.ToArray(); Limitations = $limitations.ToArray(); ManifestFound = [bool]$Listing.Manifest; LocalRecord = $localRecord }
}

function ConvertTo-ITHResult {
    <#
    .SYNOPSIS
        An HRESULT as '0x' and eight lower-case hex digits, from the forms packages write it in: signed decimal
        ('-2147024893', results.xml), unsigned decimal, or hex ('0x80070003', item names). Nothing for anything else.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string] $Text)
    $value = ([string]$Text).Trim()
    $signed = 0
    $unsigned = [uint32]0
    $styles = [System.Globalization.NumberStyles]::Integer
    $culture = [cultureinfo]::InvariantCulture
    if ($value -match '^-[0-9]+$' -and [int]::TryParse($value, $styles, $culture, [ref] $signed)) { return '0x{0:x8}' -f $signed }
    if ($value -match '^[0-9]+$' -and [uint32]::TryParse($value, $styles, $culture, [ref] $unsigned)) { return '0x{0:x8}' -f $unsigned }
    if ($value -match '^0[xX][0-9a-fA-F]{1,8}$') { return '0x{0:x8}' -f [Convert]::ToUInt32($value.Substring(2), 16) }
}

function Get-ITCollectionTime {
    <#
    .SYNOPSIS
        Reads the collection time from a package name such as 'DiagLogs-<device>-20261126T095111Z', as UTC.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)
    $stamp = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $text = [regex]::Match((Split-Path -Path $Path -Leaf), '\d{8}T\d{6}Z').Value
    if ($text -and [datetime]::TryParseExact($text, "yyyyMMdd'T'HHmmss'Z'", [cultureinfo]::InvariantCulture, $styles, [ref] $stamp)) {
        [datetime]::SpecifyKind($stamp, [System.DateTimeKind]::Utc)
    }
}
