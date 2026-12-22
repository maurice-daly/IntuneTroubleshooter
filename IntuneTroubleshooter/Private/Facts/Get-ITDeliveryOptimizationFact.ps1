function Get-ITDeliveryOptimizationFact {
    <#
    .SYNOPSIS
        Delivery Optimization on the device: how it is configured, where this month's downloads came from, what is in its
        cache, and the errors in its log.
    .DESCRIPTION
        Everything here is what Windows' own DeliveryOptimization cmdlets reported on the device
        (Read-ITDeliveryOptimization): Local:DeliveryOptimization in a package collected with New-IntuneDiagnosticPackage,
        Supplement:DeliveryOptimization in an Autopilot collector ZIP. The last file taken is used. A package from Intune
        without a collector ZIP has none: Evidence is NoEvidence and Reason says so. What such a package does hold is the
        Delivery Optimization policies, in Settings (area DeliveryOptimization), and the app content downloaded through
        it, in Apps, which the analysis fills (Get-ITDeliveryOptimizationDownload). PolicyMode is the download mode the
        policy DODownloadMode sets, whatever the evidence: what Intune asked for, not what the device reported.

        Data/Facts/DeliveryOptimization.json says what each mode, provider, setting and error code means.

        - HTTP and the cache server. Microsoft documents that a file's BytesFromHTTP includes BytesFromCacheServer, so
          the cache's bytes are taken out to give the bytes from the original source (Cdn). The month's HTTP figure is
          read the same way, as DoctorDO does; Microsoft does not say so for it.
        - Errors are the entries the service logged as errors, grouped by code. A code Microsoft does not document has no
          meaning here and Documented is false. An error in the log is not a failed download: a healthy test computer
          logged hundreds in ten days (Observed), so no finding is made from it.
        - A cmdlet that failed when the package was collected is a problem naming it, with its message; the other parts are
          still used. A mode, provider or number that is not as documented is Unrecognised, with what was found.
    .OUTPUTS
        IntuneTroubleshooter.DeliveryOptimizationFacts: Evidence (Read, Partial or NoEvidence), Reason, Source,
        CapturedUtc, Snapshots, Mode, PolicyMode, Config, Month, Cache, Files, Errors, Apps (empty until the analysis fills it),
        NotRead, References, Problems.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        # The settings facts (Get-ITAppliedSetting), for the policy; nothing when they could not be made.
        [AllowNull()] $Settings
    )
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $result = [ordered]@{
        PSTypeName = 'IntuneTroubleshooter.DeliveryOptimizationFacts'
        Evidence = 'NoEvidence'; Reason = $null; Source = $null; CapturedUtc = $null; Snapshots = 0
        Mode = $null; PolicyMode = $null; Config = [object[]]@(); Month = $null; Cache = $null; Files = $null; Errors = $null; Apps = $null
        NotRead = [object[]]@(); References = $null; Problems = [object[]]@()
    }
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name DeliveryOptimization }
    catch {
        Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source 'Data/Facts/DeliveryOptimization.json' -Message (Get-ITErrorText $_)
        $result.Reason = 'The Delivery Optimization data file could not be read.'
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $result.References = Get-ITPropertyValue $catalog 'references'
    $odd = New-Object 'System.Collections.Generic.List[string]'
    foreach ($setting in (Get-ITPropertyValue $Settings 'Settings')) {
        if ($null -eq $setting -or $setting.Area -ne 'DeliveryOptimization' -or $setting.Setting -ne 'DODownloadMode' -or "$($setting.ValueDisplay)" -eq '') { continue }
        $result.PolicyMode = New-ITDeliveryMode -Value $setting.ValueDisplay -Catalog $catalog -ProviderLabel ([string]$setting.WinningSource) -FromPolicy $true -Note $odd
        break
    }
    foreach ($message in $odd) { Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source 'the policy DODownloadMode' -Message $message -Kind Unrecognised }
    $policyProblems = $problems.Count

    # The last file each kind of collection took, in the order the session gives; of the two, the one taken later.
    $file = $null
    foreach ($name in 'Supplement:DeliveryOptimization', 'Local:DeliveryOptimization') {
        try {
            $read = Get-ITSourceData -Session $Session -Name $name
            $last = $null
            foreach ($item in $read) { if ($null -ne $item) { $last = $item; $result.Snapshots++ } }
            if ($null -ne $last -and ($null -eq $file -or $null -eq $file.CapturedUtc -or $last.CapturedUtc -gt $file.CapturedUtc)) { $file = $last }
            $status = @(Get-ITSourceStatus -Session $Session -Name $name)[0]
            foreach ($text in $status.Errors) { Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source $name -Message $text }
            foreach ($text in $status.Warnings) { Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source $name -Message $text -Kind Unrecognised }
        }
        catch { Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source $name -Message (Get-ITErrorText $_) }
    }
    if ($null -eq $file) {
        $local = $(if ($Session.PSObject.Properties['LocalCollection']) { $Session.LocalCollection })
        $recorded = Get-ITPropertyValue $local 'DeliveryOptimization'
        $result.Reason = $(if ($problems.Count -gt $policyProblems) { 'What the Delivery Optimization cmdlets reported could not be read.' }
            elseif ($recorded) { "The package does not hold what Windows' Delivery Optimization cmdlets report. The local collection recorded: $recorded" }
            else { "The package does not hold what Windows' Delivery Optimization cmdlets report. Packages collected with New-IntuneDiagnosticPackage, or with the Autopilot collector (0.6.0 or later), do." })
        # From 0.7.0 the collector says what became of the tests it runs from the module.
        try {
            foreach ($supplement in @(Get-ITSessionSupplement -Session $Session)) {
                if ($supplement.Manifest.ModuleOutcome) { $result.Reason += " The collector ZIP $($supplement.DisplayPath): $(Get-ITCollectorTestNote -Manifest $supplement.Manifest)" }
            }
        }
        catch { Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source 'Supplement:Collector' -Message (Get-ITErrorText $_) }
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $source = [string]$file.Path
    $result.Source = $source
    $result.CapturedUtc = $file.CapturedUtc

    # A cmdlet that failed, one problem per message: with no DeliveryOptimization module every part has the same one.
    $labels = @{}
    foreach ($part in $catalog.parts) { $labels[[string]$part.id] = $part }
    $byMessage = [ordered]@{}
    $notRead = New-Object 'System.Collections.Generic.List[object]'
    foreach ($part in $file.Parts.Values) {
        if ($null -eq $part.Error) { continue }
        $label = $labels[$part.Name]
        $notRead.Add([pscustomobject]@{ Part = $part.Name; Label = [string]$label.label; Cmdlet = [string]$label.cmdlet; Message = $part.Error })
        if (-not $part.Failed) { continue }
        if (-not $byMessage.Contains($part.Error)) { $byMessage[$part.Error] = New-Object 'System.Collections.Generic.List[string]' }
        $byMessage[$part.Error].Add("$($label.cmdlet) ($($label.label))")
    }
    foreach ($message in $byMessage.Keys) {
        Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source $source -Message "$($byMessage[$message] -join ', ') could not be read on the device: $message"
    }
    $result.NotRead = $notRead.ToArray()
    $result.Evidence = $(if ($notRead.Count -eq 0) { 'Read' } elseif ($notRead.Count -lt $file.Parts.Count) { 'Partial' } else { 'NoEvidence' })
    if ($notRead.Count) {
        $result.Reason = "$(if ($result.Evidence -eq 'Partial') { 'Some of the cmdlets could not be read' } else { 'None of the cmdlets could be read' }) on the device: $(@($notRead | ForEach-Object { $_.Cmdlet }) -join ', ')."
    }

    $odd.Clear()
    foreach ($name in 'config', 'month', 'now', 'files', 'log') {
        $part = $file.Parts[$name]
        if ($null -ne $part.Error) { continue }
        try {
            switch ($name) {
                'config' { $made = ConvertTo-ITDeliveryConfig -Values $part.Values -Catalog $catalog -Note $odd; $result.Mode = $made.Mode; $result.Config = $made.Settings }
                'month' { $result.Month = ConvertTo-ITDeliveryMonth -Values $part.Values -Note $odd }
                'now' { $result.Cache = ConvertTo-ITDeliveryCache -Values $part.Values -Note $odd }
                'files' { $result.Files = ConvertTo-ITDeliveryFileSet -Part $part -Catalog $catalog -Note $odd }
                'log' { $result.Errors = ConvertTo-ITDeliveryError -Part $part -Catalog $catalog -Note $odd }
            }
        }
        catch { Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source $source -Message "The $($labels[$name].label) could not be worked out: $(Get-ITErrorText $_)" }
    }
    # One problem per message, however many files or settings have it.
    foreach ($message in ($odd | Select-Object -Unique)) { Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source $source -Message $message -Kind Unrecognised }
    $result.Problems = $problems.ToArray()
    [pscustomobject]$result
}

function Test-ITDeliveryNumber {
    <#
    .SYNOPSIS
        True for a number of 0 or more that JSON can carry exactly.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Value)
    ($Value -is [int] -or $Value -is [long] -or $Value -is [decimal] -or $Value -is [double]) -and $Value -ge 0 -and $Value -le 9007199254740991
}

function Get-ITDeliveryNumber {
    <#
    .SYNOPSIS
        A count or number of bytes from the cmdlets' output, or nothing when it is missing or is not a number of 0 or more,
        which is then reported (a missing one not with -Optional): a missing number is never read as 0.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Values, [Parameter(Mandatory)][string] $Name, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $Note, [switch] $Optional)
    $value = Get-ITPropertyValue $Values $Name
    if (Test-ITDeliveryNumber $value) { return [long]$value }
    if ($null -ne $value) { $Note.Add("$Name '$(Format-ITFoundValue $value)' is not a number of 0 or more.") }
    elseif (-not $Optional) { $Note.Add("The cmdlets gave no $Name.") }
}

function ConvertTo-ITDeliveryConfig {
    <#
    .SYNOPSIS
        Get-DOConfig as a list of settings, each with its value, who set it and the policy it belongs to, and the download
        mode with what it allows.
    .DESCRIPTION
        A property an older Windows does not have is left out, not reported; without DownloadMode there is no mode, which
        is reported.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Values, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $Note)
    $providers = @{}
    foreach ($provider in $Catalog.providers) { $providers[[string]$provider.name] = $provider }
    $settings = New-Object 'System.Collections.Generic.List[object]'
    $mode = $null
    foreach ($setting in $Catalog.settings) {
        if ($null -eq $Values.PSObject.Properties[$setting.property]) { continue }
        $value = Get-ITPropertyValue $Values $setting.property
        $found = Get-ITPropertyValue $Values $setting.provider
        $provider = $(if ($found -is [string]) { $providers[$found] })
        if ($null -eq $provider) { $Note.Add("$($setting.provider) '$(Format-ITFoundValue $found)' is not a configuration provider this module knows.") }
        $unit = Get-ITPropertyValue $setting 'unit'
        $zero = Get-ITPropertyValue $setting 'zero'
        $display = $(if ($null -eq $value -or "$value" -eq '') { 'Not set' }
            elseif ($value -is [bool]) { if ($value) { 'Allowed' } else { 'Not allowed' } }
            elseif ($zero -and "$value" -eq '0') { $zero }
            elseif ($unit -and -not (Test-ITDeliveryNumber $value)) { $Note.Add("$($setting.property) '$(Format-ITFoundValue $value)' is not a number of 0 or more."); Format-ITFoundValue $value 200 }
            elseif ($unit -eq '%') { "$value%" }
            elseif ($unit) { [string]::Format([cultureinfo]::InvariantCulture, '{0:#,0.##} {1}', $value, $unit) }
            else { Format-ITFoundValue $value 200 })
        $entry = [pscustomobject]@{
            PSTypeName    = 'IntuneTroubleshooter.DeliveryOptimizationSetting'
            Name          = [string]$setting.property
            Label         = [string]$setting.label
            Policy        = [string]$setting.policy
            Value         = $value
            Display       = $display
            Provider      = $found
            ProviderLabel = $(if ($null -ne $provider) { [string]$provider.label } else { "Unrecognised ($(Format-ITFoundValue $found))" })
            FromPolicy    = $(if ($null -ne $provider) { [bool]$provider.policy })
        }
        if ($setting.property -eq 'DownloadMode') {
            $mode = New-ITDeliveryMode -Value $value -Catalog $Catalog -ProviderLabel $entry.ProviderLabel -FromPolicy $entry.FromPolicy -Note $Note
            if ($null -ne $mode.Value) { $entry.Display = "$($mode.Label) ($($mode.Value))" }
        }
        $settings.Add($entry)
    }
    if ($null -eq $mode) { $Note.Add('Get-DOConfig gave no DownloadMode.') }
    [pscustomobject]@{ Mode = $mode; Settings = $settings.ToArray() }
}

function New-ITDeliveryMode {
    <#
    .SYNOPSIS
        A download mode with what it allows, from its number or the cmdlets' name for it. One Microsoft does not document
        has no Value, Text or Sources, and is reported.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()] $Value, [Parameter(Mandatory)] $Catalog, [string] $ProviderLabel, [AllowNull()] $FromPolicy, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $Note)
    $known = $null
    foreach ($candidate in $Catalog.modes) { if ("$Value" -eq $candidate.name -or "$Value" -eq "$($candidate.value)") { $known = $candidate; break } }
    if ($null -eq $known) { $Note.Add("Download mode '$(Format-ITFoundValue $Value)' is not one Microsoft documents.") }
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.DeliveryOptimizationMode'
        Value         = $(if ($null -ne $known) { $known.value })
        Name          = Format-ITFoundValue $Value
        Label         = $(if ($null -ne $known) { [string]$known.label } else { 'Unrecognised' })
        Text          = $(if ($null -ne $known) { [string]$known.text })
        Advice        = Get-ITPropertyValue $known 'advice'
        Sources       = [string[]]@(if ($null -ne $known) { foreach ($from in $known.sources) { $from } })
        ProviderLabel = $ProviderLabel
        FromPolicy    = $FromPolicy
    }
}

function New-ITDeliverySource {
    <#
    .SYNOPSIS
        Bytes by where they came from, with the cache server's taken out of the HTTP figure that includes them.
    .DESCRIPTION
        A figure that is missing makes the total and the sums that need it missing too, never 0. When the cache server's
        figure is above the HTTP one (two counters read a moment apart), all the HTTP bytes came from the cache.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()] $Http, [AllowNull()] $Cache, [AllowNull()] $Lan, [AllowNull()] $Group, [AllowNull()] $Internet)
    $cdn = $(if ($null -ne $Http -and $null -ne $Cache) { [Math]::Max([long]0, [long]$Http - [long]$Cache) })
    $peers = $(if ($null -ne $Lan -and $null -ne $Internet) { [long]$Lan + [long]$Internet + [long]$(if ($null -ne $Group) { $Group } else { 0 }) })
    [pscustomobject]@{
        Cdn = $cdn; Cache = $Cache; Lan = $Lan; Group = $Group; Internet = $Internet; Peers = $peers
        Total = $(if ($null -ne $cdn -and $null -ne $peers) { $cdn + [long]$Cache + $peers })
    }
}

function ConvertTo-ITDeliveryMonth {
    <#
    .SYNOPSIS
        Get-DeliveryOptimizationPerfSnapThisMonth: what was downloaded from each source, and uploaded, since the start of
        the calendar month.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Values, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $Note)
    $raw = Get-ITPropertyValue $Values 'MonthStartDate'
    $start = ConvertTo-ITUtcValue $raw
    if ($null -eq $start) { $Note.Add("MonthStartDate '$(Format-ITFoundValue $raw)' is not a time.") }
    $reached = Get-ITPropertyValue $Values 'UploadLimitReached'
    $read = @{}
    foreach ($name in 'DownloadHttpBytes', 'DownloadCacheHostBytes', 'DownloadLanBytes', 'DownloadInternetBytes', 'UploadLanBytes', 'UploadInternetBytes') { $read[$name] = Get-ITDeliveryNumber -Values $Values -Name $name -Note $Note }
    # The month has no group figure on Windows 11 26H2; it is read when a build has one.
    foreach ($name in 'DownloadGroupBytes', 'DownloadFgRateKbps', 'DownloadBgRateKbps') { $read[$name] = Get-ITDeliveryNumber -Values $Values -Name $name -Note $Note -Optional }
    [pscustomobject]@{
        PSTypeName         = 'IntuneTroubleshooter.DeliveryOptimizationMonth'
        StartUtc           = $start
        Download           = New-ITDeliverySource -Http $read['DownloadHttpBytes'] -Cache $read['DownloadCacheHostBytes'] -Lan $read['DownloadLanBytes'] -Group $read['DownloadGroupBytes'] -Internet $read['DownloadInternetBytes']
        UploadLan          = $read['UploadLanBytes']
        UploadInternet     = $read['UploadInternetBytes']
        UploadLimitReached = $(if ($reached -is [bool]) { $reached })
        ForegroundKbps     = $read['DownloadFgRateKbps']
        BackgroundKbps     = $read['DownloadBgRateKbps']
    }
}

function ConvertTo-ITDeliveryCache {
    <#
    .SYNOPSIS
        Get-DeliveryOptimizationPerfSnap: the files and size of the cache, and the peers found, when it was read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Values, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $Note)
    $read = @{}
    foreach ($name in 'Files', 'CacheSizeBytes', 'AvailableDiskBytes', 'TotalDiskBytes', 'NumberOfPeers') { $read[$name] = Get-ITDeliveryNumber -Values $Values -Name $name -Note $Note -Optional }
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.DeliveryOptimizationCache'
        Files         = $read['Files']
        Bytes         = $read['CacheSizeBytes']
        DiskFreeBytes = $read['AvailableDiskBytes']
        DiskBytes     = $read['TotalDiskBytes']
        Peers         = $read['NumberOfPeers']
    }
}

function ConvertTo-ITDeliveryFileSet {
    <#
    .SYNOPSIS
        Get-DeliveryOptimizationStatus: the files in the cache, summed by the program that asked for them.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Part, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $Note)
    $labels = @{}
    foreach ($caller in $Catalog.callers) { $labels[[string]$caller.name] = [string]$caller.label }
    $files = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in $Part.Items) {
        $read = @{}
        foreach ($name in 'BytesFromHttp', 'BytesFromCacheServer', 'BytesFromLanPeers', 'BytesFromGroupPeers', 'BytesFromInternetPeers') { $read[$name] = Get-ITDeliveryNumber -Values $item -Name $name -Note $Note }
        $link = Get-ITDeliveryNumber -Values $item -Name 'BytesFromLinkLocalPeers' -Note $Note -Optional
        $lan = $read['BytesFromLanPeers']
        if ($null -ne $lan -and $null -ne $link) { $lan += $link }
        $caller = Get-ITPropertyValue $item 'PredefinedCallerApplication'
        $caller = $(if ($caller -is [string] -and $caller) { Format-ITFoundValue $caller 100 })
        $files.Add([pscustomobject]@{
                PSTypeName  = 'IntuneTroubleshooter.DeliveryOptimizationFileStatus'
                Caller      = $caller
                CallerLabel = $(if ($null -eq $caller) { 'Not given' } elseif ($labels[$caller]) { $labels[$caller] } else { $caller })
                Download    = New-ITDeliverySource -Http $read['BytesFromHttp'] -Cache $read['BytesFromCacheServer'] -Lan $lan -Group $read['BytesFromGroupPeers'] -Internet $read['BytesFromInternetPeers']
            })
    }
    $sum = {
        param($Set)
        $total = [ordered]@{}
        foreach ($name in 'Cdn', 'Cache', 'Lan', 'Group', 'Internet', 'Peers', 'Total') {
            $bytes = [long]0
            foreach ($file in $Set) { if ($null -ne $file.Download.$name) { $bytes += $file.Download.$name } }
            $total[$name] = $bytes
        }
        [pscustomobject]$total
    }
    $callers = [ordered]@{}
    foreach ($file in $files) {
        if (-not $callers.Contains($file.CallerLabel)) { $callers[$file.CallerLabel] = New-Object 'System.Collections.Generic.List[object]' }
        $callers[$file.CallerLabel].Add($file)
    }
    $rows = [object[]]@(foreach ($label in $callers.Keys) {
            [pscustomobject]@{ Label = $label; Caller = $callers[$label][0].Caller; Files = $callers[$label].Count; Download = & $sum $callers[$label] }
        })
    if ($rows.Count -gt 1) {
        $keys = [string[]]@($rows | ForEach-Object { '{0:d19}{1}' -f ([long]::MaxValue - $_.Download.Total), $_.Label })
        [Array]::Sort([Array]$keys, [Array]$rows, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    }
    $all = Get-ITDeliveryNumber -Values ([pscustomobject]@{ total = $Part.Total }) -Name 'total' -Note $Note
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.DeliveryOptimizationFiles'
        Total      = $(if ($null -ne $all) { $all } else { [long]$files.Count })
        Read       = $files.Count
        Download   = & $sum $files
        Callers    = $rows
    }
}

function ConvertTo-ITDeliveryError {
    <#
    .SYNOPSIS
        The errors in the service's log (Get-DeliveryOptimizationLog), one entry per code, with what Microsoft says the code
        means.
    .DESCRIPTION
        Source is do (a Delivery Optimization return value), winhttp, hresult, http (0x8019xxxx carries an HTTP status) or
        nothing for a code that is not in the documents the data file names; such a code has no meaning, and Documented is
        false. Entries the service logged without a code are one entry with Code empty.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Part, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $Note)
    $known = @{}
    foreach ($entry in $Catalog.errors) { $known[[string]$entry.code] = $entry }
    $codes = [ordered]@{}
    foreach ($item in $Part.Items) {
        $code = Get-ITPropertyValue $item 'code'
        if ($null -ne $code -and ($code -isnot [string] -or $code -notmatch '^0x[0-9a-f]{8}$')) { $Note.Add("Error code '$(Format-ITFoundValue $code)' is not written as expected."); $code = Format-ITFoundValue $code 40 }
        $key = [string]$code
        $count = Get-ITDeliveryNumber -Values $item -Name 'count' -Note $Note
        if ($null -eq $count) { continue }
        $first = ConvertTo-ITUtcValue (Get-ITPropertyValue $item 'firstUtc')
        $last = ConvertTo-ITUtcValue (Get-ITPropertyValue $item 'lastUtc')
        $entry = $codes[$key]
        if ($null -eq $entry) {
            $meaning = $known[$key]
            $source = $(if ($null -ne $meaning) { [string]$meaning.source })
            $name = $(if ($null -ne $meaning) { [string]$meaning.name })
            $text = $(if ($null -ne $meaning) { [string]$meaning.meaning })
            if ($null -eq $meaning -and $key -match '^0x8019([0-9a-f]{4})$') {
                $status = [Convert]::ToInt32($Matches[1], 16)
                if ($status -ge 100 -and $status -le 599) { $source = 'http'; $name = "HTTP $status"; $text = "The server answered with HTTP status $status." }
            }
            $entry = [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.DeliveryOptimizationError'
                Code = $code; Name = $name; Meaning = $text; Source = $source; Documented = $null -ne $source
                Count = [long]0; FirstUtc = $first; LastUtc = $null; HttpStatus = [string[]]@(); Functions = [string[]]@(); Message = $null
            }
            $codes[$key] = $entry
        }
        $entry.Count += $count
        if ($null -ne $first -and ($null -eq $entry.FirstUtc -or $first -lt $entry.FirstUtc)) { $entry.FirstUtc = $first }
        $newer = $null -ne $last -and ($null -eq $entry.LastUtc -or $last -gt $entry.LastUtc)
        if ($newer) { $entry.LastUtc = $last }
        if ($newer -or $null -eq $entry.Message) { $entry.Message = Format-ITFoundValue (Get-ITPropertyValue $item 'message') 300 }
        $http = Get-ITPropertyValue $item 'http'
        if ($http -is [string] -and $http -and $entry.HttpStatus -notcontains $http) { $entry.HttpStatus = [string[]]@($entry.HttpStatus + (Format-ITFoundValue $http 20)) }
        $function = Get-ITPropertyValue $item 'function'
        if ($function -is [string] -and $function -and $entry.Functions -notcontains $function) { $entry.Functions = [string[]]@($entry.Functions + (Format-ITFoundValue $function 120)) }
    }
    $list = [object[]]@(foreach ($entry in $codes.Values) { $entry })
    if ($list.Count -gt 1) {
        $keys = [string[]]@($list | ForEach-Object { '{0:d19}{1}' -f ([long]::MaxValue - $_.Count), $_.Code })
        [Array]::Sort([Array]$keys, [Array]$list, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    }
    $total = [long]0
    foreach ($entry in $list) { $total += $entry.Count }
    $groups = Get-ITDeliveryNumber -Values ([pscustomobject]@{ total = $Part.Total }) -Name 'total' -Note $Note
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.DeliveryOptimizationErrors'
        Entries       = Get-ITDeliveryNumber -Values ([pscustomobject]@{ entries = $Part.Entries }) -Name 'entries' -Note $Note
        FirstUtc      = $Part.FirstUtc
        LastUtc       = $Part.LastUtc
        Count         = $total
        Items         = $list
        # The writer lists the 100 most frequent groups of code, HTTP status and function; the rest are counted here.
        GroupsOmitted = $(if ($null -ne $groups) { [Math]::Max([long]0, $groups - @($Part.Items).Count) } else { 0 })
    }
}
