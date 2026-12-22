function Get-ITNetworkFact {
    <#
    .SYNOPSIS
        The network facts of the package, summarised for the Network reachability section (docs/REPORT-SPEC.md):
        the adapters when the logs were gathered, the collector's adapter snapshots, and each endpoint test run
        summarised per service, with the account it ran as.
    .DESCRIPTION
        Sources, each read on its own: ipconfig /all (Read-ITIpconfigInput), Supplement:NetworkSnapshots,
        Supplement:Connectivity (collector runs, as SYSTEM) and Local:Connectivity (the run New-IntuneDiagnosticPackage
        made on the device, as the account in its ranAs). Runs keep the order the session gives (collections earliest
        first, then the order of collector.json files[]), and are grouped by collection; the local run is a group of its
        own. ConvertTo-ITConnectivitySummary summarises one run.

        Without any run the section has no data: Evidence is NoEvidence and Reason says why (no collector ZIP, a
        collector older than 0.3.0, a collector without connectivity files, with what it recorded about its tests from
        0.7.0 on, a local test that did not run), never a guess that the device could reach Microsoft services.
    .PARAMETER Ipconfig
        What Read-ITIpconfigInput returned; read here when not given.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, $Ipconfig)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name Network }
    catch {
        Add-ITFactProblem -List $problems -Area 'Network' -Source 'Data/Facts/Network.json' -Message (Get-ITErrorText $_)
        return [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.NetworkFacts'; Evidence = 'NoEvidence'; Reason = 'The network data file could not be read.'; Adapters = $null; Snapshots = @(); Runs = @(); Groups = @(); Problems = $problems.ToArray() }
    }
    if ($null -eq $Ipconfig) { $Ipconfig = Read-ITIpconfigInput -Session $Session; foreach ($p in $Ipconfig.Problems) { $problems.Add($p) } }

    $adapters = [pscustomobject]@{
        Source   = $Ipconfig.Path
        Evidence = $(if ($null -ne $Ipconfig.Ipconfig -and $Ipconfig.Ipconfig.Recognised) { 'Read' } else { 'NoEvidence' })
        Reason   = $Ipconfig.Reason
        HostName = $(if ($null -ne $Ipconfig.Ipconfig) { $Ipconfig.Ipconfig.HostName })
        Adapters = $(if ($null -ne $Ipconfig.Ipconfig) { @($Ipconfig.Ipconfig.Adapters) } else { @() })
    }

    $readSource = {
        param([string] $Name)
        try {
            # Get-ITSourceData returns the array as one object: assigned, not wrapped in @(), or it nests.
            $read = Get-ITSourceData -Session $Session -Name $Name
            $data = @(foreach ($item in @($read)) { if ($null -ne $item) { $item } })
            $status = Get-ITSourceStatus -Session $Session -Name $Name
            foreach ($text in $status.Errors) { Add-ITFactProblem -List $problems -Area 'Network' -Source $Name -Message $text }
            foreach ($text in $status.Warnings) { Add-ITFactProblem -List $problems -Area 'Network' -Source $Name -Message $text -Kind Unrecognised }
            , $data
        }
        catch {
            Add-ITFactProblem -List $problems -Area 'Network' -Source $Name -Message (Get-ITErrorText $_)
            , @()
        }
    }
    $snapshots = & $readSource 'Supplement:NetworkSnapshots'
    $collectorRuns = & $readSource 'Supplement:Connectivity'
    $localRuns = & $readSource 'Local:Connectivity'

    $supplements = @()
    try { $supplements = @(Get-ITSessionSupplement -Session $Session) }
    catch { Add-ITFactProblem -List $problems -Area 'Network' -Source 'Supplement:Collector' -Message (Get-ITErrorText $_) }
    $groupOf = {
        param([string] $Path)
        $at = $Path.IndexOf('/connectivity/')
        if ($at -lt 0) { $at = $Path.IndexOf('/network/') }
        if ($at -gt 0) { $Path.Substring(0, $at) } else { $Path }
    }
    $manifestOf = @{}
    foreach ($supplement in $supplements) { $manifestOf[$supplement.DisplayPath] = $supplement.Manifest }

    $runs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($check in $collectorRuns) {
        try {
            $group = & $groupOf ([string]$check.Path)
            $manifest = $manifestOf[$group]
            $nearest = $null
            foreach ($snapshot in $snapshots) {
                if ((& $groupOf ([string]$snapshot.Path)) -ne $group -or $null -eq $snapshot.CapturedUtc -or $null -eq $check.CapturedUtc) { continue }
                if ($null -eq $nearest -or [Math]::Abs(($snapshot.CapturedUtc - $check.CapturedUtc).TotalSeconds) -lt [Math]::Abs(($nearest.CapturedUtc - $check.CapturedUtc).TotalSeconds)) { $nearest = $snapshot }
            }
            $label = $(if ($null -ne $manifest) { "$($manifest.Mode) collection$(if ($manifest.Request) { ", request '$(Format-ITFoundValue $manifest.Request)'" })$(if ($null -ne $manifest.StartedUtc) { ", started $($manifest.StartedUtc.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC" })" } else { $group })
            $runs.Add((ConvertTo-ITConnectivitySummary -Check $check -Catalog $catalog -Kind 'Collector' -Group $group -GroupLabel $label -Adapters $(if ($null -ne $nearest) { @($nearest.Adapters) } else { @() }) -AdapterSource $(if ($null -ne $nearest) { $nearest.Path })))
        }
        catch { Add-ITFactProblem -List $problems -Area 'Network' -Source ([string]$check.Path) -Message (Get-ITErrorText $_) }
    }
    foreach ($check in $localRuns) {
        try {
            $runs.Add((ConvertTo-ITConnectivitySummary -Check $check -Catalog $catalog -Kind 'Local' -Group 'Local' -GroupLabel 'Collected on the device by IntuneTroubleshooter' -Adapters $adapters.Adapters -AdapterSource $adapters.Source))
        }
        catch { Add-ITFactProblem -List $problems -Area 'Network' -Source ([string]$check.Path) -Message (Get-ITErrorText $_) }
    }

    $groups = @(foreach ($name in @($runs | ForEach-Object { $_.Group } | Select-Object -Unique)) {
            $members = @($runs | Where-Object { $_.Group -eq $name })
            [pscustomobject]@{ Group = $name; Label = $members[0].GroupLabel; Kind = $members[0].Kind; Account = $members[0].Account; Runs = $members.Count; Failed = (($members | Measure-Object -Property Failed -Sum).Sum) }
        })

    # Why there is no run, in the words of REPORT-SPEC.md (empty state).
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    if ($runs.Count -eq 0) {
        if ($supplements.Count -eq 0) { $reasons.Add('The package has no Autopilot collector ZIP.') }
        foreach ($supplement in $supplements) {
            $versionText = [string]$supplement.Manifest.CollectorVersion
            $version = $null
            $numeric = [regex]::Match($versionText, '^\d+(\.\d+){1,3}')
            if ($numeric.Success) { $version = [version]$numeric.Value }
            if ($null -eq $version) { $reasons.Add("The collector ZIP $($supplement.DisplayPath) has a version '$(Format-ITFoundValue $versionText)' this module does not recognise.") }
            elseif ($version -lt [version]'0.3.0') { $reasons.Add("The collector ZIP $($supplement.DisplayPath) is from collector $versionText, older than 0.3.0, which first tested endpoints.") }
            elseif ($version -lt [version]'0.7.0') { $reasons.Add("The collector ZIP $($supplement.DisplayPath) (collector $versionText) has no connectivity files: the endpoint test was turned off or made no run.") }
            else { $reasons.Add("The collector ZIP $($supplement.DisplayPath) (collector $versionText) has no connectivity files. $(Get-ITCollectorTestNote -Manifest $supplement.Manifest)") }
        }
        $local = $(if ($Session.PSObject.Properties['LocalCollection']) { $Session.LocalCollection })
        if ($null -ne $local) { $reasons.Add("The local collection's endpoint test: $(if ($local.EndpointTest) { $local.EndpointTest } else { 'not recorded' }).") }
        $reasons.Add('This is not a live test: without these results the report cannot say whether the device could reach Microsoft services.')
    }

    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.NetworkFacts'
        Evidence   = $(if ($runs.Count) { 'Read' } else { 'NoEvidence' })
        Reason     = $(if ($reasons.Count) { $reasons -join ' ' })
        Adapters   = $adapters
        Snapshots  = @(foreach ($snapshot in $snapshots) { [pscustomobject]@{ Path = $snapshot.Path; CapturedUtc = $snapshot.CapturedUtc; Adapters = @($snapshot.Adapters) } })
        Runs       = $runs.ToArray()
        Groups     = $groups
        Problems   = $problems.ToArray()
    }
}

function Get-ITCollectorTestNote {
    <#
    .SYNOPSIS
        One sentence or two on what a collector (0.7.0 or later) recorded about the tests it runs from the module, for a
        page that has no results of theirs. The outcome and the reason are quoted as found.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Manifest)
    $outcome = [string]$Manifest.ModuleOutcome
    $reason = [string]$Manifest.ModuleReason
    'The collector runs its tests from the IntuneTroubleshooter module it downloads; ' + $(if (-not $outcome) { 'its record does not say what became of them.' }
        else { "its record says: $(Format-ITFoundValue $outcome)$(if ($reason) { " ($(Format-ITFoundValue $reason 300))" })." })
}

function ConvertTo-ITConnectivitySummary {
    <#
    .SYNOPSIS
        Summarises one endpoint test run per service: reached, failed (by step), not tested (by reason), unrecognised,
        the DNS state, whether the Internet was reached, and the TLS issuers seen against Microsoft's list.
    .DESCRIPTION
        A service name this module does not know keeps its own zone, 'Unrecognised service: <name>'. An outcome or
        failed step it does not know is counted as Unrecognised, never as reached or failed. The account is SYSTEM for
        a collector run, the ranAs account (with elevation) for a local run, and 'Account unknown' with what was found
        when a local run has no recognised ranAs, never SYSTEM.

        Certificate issuers: for each endpoint whose TLS step recorded an issuer, and whose host is not one Network.json
        leaves unchecked (Intel and AMD), the issuer's common name is compared with Microsoft's list of Azure certificate
        authorities, the other Microsoft public TLS CAs in Microsoft's PKI repository, and the few issuers observed on
        Microsoft and PowerShell Gallery hosts (Network.json, issuers.also, each group with its basis). An issuer on none
        of them is listed in IssuerFlags: a hint of TLS inspection, not proof (REPORT-SPEC.md).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Names are compared without regard to case, with an explicit comparer.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Check,
        [Parameter(Mandatory)] $Catalog,
        [Parameter(Mandatory)][ValidateSet('Collector', 'Local')][string] $Kind,
        [Parameter(Mandatory)][string] $Group,
        [Parameter(Mandatory)][string] $GroupLabel,
        [AllowNull()][AllowEmptyCollection()][object[]] $Adapters,
        [AllowNull()][string] $AdapterSource
    )
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $zones = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $order = @{}
    $position = 0
    foreach ($service in $Catalog.services) { $zones[[string]$service.name] = [string]$service.zone; $order[[string]$service.name] = $position++ }
    $known = New-Object System.Collections.Hashtable ($ignoreCase)
    foreach ($issuer in $Catalog.issuers.known) { $known[[string]$issuer] = $true }
    # Microsoft's other public TLS CAs (PKI repository) and issuers observed on Microsoft hosts, each group with its basis.
    # Get-ITPropertyValue returns a list as one value, so it is enumerated with foreach, not wrapped in @().
    $also = Get-ITPropertyValue $Catalog.issuers 'also'
    if ($null -ne $also) { foreach ($issuerGroup in $also) { $alsoNames = Get-ITPropertyValue $issuerGroup 'names'; if ($null -ne $alsoNames) { foreach ($issuer in $alsoNames) { if ($issuer -is [string] -and $issuer) { $known[$issuer] = $true } } } } }
    $steps = $Catalog.steps

    $account = $null
    $unrecognised = New-Object 'System.Collections.Generic.List[string]'
    foreach ($note in @($Check.Unrecognised)) { if ($note) { $unrecognised.Add([string]$note) } }
    if ($Kind -eq 'Collector') { $account = 'SYSTEM' }
    elseif ($Check.RanAs -is [string] -and @('System', 'Administrator', 'Service', 'StandardUser') -ccontains $Check.RanAs) {
        $account = "$($Check.RanAs)$(if ($Check.Elevated -eq $true) { ', elevated' } elseif ($Check.Elevated -eq $false) { ', not elevated' } else { ', elevation unknown' })"
    }
    else { $account = "Account unknown (found: '$(Format-ITFoundValue $Check.RanAs)')" }

    $services = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
    $reached = 0; $failed = 0; $notTested = 0; $other = 0
    $dnsOk = 0; $dnsFailed = 0
    foreach ($result in @($Check.Results)) {
        $name = [string]$result.Service
        $entry = $null
        if (-not $services.TryGetValue($name, [ref] $entry)) {
            $isKnown = $null -ne $zones[$name]
            $entry = @{
                Service = $name; Zone = $(if ($isKnown) { $zones[$name] } else { "Unrecognised service: $(Format-ITFoundValue $name)" }); Known = $isKnown
                Endpoints = 0; Reached = 0; Failed = 0; NotTested = 0; Unrecognised = 0
                ByStep = [ordered]@{}; FailedEndpoints = (New-Object 'System.Collections.Generic.List[object]')
                NotTestedReasons = [ordered]@{}; Issuers = (New-Object System.Collections.Hashtable ($ignoreCase)); IssuerFlags = (New-Object 'System.Collections.Generic.List[object]')
            }
            $services[$name] = $entry
            if (-not $isKnown) { $unrecognised.Add("Unrecognised service '$(Format-ITFoundValue $name)'.") }
        }
        $entry.Endpoints++
        $outcome = [string]$result.Outcome
        switch -CaseSensitive ($outcome) {
            'Success' { $entry.Reached++; $reached++ }
            'Failed' {
                $step = [string]$result.FailedStep
                $words = Get-ITPropertyValue $steps $step
                if ($null -eq $words -or -not $step) { $entry.Unrecognised++; $other++; break }
                $entry.Failed++; $failed++
                $entry.ByStep[$step] = 1 + [int]$entry.ByStep[$step]
                $entry.FailedEndpoints.Add([pscustomobject]@{ Id = $result.Id; Host = $result.Host; Port = $result.Port; Protocol = $result.Protocol; Purpose = $result.Purpose; Pattern = $result.Pattern; FailedStep = $step; Step = $words; Reason = $result.Reason })
            }
            'NotTested' {
                $entry.NotTested++; $notTested++
                $reason = $(if ($result.Reason) { [string]$result.Reason } else { 'No reason recorded' })
                $entry.NotTestedReasons[$reason] = 1 + [int]$entry.NotTestedReasons[$reason]
            }
            default { $entry.Unrecognised++; $other++ }
        }
        if ($null -ne $result.Dns -and $null -ne $result.Dns.Ok) { if ($result.Dns.Ok) { $dnsOk++ } else { $dnsFailed++ } }
        if ($null -ne $result.Tls -and $result.Tls.Issuer) {
            $hostName = [string]$result.Host
            $checked = $true
            foreach ($pattern in $Catalog.issuers.notChecked) { if ($hostName -match $pattern) { $checked = $false } }
            if ($checked) {
                $issuer = [string]$result.Tls.Issuer
                $cn = [regex]::Match($issuer, '(?:^|,\s*)CN=(?<cn>[^,]+)')
                $common = $(if ($cn.Success) { $cn.Groups['cn'].Value.Trim() } else { $issuer.Trim() })
                $onList = [bool]$known[$common]
                if ($null -eq $entry.Issuers[$common]) { $entry.Issuers[$common] = @{ Issuer = $common; OnList = $onList; Endpoints = 0 } }
                $entry.Issuers[$common].Endpoints++
                if (-not $onList) { $entry.IssuerFlags.Add([pscustomobject]@{ Host = $hostName; Port = $result.Port; Issuer = $issuer }) }
            }
        }
    }

    $names = [string[]]@($services.Keys)
    $sortKeys = [string[]]@(foreach ($name in $names) { '{0:D3}|{1}' -f $(if ($null -ne $order[$name]) { $order[$name] } else { 999 }), $name })
    [Array]::Sort([Array]$sortKeys, [Array]$names, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    $summaries = foreach ($name in $names) {
        $entry = $services[$name]
        $tested = $entry.Reached + $entry.Failed
        $state = $(if ($entry.Unrecognised -and $tested -eq 0) { 'Unrecognised' } elseif ($tested -eq 0) { 'Not tested' } elseif ($entry.Failed -eq 0) { 'Reached' } elseif ($entry.Reached -eq 0) { 'Not reached' } else { 'Partly reached' })
        $issuerNames = [string[]]@($entry.Issuers.Keys)
        [Array]::Sort([Array]$issuerNames, [System.Collections.IComparer][System.StringComparer]::Ordinal)
        [pscustomobject]@{
            Service          = $entry.Service
            Zone             = $entry.Zone
            Known            = $entry.Known
            State            = $state
            Endpoints        = $entry.Endpoints
            Reached          = $entry.Reached
            Failed           = $entry.Failed
            NotTested        = $entry.NotTested
            Unrecognised     = $entry.Unrecognised
            FailedByStep     = [pscustomobject]$entry.ByStep
            FailedEndpoints  = $entry.FailedEndpoints.ToArray()
            NotTestedReasons = @(foreach ($pair in $entry.NotTestedReasons.GetEnumerator()) { [pscustomobject]@{ Reason = $pair.Key; Count = $pair.Value } })
            Issuers          = @(foreach ($issuer in $issuerNames) { [pscustomobject]$entry.Issuers[$issuer] })
            IssuerFlags      = $entry.IssuerFlags.ToArray()
        }
    }
    $dns = $(if ($dnsOk + $dnsFailed -eq 0) { 'Not tested' } elseif ($dnsFailed -eq 0) { 'Reached' } elseif ($dnsOk -eq 0) { 'Failed' } else { 'Partly failed' })
    $withGateway = @(foreach ($adapter in @($Adapters)) {
            if ($null -eq $adapter) { continue }
            $gateways = @(Get-ITPropertyValue $adapter 'Gateways')
            if ($gateways.Count -and ($null -eq (Get-ITPropertyValue $adapter 'Connected') -or $adapter.Connected)) { $adapter }
        })
    [pscustomobject]@{
        PSTypeName      = 'IntuneTroubleshooter.ConnectivitySummary'
        Kind            = $Kind
        Group           = $Group
        GroupLabel      = $GroupLabel
        Path            = $Check.Path
        CapturedUtc     = $Check.CapturedUtc
        Trigger         = $Check.Trigger
        Account         = $account
        Elevated        = $(if ($Kind -eq 'Local') { $Check.Elevated })
        ListDate        = $Check.ListDate
        DurationMs      = $Check.DurationMs
        Proxy           = $Check.Proxy
        Endpoints       = @($Check.Results).Count
        Reached         = $reached
        Failed          = $failed
        NotTested       = $notTested
        Unrecognised    = $other
        InternetReached = $reached -gt 0
        Dns             = $dns
        Services        = [object[]]@($summaries)
        IssuerFlags     = [object[]]@(foreach ($summary in $summaries) { foreach ($flag in $summary.IssuerFlags) { $flag } })
        AdapterSource   = $AdapterSource
        Gateways        = [object[]]$withGateway
        Notes           = $unrecognised.ToArray()
        Error           = $Check.Error
    }
}
