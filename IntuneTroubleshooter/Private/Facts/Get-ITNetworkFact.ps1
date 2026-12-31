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

        AgentPush is the host of the agent's push connection (IC3), as its own log names it: see Get-ITAgentPushHost.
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
            # A part too large for a number is no version: TryParse then leaves it empty, and the reason below quotes it.
            if ($numeric.Success -and -not [version]::TryParse($numeric.Value, [ref] $version)) { $version = $null }
            if ($null -eq $version) { $reasons.Add("The collector ZIP $($supplement.DisplayPath) has a version '$(Format-ITFoundValue $versionText)' this module does not recognise.") }
            elseif ($version -lt [version]'0.3.0') { $reasons.Add("The collector ZIP $($supplement.DisplayPath) is from collector $versionText, older than 0.3.0, which first tested endpoints.") }
            elseif ($version -lt [version]'0.7.0') { $reasons.Add("The collector ZIP $($supplement.DisplayPath) (collector $versionText) has no connectivity files: the endpoint test was turned off or made no run.") }
            else { $reasons.Add("The collector ZIP $($supplement.DisplayPath) (collector $versionText) has no connectivity files. $(Get-ITCollectorTestNote -Manifest $supplement.Manifest)") }
        }
        $local = $(if ($Session.PSObject.Properties['LocalCollection']) { $Session.LocalCollection })
        if ($null -ne $local) { $reasons.Add("The local collection's endpoint test: $(if ($local.EndpointTest) { $local.EndpointTest } else { 'not recorded' }).") }
        $reasons.Add('This is not a live test: without these results the report cannot say whether the device could reach Microsoft services.')
    }

    # One line of the report. The log's own warnings are listed with the agent's logs, so they are not repeated here.
    $push = $null
    try {
        $agentLog = Get-ITSourceData -Session $Session -Name 'IME:NotificationInfraLogs'
        $push = Get-ITAgentPushHost -Record $agentLog -Check (@($collectorRuns) + @($localRuns))
    }
    catch { Add-ITFactProblem -List $problems -Area 'Network' -Source 'IME:NotificationInfraLogs' -Message (Get-ITErrorText $_) }

    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.NetworkFacts'
        Evidence   = $(if ($runs.Count) { 'Read' } else { 'NoEvidence' })
        Reason     = $(if ($reasons.Count) { $reasons -join ' ' })
        Adapters   = $adapters
        Snapshots  = @(foreach ($snapshot in $snapshots) { [pscustomobject]@{ Path = $snapshot.Path; CapturedUtc = $snapshot.CapturedUtc; Adapters = @($snapshot.Adapters) } })
        Runs       = $runs.ToArray()
        Groups     = $groups
        AgentPush  = $push
        Problems   = $problems.ToArray()
        Findings   = @(Get-ITNetworkFinding -Runs $runs.ToArray() -Catalog $catalog)
    }
}

function Get-ITAgentPushHost {
    <#
    .SYNOPSIS
        The host the Intune Management Extension uses for its push connection (IC3, 'Trouter'), from its own log
        NotificationInfraLogs, with what the latest endpoint test in the package says about that host.
    .DESCRIPTION
        Microsoft lists one host per region (go-amer, go-eu, go-apac), and the endpoint test tries all of them. Which one
        this device uses is given to the agent by the service, and is not to be guessed from where the tenant is. Two
        lines name it: "TrouterEndpoint: '<host>'", when the agent saves what it was given, and "Connected to
        wss://<host>:443/...", when it connected. The last line that names a host counts, and ConnectedUtc is the last
        connection to that host. Both texts are from a published log (docs/MICROSOFT-REFERENCES.md), not from a package.

        Nothing is returned when no line names a host: the log can be of an agent that does not use IC3. It is never a
        finding: without the push connection the agent still checks in on its own timer.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]] $Record, [AllowNull()][AllowEmptyCollection()][object[]] $Check)
    $last = $null
    $connected = @{}
    foreach ($item in @($Record)) {
        if ($null -eq $item) { continue }
        $message = [string]$item.Message
        if ($message.IndexOf('trouter', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $isConnection = $false
        if ($message -match "\bTrouterEndpoint: '(?:https?://|wss://)?([A-Za-z0-9.-]{4,253})(?::\d+)?[/']") { $name = $Matches[1].ToLowerInvariant() }
        elseif ($message -match '\bConnected to wss://([A-Za-z0-9.-]{4,253})(?::\d+)?(?:/|$)') { $name = $Matches[1].ToLowerInvariant(); $isConnection = $true }
        else { continue }
        $last = [pscustomobject]@{ Host = $name; Item = $item }
        if ($isConnection -and $item.TimestampUtc -is [datetime]) { $connected[$name] = $item.TimestampUtc }
    }
    if ($null -eq $last) { return }
    $test = $null
    foreach ($run in @($Check)) {
        if ($null -eq $run -or $run.CapturedUtc -isnot [datetime] -or ($null -ne $test -and $run.CapturedUtc -le $test.Utc)) { continue }
        foreach ($result in @($run.Results)) {
            if ($null -ne $result -and [string]$result.Host -eq $last.Host) { $test = [pscustomobject]@{ Utc = $run.CapturedUtc; Outcome = [string]$result.Outcome; FailedStep = $result.FailedStep }; break }
        }
    }
    [pscustomobject]@{
        PSTypeName   = 'IntuneTroubleshooter.AgentPush'
        Host         = $last.Host
        ConnectedUtc = $connected[$last.Host]
        SourceFile   = $last.Item.SourceFile
        Record       = $last.Item.Record
        Test         = $test
    }
}

function Get-ITNetworkFinding {
    <#
    .SYNOPSIS
        The findings of the latest endpoint test in the package (Network.json, 'findings'): a service of which the test
        reached no address at all, or one finding when it reached no address of any service.
    .DESCRIPTION
        Only the latest run counts, by its time, because an earlier one says how the network was then. A service that
        was partly reached is not a finding. Nothing is said without a run, or about a service that was not tested.
        The finding names the service and the steps that failed; the addresses are on the Network page.

        A catalog can also name addresses that count one by one (findings.addresses, used for a Mac): see
        Get-ITNetworkAddressFinding.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Runs, [Parameter(Mandatory)] $Catalog)
    $texts = Get-ITPropertyValue $Catalog 'findings'
    if ($null -eq $texts) { return }
    $latest = $null
    foreach ($run in @($Runs)) {
        if ($null -eq $run -or $run.CapturedUtc -isnot [datetime]) { continue }
        if ($null -eq $latest -or $run.CapturedUtc -gt $latest.CapturedUtc) { $latest = $run }
    }
    if ($null -eq $latest) { return }
    Get-ITNetworkAddressFinding -Run $latest -Catalog $Catalog
    if ([int]$latest.Failed -eq 0) { return }
    $culture = [cultureinfo]::InvariantCulture
    $when = ' of ' + $latest.CapturedUtc.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', $culture) + ' UTC'
    $stepWords = Get-ITPropertyValue $Catalog 'steps'
    $references = @(foreach ($name in @(Get-ITPropertyList $texts 'references')) {
            $reference = Get-ITPropertyValue (Get-ITPropertyValue $Catalog 'references') ([string]$name)
            if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } }
        })
    $make = {
        param([string] $Kind, [string] $Key, [string] $Zone, [int] $Failed, $ByStep, [string] $Severity)
        $parts = @(foreach ($property in @($ByStep.PSObject.Properties)) {
                $word = [string](Get-ITPropertyValue $stepWords $property.Name)
                "$($property.Value) at the $(if ($word) { $word } else { Format-ITFoundValue $property.Name 40 })"
            })
        $steps = $(if ($parts.Count) { $parts -join ', ' } else { 'the step is not recorded' })
        $words = Get-ITPropertyValue $texts $Kind
        $fill = { param([string] $Text) $Text.Replace('{zone}', $Zone).Replace('{failed}', [string]$Failed).Replace('{steps}', $steps).Replace('{when}', $when) }
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = "Network.$Key"
            Category        = 'Network'
            Title           = & $fill ([string]$words.title)
            Severity        = $Severity
            Confidence      = [string](Get-ITPropertyValue $texts 'confidence')
            Summary         = & $fill ([string]$words.summary)
            Cause           = $null
            Mark            = 'Documented'
            Recommendations = [string[]]@([string](Get-ITPropertyValue $texts 'recommendation'))
            References      = $references
            Evidence        = @([pscustomobject]@{
                    PSTypeName    = 'IntuneTroubleshooter.Evidence'
                    SourceFile    = $latest.Path
                    Record        = $null
                    Timestamp     = $latest.CapturedUtc
                    TimeBasis     = 'Utc'
                    EventId       = $null
                    CorrelationId = $null
                    Excerpt       = "Endpoint test: $Failed of the addresses of $Zone failed ($steps)."
                })
            Setting         = $null
            InstanceKey     = "endpoint|$Key"
            Subject         = $Zone
            Problem         = New-ITFindingProblem ([string]$words.problem) ([string]$words.problems)
            ErrorCode       = $null
        }
    }
    $severities = Get-ITPropertyValue $texts 'severity'
    if ([int]$latest.Reached -eq 0) {
        $all = [ordered]@{}
        foreach ($service in @($latest.Services)) { foreach ($property in @($service.FailedByStep.PSObject.Properties)) { $all[$property.Name] = [int]$all[$property.Name] + [int]$property.Value } }
        # The words for "every service": Microsoft's on Windows; the Mac's list (NetworkMac.json) has Apple's too.
        $everyZone = [string](Get-ITPropertyValue (Get-ITPropertyValue $texts 'noneReached') 'zone')
        & $make 'noneReached' 'NotReached.All' $(if ($everyZone) { $everyZone } else { 'any Microsoft service' }) ([int]$latest.Failed) ([pscustomobject]$all) 'High'
        return
    }
    $wanted = @(Get-ITPropertyList $texts 'services')
    foreach ($service in @($latest.Services)) {
        if ($null -eq $service -or [string]$service.State -cne 'Not reached' -or [string]$service.Service -notin $wanted) { continue }
        $severity = [string](Get-ITPropertyValue $severities ([string]$service.Service))
        if (-not $severity) { $severity = [string](Get-ITPropertyValue $severities 'default') }
        & $make 'notReached' "NotReached.$($service.Service)" ([string]$service.Zone) ([int]$service.Failed) $service.FailedByStep $severity
    }
}

function Get-ITNetworkAddressFinding {
    <#
    .SYNOPSIS
        The findings about named addresses of one endpoint test (findings.addresses of the catalog): an address that was
        not reached, and one whose certificate came from an issuer that is not known for it.
    .DESCRIPTION
        For addresses that each count, where a service that was partly reached would say nothing. One finding for each
        group of the catalog, with the addresses in the order of the catalog.
        Nothing is said about an address twice: when the test reached nothing at all, or nothing of the address's
        service, that finding is the one; and an address that failed at the secure connection with an unknown issuer is
        only in the group about issuers. An address that was not tested, or that the list did not have, is not named.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Run, [Parameter(Mandatory)] $Catalog)
    $texts = Get-ITPropertyValue $Catalog 'findings'
    $groups = @(Get-ITPropertyList (Get-ITPropertyValue $texts 'addresses') 'groups')
    if ($groups.Count -eq 0 -or [int]$Run.Reached -eq 0) { return }
    $ownFinding = @(Get-ITPropertyList $texts 'services')
    $failed = @{}
    $flagged = @{}
    foreach ($service in @($Run.Services)) {
        if ($null -eq $service) { continue }
        foreach ($flag in @(Get-ITPropertyList $service 'IssuerFlags')) { if ($null -ne $flag -and $flag.Host) { $flagged[[string]$flag.Host] = [string]$flag.Issuer } }
        if ([string]$service.State -ceq 'Not reached' -and [string]$service.Service -in $ownFinding) { continue }
        foreach ($item in @(Get-ITPropertyList $service 'FailedEndpoints')) { if ($null -ne $item -and $item.Host) { $failed[[string]$item.Host] = $item } }
    }
    $when = ' of ' + $Run.CapturedUtc.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture) + ' UTC'
    $join = { param([string[]] $Items) if ($Items.Count -lt 2) { $Items -join '' } else { ($Items[0..($Items.Count - 2)] -join ', ') + ' and ' + $Items[-1] } }
    foreach ($group in $groups) {
        $kind = [string](Get-ITPropertyValue $group 'kind')
        $hosts = [string[]]@(foreach ($name in @(Get-ITPropertyList $group 'hosts')) {
                if ($kind -ceq 'Inspected') { if ($flagged.ContainsKey([string]$name)) { [string]$name } }
                elseif ($kind -ceq 'NotReached') { if ($failed.ContainsKey([string]$name) -and -not ($flagged.ContainsKey([string]$name) -and [string]$failed[[string]$name].FailedStep -ceq 'Tls')) { [string]$name } }
            })
        if ($hosts.Count -eq 0) { continue }
        $issuers = [string[]]@(if ($kind -ceq 'Inspected') { foreach ($name in $hosts) { Format-ITFoundValue $flagged[$name] 120 } }) | Select-Object -Unique
        $lines = [string[]]@(foreach ($name in $hosts) {
                if ($kind -ceq 'Inspected') { "${name}: issued by $(Format-ITFoundValue $flagged[$name] 120)" }
                else { "${name}: failed at the $($failed[$name].Step)$(if ($failed[$name].Reason) { " ($(Format-ITFoundValue $failed[$name].Reason 120))" })" }
            })
        $fill = { param([string] $Text) $Text.Replace('{hosts}', (& $join $hosts)).Replace('{issuers}', (@($issuers) -join '; ')).Replace('{when}', $when) }
        $key = [string](Get-ITPropertyValue $group 'key')
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = "Network.$key"
            Category        = 'Network'
            Title           = [string](Get-ITPropertyValue $group 'title')
            Severity        = [string](Get-ITPropertyValue $group 'severity')
            Confidence      = [string](Get-ITPropertyValue $group 'confidence')
            Summary         = & $fill ([string](Get-ITPropertyValue $group 'summary'))
            Cause           = $null
            Mark            = 'Documented'
            Recommendations = [string[]]@([string](Get-ITPropertyValue $group 'recommendation'))
            References      = @(foreach ($name in @(Get-ITPropertyList $group 'references')) {
                    $reference = Get-ITPropertyValue (Get-ITPropertyValue $Catalog 'references') ([string]$name)
                    if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } }
                })
            Evidence        = @([pscustomobject]@{
                    PSTypeName    = 'IntuneTroubleshooter.Evidence'
                    SourceFile    = $Run.Path
                    Record        = $null
                    Timestamp     = $Run.CapturedUtc
                    TimeBasis     = 'Utc'
                    EventId       = $null
                    CorrelationId = $null
                    Excerpt       = "Endpoint test: $($lines -join '; ')."
                })
            Setting         = $null
            InstanceKey     = "endpoint|$key"
            Subject         = [string](Get-ITPropertyValue $group 'subject')
            Problem         = New-ITFindingProblem ([string](Get-ITPropertyValue $group 'problem')) ([string](Get-ITPropertyValue $group 'problems'))
            ErrorCode       = $null
        }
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
        a collector run, the ranAs account (with elevation) for a local run, root for a run on a Mac, and 'Account unknown' with what was found
        when a local run has no recognised ranAs, never SYSTEM.

        Certificate issuers: for each endpoint whose TLS step recorded an issuer, and whose host is not one Network.json
        leaves unchecked (Intel and AMD), the issuer's common name is compared with Microsoft's list of Azure certificate
        authorities, the other Microsoft public TLS CAs in Microsoft's PKI repository, and the few issuers observed on
        Microsoft and PowerShell Gallery hosts (Network.json, issuers.also, each group with its basis). An issuer on none
        of them is listed in IssuerFlags: a hint of TLS inspection, not proof (REPORT-SPEC.md). A catalog can name hosts
        whose certificates one organisation issues itself (issuers.own, Apple's for a Mac): that organisation is known there.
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
    elseif ($Check.RanAs -ceq 'Root') { $account = 'root' }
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
                # A failure without a step has no name to look up (an empty name cannot be looked up): it is unrecognised.
                $words = $(if ($step) { Get-ITPropertyValue $steps $step })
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
                # The parts of a name are split by commas, or by semicolons as the macOS collector writes them.
                $cn = [regex]::Match($issuer, '(?:^|[,;]\s*)CN=(?<cn>[^,;]+)')
                $common = $(if ($cn.Success) { $cn.Groups['cn'].Value.Trim() } else { $issuer.Trim() })
                $onList = [bool]$known[$common]
                if (-not $onList) {
                    $organisation = [regex]::Match($issuer, '(?:^|[,;]\s*)O=(?<o>[^,;]+)').Groups['o'].Value.Trim()
                    foreach ($rule in @(Get-ITPropertyList $Catalog.issuers 'own')) {
                        if (-not $organisation -or $organisation -cne [string](Get-ITPropertyValue $rule 'organisation')) { continue }
                        foreach ($pattern in @(Get-ITPropertyList $rule 'hosts')) { if ($hostName -match $pattern) { $onList = $true } }
                    }
                }
                if ($null -eq $entry.Issuers[$common]) { $entry.Issuers[$common] = [ordered]@{ Issuer = $common; OnList = $onList; Endpoints = 0 } }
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
