function Get-ITMacNetworkCatalog {
    <#
    .SYNOPSIS
        The network data for a Mac: its own services, findings and references (Data/Facts/NetworkMac.json), with the
        steps and the list of certificate issuers of the Windows file (Data/Facts/Network.json), which both share.
    .DESCRIPTION
        The known issuers of Microsoft's addresses are kept in one file for both platforms. The Mac file adds who issues
        the certificates of Apple's hosts (issuers.own).
    #>
    [CmdletBinding()]
    param()
    $mac = Get-ITFactCatalog -Name NetworkMac
    $shared = Get-ITFactCatalog -Name Network
    [pscustomobject]@{
        version    = $mac.version
        services   = $mac.services
        steps      = $shared.steps
        issuers    = [pscustomobject]@{ reference = $shared.issuers.reference; known = $shared.issuers.known; also = (Get-ITPropertyValue $shared.issuers 'also'); notChecked = $shared.issuers.notChecked; own = (Get-ITPropertyValue $mac.issuers 'own') }
        findings   = $mac.findings
        references = $mac.references
    }
}

function Get-ITMacNetworkFact {
    <#
    .SYNOPSIS
        The network facts of a Mac package, in the shape the Windows ones have: the network services at collection and
        the collector's endpoint test summarised per service.
    .DESCRIPTION
        The macOS collector writes its endpoint test in the module's own format (docs/COLLECTOR.md, "The results
        file"), as connectivity/<time>.json, so it is read with the same reader (Read-ITConnectivityCheck) and
        summarised with the same function (ConvertTo-ITConnectivitySummary) as a test made on Windows. The services and
        the findings are the Mac's (Get-ITMacNetworkCatalog). Each run ran as root.

        Without any run the section has no data: Evidence is NoEvidence and Reason says why in the collector's own
        words (turned off, or the item failed), never a guess that the Mac could reach its services.
    .OUTPUTS
        IntuneTroubleshooter.NetworkFacts.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, $Network)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $catalog = $null
    try { $catalog = Get-ITMacNetworkCatalog }
    catch {
        Add-ITFactProblem -List $problems -Area 'Network' -Source 'Data/Facts/NetworkMac.json' -Message (Get-ITErrorText $_)
        return [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.NetworkFacts'; Evidence = 'NoEvidence'; Reason = 'The network data file could not be read.'; Adapters = $null; Snapshots = @(); Runs = @(); Groups = @(); Problems = $problems.ToArray(); Findings = @() }
    }
    if ($null -eq $Network) { $Network = Read-ITMacNetworkInput -Session $Session; foreach ($p in $Network.Problems) { $problems.Add($p) } }
    $adapters = [pscustomobject]@{
        Source   = $Network.Path
        Evidence = $(if ($Network.Recognised) { 'Read' } else { 'NoEvidence' })
        Reason   = $Network.Reason
        HostName = $null
        Adapters = @($Network.Adapters)
    }

    $paths = [string[]]@(foreach ($path in $Session.MacFiles.Keys) { if ($path -cmatch '^connectivity/[^/]+\.json$') { $path } })
    [Array]::Sort($paths, [System.StringComparer]::Ordinal)
    $runs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($path in $paths) {
        $display = "$($Session.MacPrefix)$path"
        try {
            $file = $Session.MacFiles[$path]
            $local = Get-ITSessionFile -Session $Session -File (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $display -Length $file.Length)
            $check = Read-ITConnectivityCheck -Path $local -SourceFile $display
            if ($check.Error) { Add-ITFactProblem -List $problems -Area 'Network' -Source $display -Message $check.Error; continue }
            foreach ($text in $check.Warnings) { Add-ITFactProblem -List $problems -Area 'Network' -Source $display -Message $text -Kind Unrecognised }
            $runs.Add((ConvertTo-ITConnectivitySummary -Check $check -Catalog $catalog -Kind 'Local' -Group 'Local' -GroupLabel 'Collected on the Mac by the IntuneTroubleshooter collector' -Adapters $adapters.Adapters -AdapterSource $adapters.Source))
        }
        catch { Add-ITFactProblem -List $problems -Area 'Network' -Source $display -Message (Get-ITErrorText $_) }
    }
    $groups = @(if ($runs.Count) { [pscustomobject]@{ Group = 'Local'; Label = $runs[0].GroupLabel; Kind = 'Local'; Account = $runs[0].Account; Runs = $runs.Count; Failed = (($runs | Measure-Object -Property Failed -Sum).Sum) } })

    $reasons = New-Object 'System.Collections.Generic.List[string]'
    if ($runs.Count -eq 0) {
        $record = $Session.MacCollection
        $item = @($record.Items | Where-Object { $_.Type -ceq 'Endpoint' }) | Select-Object -First 1
        if ($paths.Count) { $reasons.Add("The package has $($paths.Count) endpoint test file(s), and none could be read.") }
        elseif ($null -ne $item -and $item.Outcome -cne 'Collected') { $reasons.Add("The collector's endpoint test: $($item.Outcome)$(if ($item.Reason) { ". $($item.Reason)" })") }
        elseif ($record.EndpointTest) { $reasons.Add("The collector's endpoint test: $($record.EndpointTest). The package holds no results of it.") }
        else { $reasons.Add('The package holds no endpoint test results, and the collector''s record does not say why.') }
        $reasons.Add('This is not a live test: without these results the report cannot say whether the Mac could reach its services.')
    }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.NetworkFacts'
        Evidence   = $(if ($runs.Count) { 'Read' } else { 'NoEvidence' })
        Reason     = $(if ($reasons.Count) { $reasons -join ' ' })
        Adapters   = $adapters
        Snapshots  = @()
        Runs       = $runs.ToArray()
        Groups     = $groups
        Problems   = $problems.ToArray()
        Findings   = @(Get-ITNetworkFinding -Runs $runs.ToArray() -Catalog $catalog)
    }
}
