function Get-ITModuleManifest {
    <#
    .SYNOPSIS
        What the module's manifest says of it: Version, Prerelease, Copyright and LicenseUri.
    .DESCRIPTION
        From the loaded module, or, when it was loaded without its manifest (Import-Module of the .psm1, which gives
        version 0.0 and no PrivateData), from IntuneTroubleshooter.psd1 beside it. That file is read once a session.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    $module = $ExecutionContext.SessionState.Module
    $version = [string]$module.Version
    $copyright = [string]$module.Copyright
    $data = $module.PrivateData
    if ($null -eq $module.Version -or $module.Version -eq [version]'0.0') {
        if ($null -eq $script:ITManifestData) {
            $script:ITManifestData = Import-PowerShellDataFile -LiteralPath (Join-Path -Path $script:ModuleRoot -ChildPath 'IntuneTroubleshooter.psd1')
        }
        $version = [string]$script:ITManifestData['ModuleVersion']
        $copyright = [string]$script:ITManifestData['Copyright']
        $data = $script:ITManifestData['PrivateData']
    }
    $psData = $(if ($data -is [System.Collections.IDictionary] -and $data['PSData'] -is [System.Collections.IDictionary]) { $data['PSData'] } else { @{} })
    [pscustomobject]@{
        Version    = $version
        Prerelease = [string]$psData['Prerelease']
        Copyright  = $copyright
        LicenseUri = [string]$psData['LicenseUri']
    }
}

# The manifest as read from its file, when the module was loaded without it (Get-ITModuleManifest).
$script:ITManifestData = $null

function Get-ITModuleVersionText {
    <#
    .SYNOPSIS
        This module's version as the PowerShell Gallery names it: ModuleVersion, then '-' and the Prerelease label of
        the manifest when there is one (1.0.0, or 0.1.0-preview1).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $manifest = Get-ITModuleManifest
    $manifest.Version + $(if ($manifest.Prerelease) { "-$($manifest.Prerelease)" })
}

function ConvertTo-ITModuleVersion {
    <#
    .SYNOPSIS
        Reads a module version as the Gallery writes it: two to four numbers, an optional prerelease label after '-'
        (dot-separated parts of letters, digits and '-'), and optional build data after '+', which is ignored. Returns
        nothing for any other text, so the caller reports it as not recognised.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $Text)
    if ([string]::IsNullOrEmpty($Text)) { return }
    # [0-9], not \d: \d also matches the digits of other scripts, which [long] below refuses with an error.
    $match = [regex]::Match($Text, '^(?<numbers>[0-9]{1,9}(?:\.[0-9]{1,9}){1,3})(?:-(?<label>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$')
    if (-not $match.Success) { return }
    $numbers = [long[]]@(0, 0, 0, 0)
    $parts = $match.Groups['numbers'].Value.Split('.')
    for ($index = 0; $index -lt $parts.Count; $index++) { $numbers[$index] = [long]$parts[$index] }
    $label = $(if ($match.Groups['label'].Success) { $match.Groups['label'].Value })
    [pscustomobject]@{ Text = $Text; Numbers = $numbers; Prerelease = $label }
}

function Compare-ITModuleVersion {
    <#
    .SYNOPSIS
        Compares two versions from ConvertTo-ITModuleVersion as the Gallery (NuGet, SemVer 2.0.0) orders them: the
        numbers first (missing ones are 0); then a release above its prereleases; then the labels part by part, numeric
        parts by value and below parts with letters, others compared ordinally without regard to case, and a label that
        is a shorter start of another below it. Returns -1, 0 or 1.
    #>
    param($Left, $Right)
    for ($index = 0; $index -lt 4; $index++) {
        if ($Left.Numbers[$index] -lt $Right.Numbers[$index]) { return -1 }
        if ($Left.Numbers[$index] -gt $Right.Numbers[$index]) { return 1 }
    }
    if (-not $Left.Prerelease -and -not $Right.Prerelease) { return 0 }
    if (-not $Left.Prerelease) { return 1 }
    if (-not $Right.Prerelease) { return -1 }
    $leftParts = $Left.Prerelease.Split('.')
    $rightParts = $Right.Prerelease.Split('.')
    $count = [Math]::Min($leftParts.Count, $rightParts.Count)
    for ($index = 0; $index -lt $count; $index++) {
        $a = $leftParts[$index]
        $b = $rightParts[$index]
        $aNumeric = $a -match '^\d+$'
        $bNumeric = $b -match '^\d+$'
        if ($aNumeric -and $bNumeric) {
            # By value, without a size limit: fewer digits (leading zeros aside) is smaller, then ordinal.
            $a = $a.TrimStart('0'); $b = $b.TrimStart('0')
            if ($a.Length -ne $b.Length) { return $(if ($a.Length -lt $b.Length) { -1 } else { 1 }) }
            $order = [string]::CompareOrdinal($a, $b)
        }
        elseif ($aNumeric) { return -1 }
        elseif ($bNumeric) { return 1 }
        else { $order = [string]::Compare($a, $b, [StringComparison]::OrdinalIgnoreCase) }
        if ($order -ne 0) { return $(if ($order -lt 0) { -1 } else { 1 }) }
    }
    if ($leftParts.Count -eq $rightParts.Count) { return 0 }
    if ($leftParts.Count -lt $rightParts.Count) { return -1 }
    1
}

function Invoke-ITGalleryRequest {
    <#
    .SYNOPSIS
        The report's one network request: an HTTPS GET of the PowerShell Gallery's package feed, with the system proxy
        and a time limit. Tests replace this function; nothing else in the module calls the Gallery.
    .DESCRIPTION
        Sends no credentials (not to the proxy either) and no cookies; the user agent is the module name. The answer is
        limited to 4 MB. In Windows PowerShell 5.1, TLS 1.2 is added for the request when the process allows only older
        protocols, and the setting is put back afterwards. The wait is bounded by -TimeoutMilliseconds whatever the
        network does: the request runs as a task, and a task still running then is cancelled and left.
    .OUTPUTS
        The answer's text. Throws with the reason when there is no answer, the answer is not HTTP 200, or time runs out.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string] $Uri,
        [ValidateRange(100, 60000)][int] $TimeoutMilliseconds = 5000
    )
    $restoreProtocol = $null
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        Add-Type -AssemblyName System.Net.Http
        $protocol = [System.Net.ServicePointManager]::SecurityProtocol
        if ([int]$protocol -ne 0 -and -not ($protocol -band [System.Net.SecurityProtocolType]::Tls12)) {
            $restoreProtocol = $protocol
            [System.Net.ServicePointManager]::SecurityProtocol = $protocol -bor [System.Net.SecurityProtocolType]::Tls12
        }
    }
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.UseProxy = $true
    $handler.UseDefaultCredentials = $false
    $handler.UseCookies = $false
    $handler.MaxAutomaticRedirections = 3
    $client = New-Object System.Net.Http.HttpClient($handler)
    $cancel = New-Object System.Threading.CancellationTokenSource
    try {
        $client.Timeout = [TimeSpan]::FromMilliseconds($TimeoutMilliseconds)
        $client.MaxResponseContentBufferSize = 4MB
        $null = $client.DefaultRequestHeaders.UserAgent.TryParseAdd('IntuneTroubleshooter')
        $null = $client.DefaultRequestHeaders.Accept.TryParseAdd('application/atom+xml')
        $cancel.CancelAfter($TimeoutMilliseconds)
        $task = $client.GetAsync($Uri, [System.Net.Http.HttpCompletionOption]::ResponseContentRead, $cancel.Token)
        $finished = $false
        try { $finished = $task.Wait($TimeoutMilliseconds + 500) }
        catch {
            $inner = $_.Exception.GetBaseException()
            if ($inner -is [System.OperationCanceledException]) { throw (New-Object System.TimeoutException("No answer within $([Math]::Round($TimeoutMilliseconds / 1000.0, 1)) seconds.")) }
            throw $inner
        }
        if (-not $finished) {
            $cancel.Cancel()
            throw (New-Object System.TimeoutException("No answer within $([Math]::Round($TimeoutMilliseconds / 1000.0, 1)) seconds."))
        }
        $response = $task.Result
        try {
            $status = [int]$response.StatusCode
            if ($status -ne 200) { throw "The Gallery answered HTTP $status $($response.ReasonPhrase)." }
            $read = $response.Content.ReadAsStringAsync()
            if (-not $read.Wait($TimeoutMilliseconds)) { throw (New-Object System.TimeoutException('The answer was not read in time.')) }
            $read.Result
        }
        finally { $response.Dispose() }
    }
    finally {
        $cancel.Dispose()
        $client.Dispose()
        if ($null -ne $restoreProtocol) { [System.Net.ServicePointManager]::SecurityProtocol = $restoreProtocol }
    }
}

function ConvertFrom-ITGalleryFeed {
    <#
    .SYNOPSIS
        Reads the versions of one package from a page of the Gallery's v2 feed (Atom with OData properties).
    .DESCRIPTION
        Each entry's d:Id must be the package (compared without regard to case, as the Gallery does); d:Version is read
        with ConvertTo-ITModuleVersion and d:Published as UTC. An entry published on 1 January 1900 is unlisted (the
        Gallery's mark for a version its owner hid) and is left out. A version or date that cannot be read, or an entry
        for another package, is listed in Problems with what was found; the other entries are still read. XML that is
        not an Atom feed throws.
    .OUTPUTS
        Entries (Version, Text, PublishedUtc), Next (the address of the next page, or empty) and Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [Parameter(Mandatory)][string] $Name)
    $document = ConvertFrom-ITXml -Text $Text
    $atom = 'http://www.w3.org/2005/Atom'
    $root = $document.DocumentElement
    if ($null -eq $root -or $root.LocalName -ne 'feed' -or $root.NamespaceURI -ne $atom) {
        $found = $(if ($null -eq $root) { 'no root element' } else { "'$(Format-ITFoundValue $root.Name)'" })
        throw "The answer is not an Atom feed (root element: $found)."
    }
    $names = New-Object System.Xml.XmlNamespaceManager($document.NameTable)
    $names.AddNamespace('a', $atom)
    $names.AddNamespace('m', 'http://schemas.microsoft.com/ado/2007/08/dataservices/metadata')
    $names.AddNamespace('d', 'http://schemas.microsoft.com/ado/2007/08/dataservices')
    $problems = [System.Collections.Generic.List[string]]::new()
    $unlisted = [datetime]::new(1900, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $entries = @(foreach ($entry in @($root.SelectNodes('a:entry', $names))) {
            $properties = $entry.SelectSingleNode('m:properties', $names)
            if ($null -eq $properties) { $problems.Add('An entry has no properties (m:properties).'); continue }
            $id = $properties.SelectSingleNode('d:Id', $names)
            if ($null -eq $id -or -not [string]::Equals($id.InnerText, $Name, [StringComparison]::OrdinalIgnoreCase)) {
                $problems.Add("An entry is for another package ('$(if ($null -ne $id) { Format-ITFoundValue $id.InnerText })').")
                continue
            }
            $versionNode = $properties.SelectSingleNode('d:Version', $names)
            $versionText = $(if ($null -ne $versionNode) { $versionNode.InnerText })
            $version = ConvertTo-ITModuleVersion $versionText
            if ($null -eq $version) { $problems.Add("A version was not recognised: '$(Format-ITFoundValue $versionText)'."); continue }
            $publishedNode = $properties.SelectSingleNode('d:Published', $names)
            $publishedText = $(if ($null -ne $publishedNode) { $publishedNode.InnerText })
            $published = $null
            $parsed = [datetime]::MinValue
            $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
            if ($publishedText -and [datetime]::TryParseExact($publishedText, [string[]]@('yyyy-MM-ddTHH:mm:ss.FFFFFFF', 'yyyy-MM-ddTHH:mm:ss', 'yyyy-MM-ddTHH:mm:ss.FFFFFFFK', 'yyyy-MM-ddTHH:mm:ssK'), [Globalization.CultureInfo]::InvariantCulture, $styles, [ref] $parsed)) {
                $published = [datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc)
                if ($published.Date -eq $unlisted) { continue }
            }
            else { $problems.Add("The release date of $($version.Text) was not recognised: '$(Format-ITFoundValue $publishedText)'.") }
            [pscustomobject]@{ Version = $version; Text = $version.Text; PublishedUtc = $published }
        })
    $next = $null
    foreach ($link in @($root.SelectNodes('a:link', $names))) { if ($link.GetAttribute('rel') -eq 'next') { $next = $link.GetAttribute('href') } }
    [pscustomobject]@{ Entries = $entries; Next = $next; Problems = $problems.ToArray() }
}

function Get-ITVersionCheck {
    <#
    .SYNOPSIS
        Asks the PowerShell Gallery for the newest version of IntuneTroubleshooter, for the report's version notice.
    .DESCRIPTION
        One request (more only if the Gallery splits its answer into pages; at most 5), to
        https://www.powershellgallery.com/api/v2/FindPackagesById()?id='IntuneTroubleshooter', through
        Invoke-ITGalleryRequest. It sends the module name and nothing about the device, the package, the tenant or the
        user. Every page must come from the same address within the overall time limit.

        When this module is a prerelease, prereleases on the Gallery count; when it is a release, only releases count.
        State is Newer (a newer version counts), UpToDate (none does; Latest is the newest that counts, if any) or
        NotChecked, which -NoVersionCheck gives and any failure gives: no answer, a time-out, an answer that cannot be
        read. Reason says why it was not checked, or lists versions in the answer that were not recognised. This
        function never throws.
    .OUTPUTS
        An ordered dictionary: State, Current, Latest, LatestPublishedUtc, CheckedUtc, Reason.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [switch] $NoVersionCheck,
        [string] $Current = (Get-ITModuleVersionText),
        [ValidateRange(1, 60)][int] $TimeoutSeconds = 5
    )
    $name = 'IntuneTroubleshooter'
    $check = [ordered]@{ State = 'NotChecked'; Current = $Current; Latest = $null; LatestPublishedUtc = $null; CheckedUtc = $null; Reason = $null }
    if ($NoVersionCheck) { $check.Reason = 'The check for a newer version was turned off with -NoVersionCheck.'; return $check }
    $currentVersion = ConvertTo-ITModuleVersion $Current
    if ($null -eq $currentVersion) { $check.Reason = "This module's version, '$(Format-ITFoundValue $Current)', is not one the check can compare."; return $check }

    $address = "https://www.powershellgallery.com/api/v2/FindPackagesById()?id='$name'&semVerLevel=2.0.0"
    $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
    $entries = [System.Collections.Generic.List[object]]::new()
    $problems = [System.Collections.Generic.List[string]]::new()
    $page = 0
    while ($address) {
        $page++
        if ($page -gt 5) { $check.Reason = 'The PowerShell Gallery''s answer had more than 5 pages, which the check does not read.'; return $check }
        $remaining = [int]($deadline - [datetime]::UtcNow).TotalMilliseconds
        if ($remaining -lt 100) { $check.Reason = "The PowerShell Gallery did not answer within $TimeoutSeconds seconds."; return $check }
        $text = $null
        try { $text = Invoke-ITGalleryRequest -Uri $address -TimeoutMilliseconds $remaining }
        catch {
            $message = Format-ITFoundValue $_.Exception.GetBaseException().Message 300
            if ($_.Exception.GetBaseException() -is [System.TimeoutException]) { $check.Reason = "The PowerShell Gallery did not answer within $TimeoutSeconds seconds (offline, or blocked by a proxy or firewall?): $message" }
            else { $check.Reason = "The PowerShell Gallery could not be asked for the newest version: $message" }
            return $check
        }
        $feed = $null
        try { $feed = ConvertFrom-ITGalleryFeed -Text ([string]$text) -Name $name }
        catch { $check.Reason = "The PowerShell Gallery's answer could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"; return $check }
        foreach ($entry in $feed.Entries) { $entries.Add($entry) }
        foreach ($problem in $feed.Problems) { $problems.Add($problem) }
        $address = $null
        if ($feed.Next) {
            $nextUri = $null
            if (-not [Uri]::TryCreate([string]$feed.Next, [UriKind]::Absolute, [ref] $nextUri) -or $nextUri.Scheme -ne 'https' -or $nextUri.Host -ne 'www.powershellgallery.com') {
                $check.Reason = "The PowerShell Gallery's answer points to another address for the rest ('$(Format-ITFoundValue $feed.Next)'), which the check does not follow."
                return $check
            }
            $address = $nextUri.AbsoluteUri
        }
    }
    $check.CheckedUtc = [datetime]::UtcNow
    $note = $(if ($problems.Count) { "Not recognised in the Gallery's answer: $($problems -join ' ')" })
    if ($entries.Count -eq 0) {
        $check.CheckedUtc = $null
        $check.Reason = "The PowerShell Gallery lists no published version of $name.$(if ($note) { " $note" })"
        return $check
    }
    $newest = $null
    foreach ($entry in $entries) {
        if ($entry.Version.Prerelease -and -not $currentVersion.Prerelease) { continue }
        if ($null -eq $newest -or (Compare-ITModuleVersion $entry.Version $newest.Version) -gt 0) { $newest = $entry }
    }
    if ($null -eq $newest) {
        $check.State = 'UpToDate'
        $check.Reason = "The PowerShell Gallery lists only prereleases, which are not compared with a release.$(if ($note) { " $note" })"
        return $check
    }
    $check.Latest = $newest.Text
    $check.LatestPublishedUtc = $newest.PublishedUtc
    $check.State = $(if ((Compare-ITModuleVersion $newest.Version $currentVersion) -gt 0) { 'Newer' } else { 'UpToDate' })
    $check.Reason = $note
    $check
}
