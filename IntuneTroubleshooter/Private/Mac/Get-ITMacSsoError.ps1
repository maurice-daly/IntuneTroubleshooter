function Get-ITMacSsoErrorMeaning {
    <#
    .SYNOPSIS
        What an error of single sign-on on a Mac means: the entry of SsoErrorsMac.json for it, or of Entra.json for an
        AADSTS code, with the words for this Mac.
    .DESCRIPTION
        An entry with a text counts only when the error's own words start with it: a code alone can stand for several
        errors. A code that is in no list gets the kind Other and no meaning, so the report says that it is not known
        and never takes it as normal.
    .PARAMETER SsoExpected
        Platform SSO is meant for this Mac, so "there is none" is no longer normal.
    .PARAMETER SharedKeysOff
        A Platform SSO profile is installed that does not turn on Use Shared Device Keys.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyString()][string] $Domain, [Parameter(Mandatory)][string] $Code, [AllowNull()][string] $Text, [bool] $SsoExpected, [bool] $SharedKeysOff)
    $result = [ordered]@{ Id = $null; Kind = 'Other'; Name = $null; Title = $null; Meaning = $null; Action = $null; Reference = $null; Finding = $null; Short = $null; Known = $false; Mark = $null; Shared = $false }
    $take = {
        param($From)
        if ($null -eq $From) { return }
        foreach ($name in 'Id', 'Kind', 'Name', 'Title', 'Meaning', 'Action', 'Reference', 'Finding', 'Short', 'Mark') {
            $value = Get-ITPropertyValue $From $name.ToLowerInvariant()
            if ($null -ne $value) { $result[$name] = [string]$value }
        }
    }
    if ($Domain -ceq 'AADSTS') {
        $full = "AADSTS$Code"
        $entra = @(Get-ITPropertyList (Get-ITFactCatalog -Name Entra) 'codes' | Where-Object { [string]$_.code -ceq $full }) | Select-Object -First 1
        $own = @(Get-ITPropertyList $Catalog 'aadsts' | Where-Object { [string]$_.code -ceq $full }) | Select-Object -First 1
        & $take $entra
        # Entra.json names its own references; only that of the code list is meant when the Mac file has none for the code.
        $result.Reference = $(if ($null -ne $entra) { "entra.$($entra.reference)" })
        & $take $own
        $result.Known = $null -ne $entra -or $null -ne $own
        return [pscustomobject]$result
    }
    $id = "$Domain|$Code"
    $entry = $null
    foreach ($candidate in @(Get-ITPropertyList $Catalog 'errors')) {
        if (@(Get-ITPropertyList $candidate 'ids') -cnotcontains $id) { continue }
        $start = [string](Get-ITPropertyValue $candidate 'text')
        if ($start -and -not ([string]$Text).StartsWith($start, [System.StringComparison]::Ordinal)) { continue }
        $entry = $candidate
        break
    }
    if ($null -eq $entry) { return [pscustomobject]$result }
    & $take $entry
    $result.Known = $true
    if ($SsoExpected) { & $take (Get-ITPropertyValue $entry 'ssoExpected') }
    if ($SharedKeysOff) { & $take (Get-ITPropertyValue $entry 'sharedKeysOff') }
    [pscustomobject]$result
}

function Read-ITMacSsoLogText {
    <#
    .SYNOPSIS
        The errors in one text log of single sign-on: the log of Microsoft's extension, or Company Portal's.
    .DESCRIPTION
        Both write a line for each step, starting with a time. An error is found by its form, not by the words around
        it: AADSTS and a number, "Error Domain=X Code=N", "MaskedError(X, N)", "[errorCode:-N]" (the registration part
        of Company Portal), "error with code -N", "Error domain: X, Code: N" on lines of their own, and the tags and
        the phrase Microsoft documents. The same error twice in a line counts once, and a line with an AADSTS code
        counts as that code only, as the rest of the line repeats it.

        The time of a line is UTC in Company Portal's log. In the extension's log it is local, and most lines have the
        time in UTC between brackets behind the version of the library: that one counts, and its distance to the local
        time is used for the lines without it. Before the first such line, the Mac's time zone is used. A line whose
        time cannot be told is counted without a time.
    .OUTPUTS
        An object with Errors (Domain, Code, Text, AtUtc), Timed (a line starts with a time, so the file has the form of
        such a log) and FirstUtc and LastUtc of the log.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [switch] $LocalTime, [AllowNull()] $TimeZone, [Parameter(Mandatory)][string] $RegistrationDomain)
    $culture = [cultureinfo]::InvariantCulture
    $parse = { param([string] $Value) $at = [datetime]::MinValue; if ([datetime]::TryParseExact($Value, 'yyyy-MM-dd HH:mm:ss', $culture, [System.Globalization.DateTimeStyles]::None, [ref] $at)) { $at } }
    $stamp = '^(?<t>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})(?=[.:, ])'
    $lineStart = [regex]::new($stamp, [System.Text.RegularExpressions.RegexOptions]'Multiline, RightToLeft')
    $utcForm = [regex]::new('\bMSAL [^\[\r\n]{1,60}\[(?<u>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})')
    $form = [regex]::new('(?<aad>AADSTS)(?<c>[0-9]{4,8})|Error Domain=(?<d>[A-Za-z0-9._]{1,100}) Code=(?<c>-?[0-9]{1,12})(?: "(?<x>[^"\r\n]{1,200}))?|Masked(?:Error)?\((?<d>[A-Za-z.]{1,60}), ?(?<c>-?[0-9]{1,12})\)|\[errorCode: ?(?<reg>)(?<c>-?[0-9]{1,12})\](?: (?<x>[^\r\n]{1,200}))?|Error domain: (?<d>[A-Za-z0-9._]{1,100})(?<two>)(?:\\n|\s){1,8}Code: (?<c>-?[0-9]{1,12})|error with code (?<c>-[0-9]{1,12})|(?<![0-9A-Za-z-])(?<c>-42008)\b|\b(?<tag>)(?<c>4s8qh|4ut1e)\b|(?<phrase>)(?<c>Failed to sign the request)')
    # The distance between local time and UTC, as the lines themselves show it: where it was read, and its value.
    $offsets = New-Object 'System.Collections.Generic.List[object]'
    if ($LocalTime) {
        foreach ($found in $utcForm.Matches($Text)) {
            $begin = $lineStart.Match($Text, $found.Index)
            if (-not $begin.Success) { continue }
            $local = & $parse $begin.Groups['t'].Value
            $utc = & $parse $found.Groups['u'].Value
            if ($null -eq $local -or $null -eq $utc) { continue }
            # Rounded to a quarter of an hour: the two times are written a moment apart.
            $minutes = [int]([Math]::Round(($utc - $local).TotalMinutes / 15) * 15)
            if ([Math]::Abs($minutes) -le 900 -and ($offsets.Count -eq 0 -or $offsets[$offsets.Count - 1].Minutes -ne $minutes)) { $offsets.Add([pscustomobject]@{ Index = $begin.Index; Minutes = $minutes }) }
        }
    }
    $toUtc = {
        param([int] $Index, [string] $Value)
        $at = & $parse $Value
        if ($null -eq $at) { return }
        if (-not $LocalTime) { return [datetime]::SpecifyKind($at, [System.DateTimeKind]::Utc) }
        $minutes = $null
        foreach ($offset in $offsets) { if ($offset.Index -le $Index) { $minutes = $offset.Minutes } else { break } }
        $converted = $(if ($null -ne $minutes) { ConvertTo-ITUtcTime -LocalTime $at -BiasMinutes $minutes } else { ConvertTo-ITUtcTime -LocalTime $at -TimeZone $TimeZone })
        $converted.Utc
    }
    $errors = New-Object 'System.Collections.Generic.List[object]'
    $lines = [ordered]@{}
    foreach ($match in $form.Matches($Text)) {
        $begin = $lineStart.Match($Text, $match.Index)
        $line = $(if ($begin.Success) { $begin.Index } else { -1 })
        $domain = $(if ($match.Groups['aad'].Success) { 'AADSTS' } elseif ($match.Groups['reg'].Success) { $RegistrationDomain } elseif ($match.Groups['tag'].Success) { 'tag' } elseif ($match.Groups['phrase'].Success) { 'phrase' } else { $match.Groups['d'].Value })
        # Company Portal writes a registration error in one line, and again over several: the one line is counted.
        if ($match.Groups['two'].Success -and $domain -ceq $RegistrationDomain) { continue }
        $key = "$line"
        if (-not $lines.Contains($key)) { $lines[$key] = [pscustomobject]@{ AtUtc = $(if ($begin.Success) { & $toUtc $begin.Index $begin.Groups['t'].Value }); Found = [ordered]@{} } }
        $id = "$domain|$($match.Groups['c'].Value)"
        # Without a line start, each error stands for itself: nothing says that they belong together.
        if ($line -lt 0) { $id = "$id|$($match.Index)" }
        if (-not $lines[$key].Found.Contains($id)) { $lines[$key].Found[$id] = [pscustomobject]@{ Domain = $domain; Code = $match.Groups['c'].Value; Text = $(if ($match.Groups['x'].Success) { $match.Groups['x'].Value.Trim() }); AtUtc = $lines[$key].AtUtc } }
    }
    foreach ($line in $lines.Values) {
        $found = @($line.Found.Values)
        $entra = @($found | Where-Object { $_.Domain -ceq 'AADSTS' })
        foreach ($entry in $(if ($entra.Count) { $entra } else { $found })) { $errors.Add($entry) }
    }
    $result = [pscustomobject]@{ Errors = $errors.ToArray(); Timed = $false; FirstUtc = $null; LastUtc = $null }
    $begin = [regex]::Match($Text, $stamp, [System.Text.RegularExpressions.RegexOptions]::Multiline)
    if ($begin.Success) { $result.Timed = $true; $result.FirstUtc = & $toUtc $begin.Index $begin.Groups['t'].Value }
    $end = $lineStart.Match($Text)
    if ($end.Success) { $result.LastUtc = & $toUtc $end.Index $end.Groups['t'].Value }
    $result
}

function Get-ITMacSsoError {
    <#
    .SYNOPSIS
        The errors of single sign-on on a Mac, each kind once, with what it means, how often it came and when.
    .DESCRIPTION
        From three sources, each named with whether it was read and why not:
        - Apple's log, which the collector (0.1.6 or later) has counted: domain, code, known words, times;
        - the log of Microsoft's single sign-on extension, which macOS protects, so it is often missing;
        - Company Portal's log, of which only errors about sign-in and registration count. The rest are counted in
          Skipped.
        A source that was not read is said to be missing: no errors in it is another thing than no errors.

        Kind is Problem (makes a finding), Expected, Routine or Other (Get-ITMacSsoErrorMeaning). Ongoing is true when
        the error still came at the end of the evidence, by the rule of Measure-ITRepeat. The collector sends no single
        times of Apple's log, only how many attempts there were and the median time between them, by the same rule.

        Findings of Category SsoErrors: one for each documented problem, and one for each AADSTS code that is a problem.
        Their state comes from the items with their key (Get-ITFactFindingState).
    .PARAMETER PlatformSso
        What the identity facts found: Expected (Platform SSO is meant for this Mac), SharedKeysOff and MacOS (the version).
    .OUTPUTS
        IntuneTroubleshooter.MacSsoErrors.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $PlatformSso)
    $catalog = Get-ITFactCatalog -Name SsoErrorsMac
    $culture = [cultureinfo]::InvariantCulture
    $ends = $(if ($Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc })
    $zone = $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $sources = New-Object 'System.Collections.Generic.List[object]'
    $groups = [ordered]@{}
    $registration = [string](Get-ITPropertyValue $catalog 'registrationDomain')
    $signIn = [string[]]@(Get-ITPropertyList $catalog 'signInDomains')
    $whole = { param($Value) if ($Value -is [int] -or $Value -is [long]) { if ($Value -ge 0 -and $Value -le 1000000000) { [long]$Value } } }
    $time = {
        param($Value)
        $at = [datetime]::MinValue
        if ($Value -is [string] -and [datetime]::TryParseExact($Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", $culture, ([System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'), [ref] $at)) { $at }
    }
    # One kind of error of a source: the entry of the catalog when it is known, else its domain, code and words.
    $group = {
        param($Source, [string] $Domain, [string] $Code, [string] $Text)
        $means = Get-ITMacSsoErrorMeaning -Catalog $catalog -Domain $Domain -Code $Code -Text $Text -SsoExpected $PlatformSso.Expected -SharedKeysOff $PlatformSso.SharedKeysOff
        $key = "$($Source.id)|$(if ($means.Id) { $means.Id } else { "$Domain|$Code|$Text" })"
        if (-not $groups.Contains($key)) {
            $shown = $(switch -CaseSensitive ($Domain) { 'AADSTS' { "AADSTS$Code" } 'tag' { $Code } 'phrase' { $Code } '' { $Code } default { "$Domain $Code" } })
            $groups[$key] = [pscustomobject]@{ Source = $Source; Code = $shown; Means = $means; Texts = (New-Object 'System.Collections.Generic.List[string]'); Times = (New-Object 'System.Collections.Generic.List[datetime]'); Count = [long]0; First = $null; Last = $null; Every = $null; Ongoing = $null; Key = $key }
        }
        $entry = $groups[$key]
        if ($Text -and $entry.Texts.Count -lt 5 -and -not $entry.Texts.Contains($Text)) { $entry.Texts.Add($Text) }
        $entry
    }
    $span = {
        param($Entry, $First, $Last)
        if ($First -is [datetime] -and ($null -eq $Entry.First -or $First -lt $Entry.First)) { $Entry.First = $First }
        if ($Last -is [datetime] -and ($null -eq $Entry.Last -or $Last -gt $Entry.Last)) { $Entry.Last = $Last }
    }

    foreach ($source in @(Get-ITPropertyList $catalog 'sources')) {
        $state = [pscustomobject]@{ Id = [string]$source.id; Label = [string]$source.label; State = 'NotCollected'; Reason = $null; Path = $null; Files = 0; Errors = [long]0; Skipped = [long]0; FirstUtc = $null; LastUtc = $null; Note = [string]$source.note }
        $sources.Add($state)
        $file = [string](Get-ITPropertyValue $source 'file')
        $missing = "The package has no such log. The collector takes it from version $($source.since) on."
        if ($file) {
            $read = Read-ITMacJson -Session $Session -Path $file -Request ([string]$source.request)
            $state.Path = $read.Path
            if (-not $read.Found) { $state.Reason = $(if ($read.Outcome) { [string]$read.Reason } else { $missing }); continue }
            $fault = $read.Error
            $seen = [long]0
            $schema = Get-ITPropertyValue $read.Data 'schemaVersion'
            if (-not $fault -and $schema -ne 1) { $fault = "It has schemaVersion '$(Format-ITFoundValue $schema 40)', which this module does not read." }
            if ($fault) { $state.State = 'Unreadable'; $state.Reason = [string]$fault; Add-ITFactProblem -List $problems -Area 'Identity' -Source $read.Path -Message $fault; continue }
            $odd = 0
            foreach ($row in @(Get-ITPropertyList $read.Data 'errors')) {
                $domain = Get-ITPropertyValue $row 'domain'; $code = Get-ITPropertyValue $row 'code'; $text = Get-ITPropertyValue $row 'text'
                $count = & $whole (Get-ITPropertyValue $row 'count')
                $first = & $time (Get-ITPropertyValue $row 'firstUtc'); $last = & $time (Get-ITPropertyValue $row 'lastUtc')
                if ($domain -isnot [string] -or ($code -isnot [int] -and $code -isnot [long]) -or -not $count -or $null -eq $first -or $null -eq $last) { $odd++; continue }
                $entry = & $group $source $domain ([string]$code) $(if ($text -is [string]) { $text })
                $entry.Count += $count
                $state.Errors += $count
                $seen += $count
                $every = Get-ITPropertyValue $row 'everyMinutes'
                $later = $null -eq $entry.Last -or $last -ge $entry.Last
                & $span $entry $first $last
                # Rows of one kind have their own rhythm: that of the row with the latest error says whether it still comes.
                if ($later) {
                    $isNumber = $every -is [int] -or $every -is [long] -or $every -is [double] -or $every -is [decimal]
                    $entry.Every = $(if ($isNumber -and $every -gt 0 -and $every -le 525600) { [double]$every })
                    $entry.Ongoing = $(if ($null -ne $entry.Every -and $null -ne $ends) { ($ends - $last).TotalMinutes -le $entry.Every * 1.5 })
                }
            }
            if ($odd) { Add-ITFactProblem -List $problems -Area 'Identity' -Source $read.Path -Message "$odd error(s) are not in the form this module reads, and were left out." -Kind Unrecognised }
            $state.State = 'Read'
            $state.Files = 1
            $state.Skipped = [long](& $whole (Get-ITPropertyValue $read.Data 'withoutCode'))
            $records = & $whole (Get-ITPropertyValue $read.Data 'records')
            if (-not $odd -and $records -ne $seen + $state.Skipped) {
                $state.Reason = 'The list of errors does not add up to the number the collector counted, so errors can be missing.'
                Add-ITFactProblem -List $problems -Area 'Identity' -Source $read.Path -Message $state.Reason -Kind Unrecognised
            }
            $state.FirstUtc = & $time (Get-ITPropertyValue $read.Data 'firstUtc')
            $state.LastUtc = & $time (Get-ITPropertyValue $read.Data 'lastUtc')
            if ((Get-ITPropertyValue $read.Data 'finished') -ne $true) { $state.Reason = 'The collector could not see that the log was read to its end, so errors can be missing.' }
            $bad = & $whole (Get-ITPropertyValue $read.Data 'unread')
            if ($bad) { Add-ITFactProblem -List $problems -Area 'Identity' -Source $read.Path -Message "The collector could not read $bad line(s) of Apple's log, so errors can be missing." -Kind Unrecognised }
            continue
        }
        $folder = [string]$source.folder
        $state.Path = "$($Session.MacPrefix)$folder"
        $paths = @($Session.MacFiles.Keys | Where-Object { ([string]$_).StartsWith($folder, [System.StringComparison]::Ordinal) } | Sort-Object)
        if ($paths.Count -eq 0) {
            $item = @($Session.MacCollection.Items | Where-Object { $_.Request -ceq [string]$source.request }) | Select-Object -First 1
            $state.Reason = $(if ($item) { "The collector did not get it ($($item.Outcome)): $($item.Reason)" } else { $missing })
            continue
        }
        $timed = 0
        foreach ($path in $paths) {
            $display = "$($Session.MacPrefix)$path"
            try {
                $text = [string](Read-ITPackageText -Listing $Session.Listing -File $Session.MacFiles[$path] -MaxBytes 16MB)
                $log = Read-ITMacSsoLogText -Text $text -LocalTime:([string]$source.times -ceq 'Local') -TimeZone $zone -RegistrationDomain $registration
            }
            catch { Add-ITFactProblem -List $problems -Area 'Identity' -Source $display -Message (Format-ITFoundValue $_.Exception.GetBaseException().Message 300); continue }
            $state.Files++
            if ($log.Timed) { $timed++ }
            else { Add-ITFactProblem -List $problems -Area 'Identity' -Source $display -Message 'No line of the file starts with a date and a time as this module reads them, so errors can be missing.' -Kind Unrecognised }
            if ($log.FirstUtc -is [datetime] -and ($null -eq $state.FirstUtc -or $log.FirstUtc -lt $state.FirstUtc)) { $state.FirstUtc = $log.FirstUtc }
            if ($log.LastUtc -is [datetime] -and ($null -eq $state.LastUtc -or $log.LastUtc -gt $state.LastUtc)) { $state.LastUtc = $log.LastUtc }
            foreach ($found in $log.Errors) {
                $text = $(if ($found.Text) { Format-ITFoundValue $found.Text 160 })
                if ($source.all -ne $true -and $found.Domain -and $found.Domain -notin 'AADSTS', 'tag', 'phrase' -and $signIn -cnotcontains $found.Domain -and -not (Get-ITMacSsoErrorMeaning -Catalog $catalog -Domain $found.Domain -Code $found.Code -Text $text).Known) { $state.Skipped++; continue }
                $entry = & $group $source $found.Domain $found.Code $text
                $entry.Count++
                $state.Errors++
                if ($found.AtUtc -is [datetime]) { $entry.Times.Add($found.AtUtc) }
            }
        }
        if ($state.Files -eq 0) { $state.State = 'Unreadable'; $state.Reason = "None of the $($paths.Count) file(s) could be read." }
        else {
            $state.State = 'Read'
            if ($timed -lt $state.Files) { $state.Reason = "$($state.Files - $timed) of $($paths.Count) files have no line in the form this module reads, so errors can be missing." }
            if ($state.Files -lt $paths.Count) { $state.Reason = "$($paths.Count - $state.Files) of $($paths.Count) files could not be read, so errors can be missing." }
        }
    }

    $references = [ordered]@{}
    foreach ($property in (Get-ITPropertyValue $catalog 'references').PSObject.Properties) { $references[$property.Name] = [pscustomobject]@{ title = [string]$property.Value.title; url = [string]$property.Value.url } }
    $entraCatalog = Get-ITFactCatalog -Name Entra
    $items = @(foreach ($entry in $groups.Values) {
            if ($entry.Times.Count) {
                $repeat = Measure-ITRepeat -Times $entry.Times.ToArray() -EndUtc $ends
                & $span $entry $repeat.FirstUtc $repeat.LastUtc
                $entry.Every = $repeat.EveryMinutes
                $entry.Ongoing = $repeat.Ongoing
            }
            $means = $entry.Means
            if ([string]$means.Reference -like 'entra.*' -and -not $references.Contains($means.Reference)) {
                $page = Get-ITPropertyValue (Get-ITPropertyValue $entraCatalog 'references') $means.Reference.Substring(6)
                if ($null -ne $page) { $references[$means.Reference] = [pscustomobject]@{ title = [string]$page.title; url = [string]$page.url } }
            }
            [pscustomobject]@{
                Key          = $entry.Key
                Source       = [string]$entry.Source.id
                SourceLabel  = [string]$entry.Source.label
                Code         = $entry.Code
                Name         = $means.Name
                Title        = $means.Title
                Texts        = [string[]]$entry.Texts.ToArray()
                Kind         = $means.Kind
                Known        = $means.Known
                Mark         = $means.Mark
                Meaning      = $means.Meaning
                Action       = $means.Action
                Reference    = $means.Reference
                Finding      = $(if ($means.Kind -ceq 'Problem' -and $means.Finding) { "sso|$($means.Finding)$(if ($entry.Code -clike 'AADSTS*') { "|$($entry.Code)" })" })
                Short        = $means.Short
                Count        = $entry.Count
                FirstUtc     = $entry.First
                LastUtc      = $entry.Last
                EveryMinutes = $(if ($null -ne $entry.Every) { [Math]::Round([double]$entry.Every, 1) })
                Ongoing      = $entry.Ongoing
            }
        })
    $rank = @{ Problem = 0; Other = 1; Expected = 2; Routine = 3 }
    $items = @($items | Sort-Object @{ Expression = { $rank[[string]$_.Kind] } }, @{ Expression = { $_.Known } }, @{ Expression = { $_.Count }; Descending = $true }, Key)
    $counts = [ordered]@{ Problem = [long]0; Other = [long]0; Expected = [long]0; Routine = [long]0 }
    foreach ($item in $items) { $counts[[string]$item.Kind] += $item.Count }

    # ---- the findings: one for each problem, whichever sources show it ----
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $stampText = { param($At) if ($At -is [datetime]) { "$($At.ToString('yyyy-MM-dd HH:mm:ss', $culture)) UTC" } else { 'a time not recorded' } }
    $integrity = $null
    foreach ($key in @($items | Where-Object { $_.Finding } | ForEach-Object { $_.Finding } | Select-Object -Unique)) {
        $same = @($items | Where-Object { $_.Finding -ceq $key })
        $seen = (@($same | ForEach-Object { "$($_.SourceLabel): $($_.Code)$(if ($_.Texts.Count) { " '$($_.Texts[0])'" } elseif ($_.Name) { " ($($_.Name))" }), $(if ($_.Count -eq 1) { 'once' } else { "$($_.Count) times" }), last at $(& $stampText $_.LastUtc)." })) -join ' '
        $name = ($key -split '\|')[1]
        $confidence = $null
        $isEntra = ($key -split '\|').Count -gt 2
        if ($isEntra) {
            $words = Get-ITPropertyValue (Get-ITPropertyValue $entraCatalog 'findings') $name
            $first = $same[0]
            $title = "$($words.title): $($first.Short)"
            $id = "SsoErrors.$($words.id)"
            $summary = "$seen $($first.Meaning) $($words.impact)"
            $advice = [string]$first.Action
            $pages = @($(if ($first.Reference) { $first.Reference }))
            $problem = New-ITFindingProblem ([string]$words.title) $null
        }
        else {
            $words = Get-ITPropertyValue (Get-ITPropertyValue $catalog 'findings') $name
            if ($name -ceq 'teamIdentifier' -and $null -eq $integrity) {
                $protection = Read-ITMacText -Session $Session -Path 'commands/protection.txt' -Request 'System Integrity Protection, Gatekeeper, firewall, system extensions'
                $integrity = $(if ([string]$protection.Text -match '(?m)^\s*System Integrity Protection status:\s*(?<value>enabled|disabled)\.?\s*$') { $Matches['value'] } else { 'unknown' })
            }
            # The error and its cause seen together say more than the error alone.
            if ($name -ceq 'teamIdentifier' -and $integrity -cne 'disabled') { $confidence = 'Possible' }
            $version = $(if ($PlatformSso.MacOS) { " This Mac had macOS $(Format-ITFoundValue $PlatformSso.MacOS 40) at collection." })
            $title = [string]$words.title
            $id = [string]$words.id
            $summary = ([string]$words.summary).Replace('{seen}', $seen).Replace('{version}', [string]$version).Replace('{integrity}', $(switch ($integrity) { 'disabled' { ' It was off at collection.' } 'enabled' { ' It was on at collection, so it was turned on since, or something else is the cause.' } default { ' Whether it is off on this Mac is not known: the package does not show it.' } }))
            $advice = [string]$words.recommendation
            $pages = @(Get-ITPropertyList $words 'references')
            $problem = New-ITFindingProblem ([string]$words.problem) ([string]$words.problems)
        }
        $findings.Add([pscustomobject]@{
                PSTypeName      = 'IntuneTroubleshooter.FactFinding'
                Id              = $id
                Category        = 'SsoErrors'
                Title           = $title
                Severity        = [string]$words.severity
                Confidence      = $(if ($confidence) { $confidence } else { [string]$words.confidence })
                Summary         = $summary
                Cause           = $null
                Mark            = 'Documented'
                Recommendations = [string[]]@($(if ($advice) { $advice }))
                References      = @(foreach ($page in $pages) { if ($references.Contains([string]$page)) { $references[[string]$page] } })
                Evidence        = @(foreach ($item in $same) {
                        $from = @($sources | Where-Object { $_.Id -ceq $item.Source })[0]
                        [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $from.Path; Record = $null; Timestamp = $item.LastUtc; TimeBasis = $(if ($null -ne $item.LastUtc) { 'Utc' } else { 'Unknown' }); EventId = $null; CorrelationId = $null; Excerpt = "$($item.Code)$(if ($item.Texts.Count) { " '$($item.Texts[0])'" }), $($item.Count) time(s)" }
                    })
                Setting         = $null
                InstanceKey     = $key
                Subject         = 'Single sign-on'
                Problem         = $problem
                ErrorCode       = $same[0].Code
            })
    }

    # ---- what it comes to ----
    $read = @($sources | Where-Object { $_.State -ceq 'Read' })
    $gaps = @($sources | Where-Object { $_.State -cne 'Read' -or $_.Reason })
    $first = $null; $last = $null
    foreach ($item in $items) { if ($item.FirstUtc -is [datetime] -and ($null -eq $first -or $item.FirstUtc -lt $first)) { $first = $item.FirstUtc }; if ($item.LastUtc -is [datetime] -and ($null -eq $last -or $item.LastUtc -gt $last)) { $last = $item.LastUtc } }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.MacSsoErrors'
        Evidence   = $(if ($read.Count -eq 0) { 'NoEvidence' } elseif ($gaps.Count) { 'Partial' } else { 'Read' })
        Reason     = $(if ($gaps.Count) { (@($gaps | ForEach-Object { "$($_.Label): $($_.Reason)" })) -join ' ' })
        FirstUtc   = $first
        LastUtc    = $last
        EndUtc     = $ends
        Counts     = [pscustomobject]$counts
        Items      = [object[]]$items
        Sources    = [object[]]$sources.ToArray()
        References = [pscustomobject]$references
        Findings   = $findings.ToArray()
        Problems   = $problems.ToArray()
    }
}
