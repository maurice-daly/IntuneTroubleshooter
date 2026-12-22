function Get-ITLocalItemList {
    <#
    .SYNOPSIS
        The items a local collection gathers (Data/LocalCollection.json), checked, in Intune's order.
    .DESCRIPTION
        The list is module data, never read from a package or a log. It is checked when loaded: a list that breaks a rule
        below is a defect of the module and stops the collection with a message naming the item, rather than running
        something unexpected. The rules: items numbered 1 to n in order; a known type; a source of Documented, Observed or
        Both, with the Learn text for a documented item; a command is skipped with a reason or runs a program in the
        System32 folder named by letters, digits, '-' and '_' only, with fixed arguments; a file item is skipped with a
        reason or has a path that starts with a known folder; every placeholder is known; an optIn names a known switch
        of New-IntuneDiagnosticPackage ($script:ITLocalOptIns) and comes with an optInReason (text, the reason the skip
        gives), and an optInReason comes only with an optIn; a packCab only on a command that runs, with from (named in
        its arguments) and cab (ending in .cab) in the run's private temporary folder, at least one file, each with a
        plain name (and name in the cab, as), a required that is true or false when given, and no name in the cab twice,
        and a note that is text when given; an optInRun (one run, or a list of runs, each giving the arguments a command
        runs with when all its switches are given) only on a command that runs and has no optIn, each run with one or
        more known switches (a name or a list, none twice), at least one argument, all text, a cab in the run's private
        temporary folder that ends in .cab, is named in those arguments and, on an item that packs a cab, is the cab it
        packs, plain file names in requires, a time limit between 1 and 3600 seconds when given, a note, and confirm
        text (what the run changes on the device, which New-IntuneDiagnosticPackage asks about before it runs); the
        runs' switches must nest, and no two runs may have the same switches.
    .OUTPUTS
        An object with ListDate, DocumentedAt and Items (the items as read from the file).
    #>
    [CmdletBinding()]
    param([string] $Path = (Join-Path $script:ModuleRoot 'Data\LocalCollection.json'))

    $text = [System.IO.File]::ReadAllText($Path)
    $list = ConvertFrom-ITJson -Text $text
    $listDate = [string](Get-ITPropertyValue $list 'listDate')
    $parsed = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($listDate, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) {
        throw "The local collection list '$Path' has no listDate in the form yyyy-MM-dd."
    }
    # Assigned first: Get-ITPropertyValue returns a list as one object, which @() would wrap instead of unrolling.
    $items = Get-ITPropertyValue $list 'items'
    $items = @($items)
    if ($items.Count -eq 0) { throw "The local collection list '$Path' has no items." }

    $placeholders = '{Windows}', '{ProgramData}', '{ProgramFiles}', '{SystemTemp}', '{OwnTemp}', '{Work}', '{ComputerName}', '{Stamp}'
    $expected = 1
    foreach ($item in $items) {
        $number = Get-ITPropertyValue $item 'number'
        $label = "Item $number of the local collection list"
        if ($number -ne $expected) { throw "$label is out of order: item $expected was expected." }
        $expected++
        $type = Get-ITPropertyValue $item 'type'
        if ('RegistryKey', 'Command', 'Events', 'FoldersFiles' -cnotcontains $type) { throw "$label has an unknown type '$type'." }
        if (-not (Get-ITPropertyValue $item 'request')) { throw "$label has no request." }
        $source = Get-ITPropertyValue $item 'source'
        if ('Documented', 'Observed', 'Both' -cnotcontains $source) { throw "$label has an unknown source '$source'." }
        if (($source -ne 'Observed') -ne [bool](Get-ITPropertyValue $item 'documented')) { throw "$label is '$source' but its Learn text does not match that." }
        $skip = Get-ITPropertyValue $item 'skip'
        $values = New-Object 'System.Collections.Generic.List[string]'
        $values.Add([string](Get-ITPropertyValue $item 'request'))
        if ($type -eq 'Command' -and -not $skip) {
            $exe = [string](Get-ITPropertyValue $item 'exe')
            if ($script:ITLocalPrograms -cnotcontains $exe) { throw "$label runs '$exe', which is not one of the Windows programs a local collection runs." }
            $arguments = Get-ITPropertyValue $item 'args'
            foreach ($argument in @($arguments)) {
                if ($argument -isnot [string]) { throw "$label has an argument that is not text." }
                $values.Add($argument)
            }
            $timeout = Get-ITPropertyValue $item 'timeoutSeconds'
            if (-not ($timeout -is [int] -or $timeout -is [long]) -or $timeout -lt 1 -or $timeout -gt 3600) { throw "$label has no time limit between 1 and 3600 seconds." }
        }
        $pack = Get-ITPropertyValue $item 'packCab'
        if ($null -ne $pack) {
            if ($type -ne 'Command' -or $skip) { throw "$label packs a cab but is not a command that runs." }
            $from = Get-ITPropertyValue $pack 'from'
            $cab = Get-ITPropertyValue $pack 'cab'
            # Assigned first: Get-ITPropertyValue returns an array as one object.
            $packFiles = Get-ITPropertyValue $pack 'files'
            $packFiles = @($packFiles | Where-Object { $null -ne $_ })
            $note = Get-ITPropertyValue $pack 'note'
            foreach ($packPath in $from, $cab) {
                if (-not ($packPath -is [string] -and $packPath -cmatch '^\{OwnTemp\}\\[^*?]+$') -or $packPath -match '\\\.\.(\\|$)') { throw "$label packs a cab with '$packPath', which is not a path in the run's private temporary folder." }
                $values.Add($packPath)
            }
            if ($cab -notmatch '\.cab$') { throw "$label packs a cab named '$cab', which does not end in .cab." }
            if ($packFiles.Count -eq 0) { throw "$label packs a cab but lists no files." }
            $inCab = @{}
            foreach ($packFile in $packFiles) {
                $names = @((Get-ITPropertyValue $packFile 'name'), (Get-ITPropertyValue $packFile 'as'))
                if ($null -eq $names[1]) { $names = @($names[0]) }
                foreach ($name in $names) {
                    if (-not ($name -is [string] -and $name -match '^[A-Za-z0-9._-]+$' -and $name -notmatch '^\.+$')) { throw "$label packs '$name', which is not a plain file name." }
                }
                $required = Get-ITPropertyValue $packFile 'required'
                if ($null -ne $required -and $required -isnot [bool]) { throw "$label packs '$($names[0])' with a required value that is not true or false." }
                $key = $names[-1].ToLowerInvariant()
                if ($inCab.ContainsKey($key)) { throw "$label packs two files as '$($names[-1])'." }
                $inCab[$key] = $true
            }
            if (@($arguments) -cnotcontains $from) { throw "$label packs a cab from '$from', which its arguments do not name." }
            if ($null -ne $note -and $note -isnot [string]) { throw "$label has a packCab note that is not text." }
        }
        $otherValue = Get-ITPropertyValue $item 'optInRun'
        if ($null -ne $otherValue) {
            if ($type -ne 'Command' -or $skip) { throw "$label has an optInRun but is not a command that runs." }
            if ($null -ne (Get-ITPropertyValue $item 'optIn')) { throw "$label has both an optIn and an optInRun." }
            # One run (an object) or several (a list). Assigned first: Get-ITPropertyValue returns a list as one object.
            $otherRuns = @($otherValue | Where-Object { $null -ne $_ })
            if ($otherRuns.Count -eq 0) { throw "$label has an optInRun with no runs." }
            $switchSets = New-Object 'System.Collections.Generic.List[object]'
            foreach ($other in $otherRuns) {
                if ($other -isnot [System.Management.Automation.PSCustomObject]) { throw "$label has an optInRun that is not an object." }
                $otherSwitches = Get-ITLocalRunSwitch -Run $other
                if ($otherSwitches.Count -eq 0) { throw "$label has an optInRun with no switch." }
                foreach ($otherSwitch in $otherSwitches) {
                    if ($script:ITLocalOptIns -cnotcontains $otherSwitch) { throw "$label runs with other arguments for an unknown switch '$otherSwitch'. Known: $($script:ITLocalOptIns -join ', ')." }
                }
                if (@($otherSwitches | Select-Object -Unique).Count -ne $otherSwitches.Count) { throw "$label has an optInRun that names a switch twice." }
                # Assigned first: Get-ITPropertyValue returns an array as one object.
                $otherArguments = Get-ITPropertyValue $other 'args'
                if ($null -eq $otherArguments -or @($otherArguments).Count -eq 0) { throw "$label has an optInRun with no arguments." }
                foreach ($argument in @($otherArguments)) {
                    if ($argument -isnot [string]) { throw "$label has an optInRun argument that is not text." }
                    $values.Add($argument)
                }
                $otherCab = Get-ITPropertyValue $other 'cab'
                if (-not ($otherCab -is [string] -and $otherCab -cmatch '^\{OwnTemp\}\\[^*?]+$') -or $otherCab -match '\\\.\.(\\|$)') { throw "$label has an optInRun cab '$otherCab', which is not a path in the run's private temporary folder." }
                if ($otherCab -notmatch '\.cab$') { throw "$label has an optInRun cab '$otherCab', which does not end in .cab." }
                if (@($otherArguments) -cnotcontains $otherCab) { throw "$label has an optInRun cab '$otherCab', which its arguments do not name." }
                if ($null -ne $pack -and $otherCab -cne $cab) { throw "$label has an optInRun cab '$otherCab' that is not the cab it packs ('$cab'), so the item that copies it would not find it." }
                $values.Add($otherCab)
                $requires = Get-ITPropertyValue $other 'requires'
                foreach ($name in @($requires | Where-Object { $null -ne $_ })) {
                    if (-not ($name -is [string] -and $name -match '^[A-Za-z0-9._-]+$' -and $name -notmatch '^\.+$')) { throw "$label has an optInRun that requires '$name', which is not a plain file name." }
                }
                $otherTimeout = Get-ITPropertyValue $other 'timeoutSeconds'
                if ($null -ne $otherTimeout -and (-not ($otherTimeout -is [int] -or $otherTimeout -is [long]) -or $otherTimeout -lt 1 -or $otherTimeout -gt 3600)) { throw "$label has an optInRun time limit that is not between 1 and 3600 seconds." }
                $otherNote = Get-ITPropertyValue $other 'note'
                if (-not ($otherNote -is [string] -and $otherNote.Trim())) { throw "$label has an optInRun with no note saying how that run differs." }
                $confirm = Get-ITPropertyValue $other 'confirm'
                if (-not ($confirm -is [string] -and $confirm.Trim())) { throw "$label has an optInRun with no confirm text saying what that run changes on the device." }
                $switchSets.Add([pscustomobject]@{ Names = $otherSwitches })
            }
            # The runs' switches must nest (each run's switches include those of the run with fewer), so the run with
            # the most switches given is the only one that fits and which run starts is never unclear.
            $ordered = @($switchSets | Sort-Object { $_.Names.Count })
            for ($index = 1; $index -lt $ordered.Count; $index++) {
                $smaller = $ordered[$index - 1].Names
                $larger = $ordered[$index].Names
                $shown = "-$($smaller -join ' -') and -$($larger -join ' -')"
                if ($smaller.Count -eq $larger.Count) {
                    if (@($smaller | Where-Object { $larger -cnotcontains $_ }).Count -eq 0) { throw "$label has two optInRuns for the same switches (-$($larger -join ' -'))." }
                    throw "$label has optInRuns for $shown, whose switches do not nest, so which one runs could be unclear."
                }
                if (@($smaller | Where-Object { $larger -cnotcontains $_ }).Count) { throw "$label has optInRuns for $shown, whose switches do not nest, so which one runs could be unclear." }
            }
        }
        if ($type -eq 'FoldersFiles' -and -not $skip) {
            $path = [string](Get-ITPropertyValue $item 'path')
            if ($path -cnotmatch '^\{(Windows|ProgramData|ProgramFiles|SystemTemp|OwnTemp)\}\\') { throw "$label copies '$path', which does not start with a known folder." }
            if ($path -match '\\\.\.(\\|$)' -or $path.Substring(0, $path.LastIndexOf('\')) -match '[*?]') { throw "$label copies '$path': only the last part of a path may hold a wildcard." }
            $values.Add($path)
        }
        foreach ($value in $values) {
            foreach ($match in [regex]::Matches($value, '\{[A-Za-z]+\}')) {
                if ($placeholders -cnotcontains $match.Value) { throw "$label has an unknown placeholder '$($match.Value)'." }
            }
        }
        $producer = Get-ITPropertyValue $item 'producedBy'
        if ($null -ne $producer -and ($producer -ge $number -or $producer -lt 1)) { throw "$label is produced by item $producer, which does not run before it." }
        $optIn = Get-ITPropertyValue $item 'optIn'
        if ($null -ne $optIn -and $script:ITLocalOptIns -cnotcontains $optIn) { throw "$label is run by an unknown switch '$optIn'. Known: $($script:ITLocalOptIns -join ', ')." }
        $optInReason = Get-ITPropertyValue $item 'optInReason'
        if ($null -ne $optIn -and -not ($optInReason -is [string] -and $optInReason.Trim())) { throw "$label is left to -$optIn but has no optInReason saying why it is off by default." }
        if ($null -eq $optIn -and $null -ne $optInReason) { throw "$label has an optInReason but no optIn." }
    }
    [pscustomobject]@{
        ListDate     = $listDate
        DocumentedAt = [string](Get-ITPropertyValue $list 'documentedAt')
        Items        = $items
    }
}

function Get-ITLocalRunSwitch {
    <#
    .SYNOPSIS
        The switches one run of an item's optInRun names (its switch: one name or a list), as text.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] $Run)
    # Assigned first: Get-ITPropertyValue returns a list as one object, which @() would wrap instead of unrolling.
    $named = Get-ITPropertyValue $Run 'switch'
    , [string[]]@($named | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
}

function Get-ITLocalOptInRun {
    <#
    .SYNOPSIS
        The other way an item runs (one run of its optInRun) when all the switches of that run were given, or nothing.
    .DESCRIPTION
        An optInRun replaces the item's arguments, and its packCab, while its switches are given: item 33 runs
        MdmDiagnosticsTool with Intune's Autopilot areas and -cab under -IncludeAutopilot, and with the tpm area too under
        -IncludeAutopilot -IncludeTpm. Of the runs whose switches were all given, the one with the most switches is
        returned; Get-ITLocalItemList has checked that the runs' switches nest, so there is only one. Switches are
        compared case-sensitively, as optIn is.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Item, [AllowEmptyCollection()][string[]] $OptIn = @())
    $runs = Get-ITPropertyValue $Item 'optInRun'
    if ($null -eq $runs) { return }
    $chosen = $null
    $chosenCount = 0
    foreach ($run in @($runs | Where-Object { $null -ne $_ })) {
        $names = Get-ITLocalRunSwitch -Run $run
        if ($names.Count -eq 0) { continue }
        if (@($names | Where-Object { @($OptIn) -cnotcontains $_ }).Count) { continue }
        if ($names.Count -gt $chosenCount) { $chosen = $run; $chosenCount = $names.Count }
    }
    if ($null -ne $chosen) { $chosen }
}

function Get-ITLocalOptInProblem {
    <#
    .SYNOPSIS
        For each switch given that would change nothing, because the only runs that use it need another switch too, a
        sentence that says so; otherwise nothing.
    .DESCRIPTION
        -IncludeTpm is used only by item 33's run for -IncludeAutopilot -IncludeTpm: given alone, it would run nothing
        and change nothing, which would leave the person thinking the tpm area was collected. A switch that turns an item
        on (optIn) or belongs to the run an item would use is in use. Items skipped for good are not looked at.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Items, [AllowEmptyCollection()][string[]] $OptIn = @())
    foreach ($switch in @($OptIn)) {
        $used = $false
        $needs = New-Object 'System.Collections.Generic.List[string]'
        $users = New-Object 'System.Collections.Generic.List[string]'
        foreach ($item in $Items) {
            if (Get-ITPropertyValue $item 'skip') { continue }
            if ([string](Get-ITPropertyValue $item 'optIn') -ceq $switch) { $used = $true; break }
            $chosen = Get-ITLocalOptInRun -Item $item -OptIn $OptIn
            if ($null -ne $chosen -and (Get-ITLocalRunSwitch -Run $chosen) -ccontains $switch) { $used = $true; break }
            $runs = Get-ITPropertyValue $item 'optInRun'
            foreach ($run in @($runs | Where-Object { $null -ne $_ })) {
                $names = Get-ITLocalRunSwitch -Run $run
                if ($names -cnotcontains $switch) { continue }
                $number = [string](Get-ITPropertyValue $item 'number')
                if (-not $users.Contains($number)) { $users.Add($number) }
                foreach ($name in $names) { if ($name -cne $switch -and @($OptIn) -cnotcontains $name -and -not $needs.Contains($name)) { $needs.Add($name) } }
            }
        }
        if (-not $used -and $needs.Count) {
            "-$switch changes nothing without -$($needs -join ' and -'): item $($users -join ', ') runs with it only together with $(if ($needs.Count -eq 1) { 'that switch' } else { 'those switches' })."
        }
    }
}

function Get-ITLocalRunPlan {
    <#
    .SYNOPSIS
        Which items of the list a run would start, for the confirmation text and the elevation warning.
    .DESCRIPTION
        Follows Get-ITLocalSkipReason in the list's order: an item is not started when it is skipped for good (skip),
        left to a switch that was not given (optIn), needs elevation in a session that is not elevated, or copies the
        file of an earlier item (producedBy) that is not started. ElevationOnly lists the items that need elevation and
        would otherwise be started, so the warning names only items that elevation alone would collect. OptInRun lists
        the items that would be started with the other arguments a given switch sets (Get-ITLocalOptInRun).
    .OUTPUTS
        An object with Run (the items that would be started), ElevationOnly and OptInRun.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Items,
        [AllowEmptyCollection()][string[]] $OptIn = @(),
        [Parameter(Mandatory)][bool] $Elevated
    )
    $whenElevated = @{}
    $here = @{}
    $run = New-Object 'System.Collections.Generic.List[object]'
    $elevationOnly = New-Object 'System.Collections.Generic.List[object]'
    $otherRun = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in $Items) {
        $number = [int](Get-ITPropertyValue $item 'number')
        if (Get-ITPropertyValue $item 'skip') { continue }
        $switch = Get-ITPropertyValue $item 'optIn'
        if ($null -ne $switch -and @($OptIn) -cnotcontains [string]$switch) { continue }
        $producer = Get-ITPropertyValue $item 'producedBy'
        if ($null -ne $producer -and -not $whenElevated.ContainsKey([int]$producer)) { continue }
        $whenElevated[$number] = $true
        if ((Get-ITPropertyValue $item 'needsElevation') -eq $true -and -not $Elevated) { $elevationOnly.Add($item); continue }
        if ($null -ne $producer -and -not $here.ContainsKey([int]$producer)) { continue }
        $here[$number] = $true
        $run.Add($item)
        if ($null -ne (Get-ITLocalOptInRun -Item $item -OptIn $OptIn)) { $otherRun.Add($item) }
    }
    [pscustomobject]@{ Run = $run.ToArray(); ElevationOnly = $elevationOnly.ToArray(); OptInRun = $otherRun.ToArray() }
}

function ConvertTo-ITFlatName {
    <#
    .SYNOPSIS
        The name Intune gives an item in a flattened package, from its request text.
    .DESCRIPTION
        Every run of characters other than letters, digits, '-' and ';' becomes one '_', '_' is trimmed from both ends,
        and the result is cut to 80 characters. Inferred from the item names of real packages (all 89 items of the
        observed list give the names those packages hold); Microsoft does not document the rule.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Request)
    $flat = [regex]::Replace($Request, '[^A-Za-z0-9;\-]+', '_').Trim('_')
    if ($flat.Length -gt 80) { $flat = $flat.Substring(0, 80) }
    $flat
}

function Resolve-ITLocalText {
    <#
    .SYNOPSIS
        Text from the local collection list with its placeholders filled in from the run's folders.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [Parameter(Mandatory)][hashtable] $Folder)
    $result = $Text
    foreach ($key in $Folder.Keys) { $result = $result.Replace("{$key}", [string]$Folder[$key]) }
    if ($result -match '\{[A-Za-z]+\}') { throw "'$Text' has a placeholder with no value." }
    $result
}

function ConvertTo-ITWin32HResult {
    <#
    .SYNOPSIS
        An exit code as Intune records it in results.xml: 0 stays 0, a Windows error code n becomes HRESULT_FROM_WIN32(n)
        (0x8007xxxx), and a negative code is already an HRESULT. Returns the value as a signed 32-bit number.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][long] $Code)
    if ($Code -eq 0) { return 0 }
    if ($Code -lt 0 -and $Code -ge [int]::MinValue) { return [int]$Code }
    # Decimal, not hex: PowerShell reads 0x80070000 as a negative Int32, which is easy to get wrong in arithmetic.
    # -2147024896 is 0x80070000; -2147467259 is E_FAIL (0x80004005).
    if ($Code -gt 0 -and $Code -le 65535) { return [int](-2147024896 + $Code) }
    # Above 0xFFFF a code cannot be a Windows error code; a code above 0x7FFFFFFF is taken as an unsigned HRESULT.
    if ($Code -gt [int]::MaxValue -and $Code -le [uint32]::MaxValue) { return [int]($Code - 4294967296) }
    -2147467259
}
