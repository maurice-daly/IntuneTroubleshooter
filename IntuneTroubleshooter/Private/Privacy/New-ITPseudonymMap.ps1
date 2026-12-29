function New-ITPseudonymMap {
    <#
    .SYNOPSIS
        The state of one redaction: which token stands for which value, and what is known about the values.
    .DESCRIPTION
        A token is made of its class and a number, in the order in which the values are met (DEVICE-0001, user0001). It
        holds nothing of the value: not a hash and not a part of it. The state lives in memory only and is never written,
        so nobody can turn a redacted report back.

        While the text is worked on, a token is held by a short mark (U+FDD0, two characters for its number, U+FDD1), so
        no later pattern can match a part of a token. Expand-ITPseudonymMark puts the tokens in at the end.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Makes an object only.')]
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][hashtable] $Catalog)
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    @{
        Catalog       = $Catalog
        # Set while a text is checked: nothing is replaced then, and a value that would be is a leak.
        Check         = $false
        # "class|value" to its mark, and the tokens by number.
        Marks         = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        Tokens        = [System.Collections.Generic.List[string]]::new()
        Counters      = @{}
        # Tokens that stood in the text before this redaction: their numbers are not used again.
        Reserved      = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        # Tokens that may stand in the text: the ones made here, and those of a result that was redacted before.
        Allowed       = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        # An account by its letters and digits, to its number: riley.morgan, RileyMorgan and "Riley Morgan" are one.
        Accounts      = [System.Collections.Generic.Dictionary[string, int]]::new($ignoreCase)
        # Values to look for everywhere in the text: value to @(class, mark).
        Known         = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
        Organisations = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)
        # The values of settings whose name says that they hold a name: value to mark.
        SettingValues = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)
        Domains       = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        NetBiosNames  = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        IdentityGuids = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        KeptGuids     = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        Versions      = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        # The names of apps and updates, which stay readable.
        AppNames      = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        # Words the report itself uses (names of properties, states): a name that is one of these is only replaced where
        # the text says that it is a name.
        ReportWords   = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        # Texts that were checked and hold nothing that must not be written.
        Checked       = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    }
}

function Get-ITPseudonymNumber {
    <#
    .SYNOPSIS
        The next free number of a class of tokens: one whose tokens do not stand in the text already.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string[]] $Class)
    $counter = $Class[0]
    $number = [int]$Map.Counters[$counter]
    do {
        $number++
        $taken = $false
        foreach ($name in $Class) { if ($Map.Reserved.Contains(($Map.Catalog.Tokens[$name] -f $number))) { $taken = $true } }
    } while ($taken)
    $Map.Counters[$counter] = $number
    $number
}

function Get-ITPseudonym {
    <#
    .SYNOPSIS
        The mark of the token for a value: the same value of the same class always gets the same one.
    .PARAMETER Key
        What makes the value the same, for example the name in capitals. Only kept in memory.
    .PARAMETER Number
        The number to use, for classes that share one (an account and the person's display name).
    .PARAMETER Suffix
        Text put after the token that is not secret, for example the last part of a SID.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][string] $Class,
        [Parameter(Mandatory)][string] $Key,
        [int] $Number,
        [string] $Suffix = ''
    )
    if ($Map.Check) { return "$([char]0xFDD0)$([char]0xE800)$([char]0xE000)$([char]0xFDD1)" }
    $name = "$Class|$Key"
    $mark = $null
    if ($Map.Marks.TryGetValue($name, [ref]$mark)) { return $mark }
    if (-not $Map.Catalog.Tokens.ContainsKey($Class)) { throw "There is no token for the class '$Class' in Data/Privacy.json." }
    if (-not $Number) { $Number = Get-ITPseudonymNumber -Map $Map -Class $Class }
    $token = ($Map.Catalog.Tokens[$Class] -f $Number) + $Suffix
    $index = $Map.Tokens.Count
    if ($index -ge 2048 * 4096) { throw 'The result holds more values to replace than a redaction can count.' }
    $Map.Tokens.Add($token)
    $null = $Map.Allowed.Add($token)
    # The first character tells an account (U+E000 to U+E7FF) from everything else (U+E800 to U+EFFF).
    $first = $(if ($Class -eq 'user') { 0xE000 } else { 0xE800 }) + [Math]::Floor($index / 4096)
    $mark = "$([char]0xFDD0)$([char][int]$first)$([char](0xE000 + $index % 4096))$([char]0xFDD1)"
    $Map.Marks[$name] = $mark
    $mark
}

function Expand-ITPseudonymMark {
    <#
    .SYNOPSIS
        Puts the tokens in a text in the place of their marks.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][AllowEmptyString()][string] $Text)
    $start = $Text.IndexOf([char]0xFDD0)
    if ($start -lt 0) { return $Text }
    $builder = New-Object System.Text.StringBuilder ($Text.Length + 1024)
    $position = 0
    while ($start -ge 0) {
        if ($start + 3 -ge $Text.Length -or [int]$Text[$start + 3] -ne 0xFDD1) { throw 'A mark in the redacted text is not whole.' }
        $first = [int]$Text[$start + 1]
        $index = $(if ($first -ge 0xE800) { $first - 0xE800 } else { $first - 0xE000 }) * 4096 + [int]$Text[$start + 2] - 0xE000
        $null = $builder.Append($Text, $position, $start - $position).Append($Map.Tokens[$index])
        $position = $start + 4
        $start = $Text.IndexOf([char]0xFDD0, $position)
    }
    $builder.Append($Text, $position, $Text.Length - $position).ToString()
}

function Test-ITPseudonym {
    <#
    .SYNOPSIS
        Whether a value is, as a whole, a token that may stand in the text.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][hashtable] $Map, [AllowEmptyString()][string] $Value)
    $Map.Allowed.Count -gt 0 -and $Map.Allowed.Contains($Value)
}
