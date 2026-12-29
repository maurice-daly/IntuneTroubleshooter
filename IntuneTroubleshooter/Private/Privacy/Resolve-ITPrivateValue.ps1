function Resolve-ITPrivateValue {
    <#
    .SYNOPSIS
        What to put in the place of one value of a class, or nothing when the value may stay.
    .DESCRIPTION
        The classes are the ones of Data/Privacy.json (fields, patterns, labels, textValues). A value may stay when it is
        a token already, belongs to everybody (a well-known account or SID, a loopback address, a name of Microsoft,
        Apple or another public service) or only looks like the class. While a text is checked ($Map.Check), an answer
        means a leak.

        Names it learns are remembered in the map (Known, Domains, NetBiosNames), so that they are also found where
        nothing but the name itself gives them away.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][string] $Class,
        [Parameter(Mandatory)][AllowEmptyString()][string] $Value
    )
    if (-not $Value.Trim() -or (Test-ITPseudonym -Map $Map -Value $Value)) { return }
    $expressions = $Map.Catalog.Expressions
    switch ($Class) {
        { $_ -in 'secret', 'recoveryKey' } {
            if ($Value -match '^[*x.\u2022]+$' -or $Value.IndexOf([char]0xFDD0) -ge 0) { return }
            return (Get-ITPseudonym -Map $Map -Class $Class -Key $Value)
        }
        'productKey' { return (Get-ITPseudonym -Map $Map -Class 'productKey' -Key $Value.ToUpperInvariant()) }
        'keyText' {
            if (Test-ITKeyText -Map $Map -Value $Value) { return (Get-ITPseudonym -Map $Map -Class 'secret' -Key $Value) }
            return
        }
        'mail' {
            $match = [regex]::Match($Value, '^(.+?)(@|%40|\\u0040)(.+)$', 'IgnoreCase')
            $name = $match.Groups[1].Value
            # A guest of another tenant: name_domain#EXT#@tenant.
            $name = [regex]::Replace($name, '(?i)(?:_[a-z0-9.-]+)?#EXT#$', '')
            $account = Resolve-ITPrivateValue -Map $Map -Class 'accountName' -Value $name
            $domain = Resolve-ITPrivateValue -Map $Map -Class 'host' -Value $match.Groups[3].Value
            if ($null -eq $account -and $null -eq $domain) { return }
            return "$(if ($null -ne $account) { $account } else { $name })$($match.Groups[2].Value)$(if ($null -ne $domain) { $domain } else { $match.Groups[3].Value })"
        }
        'folder' {
            if ($expressions.notFolders.IsMatch($Value)) { return }
            return (Resolve-ITPrivateValue -Map $Map -Class 'accountName' -Value $Value)
        }
        'accountName' {
            if ($expressions.wellKnownAccounts.IsMatch($Value)) { return }
            $mark = Get-ITAccountPseudonym -Map $Map -Value $Value
            if (-not $Map.Check) { Add-ITKnownValue -Map $Map -Class 'user' -Value $Value -Mark $mark }
            return $mark
        }
        'user' { return (Resolve-ITAccountValue -Map $Map -Value $Value) }
        'userLabel' {
            $name = [regex]::Match($Value, '^.*?(?=[.:]*$|@|%40)').Value
            if ($name.Length -lt 2 -or $expressions.wellKnownAccounts.IsMatch($name) -or (Test-ITPseudonym -Map $Map -Value $name)) { return }
            $known = $Map.Known.ContainsKey($name)
            if (-not $known -and ($Map.Catalog.CommonWords.Contains($name) -or $Map.ReportWords.Contains($name) -or $name -match '^[0-9A-Fa-f]{8}-[0-9A-Fa-f-]+$')) { return }
            $mark = Get-ITAccountPseudonym -Map $Map -Value $name
            # The word after a label is not surely a name, so only one that looks like an account is looked for elsewhere.
            if (-not $Map.Check -and -not $known -and $name -match '^\w+[._-]\w+$|^[A-Za-z]+\d+$') { Add-ITKnownValue -Map $Map -Class 'user' -Value $name -Mark $mark }
            return $mark + $Value.Substring($name.Length)
        }
        'person' {
            if ($expressions.wellKnownAccounts.IsMatch($Value)) { return }
            $number = 0
            if (-not $Map.Check) { $number = Get-ITAccountNumber -Map $Map -Value $Value }
            $mark = Get-ITPseudonym -Map $Map -Class 'person' -Key "$number" -Number $number
            if (-not $Map.Check) { Add-ITKnownValue -Map $Map -Class 'person' -Value $Value -Mark $mark }
            return $mark
        }
        'device' {
            $name = $Value.Trim()
            $label = $name
            $domain = $null
            if ($name -match '^([A-Za-z0-9_-]+)\.([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)$') {
                $label = $Matches[1]
                if ($Matches[2] -notin 'local', 'lan', 'home') { $domain = Resolve-ITPrivateValue -Map $Map -Class 'host' -Value $Matches[2] }
                if ($null -eq $domain) { $domain = $Matches[2] }
                if (Test-ITPseudonym -Map $Map -Value $label) { return }
            }
            $mark = Get-ITPseudonym -Map $Map -Class 'device' -Key $label.ToUpperInvariant()
            if (-not $Map.Check) { Add-ITKnownValue -Map $Map -Class 'device' -Value $label -Mark $mark }
            return "$mark$(if ($null -ne $domain) { ".$domain" })"
        }
        'serial' {
            if ($expressions.placeholderSerials.IsMatch($Value.Trim())) { return }
            $mark = Get-ITPseudonym -Map $Map -Class 'serial' -Key $Value.Trim().ToUpperInvariant()
            if (-not $Map.Check) { Add-ITKnownValue -Map $Map -Class 'serial' -Value $Value.Trim() -Mark $mark }
            return $mark
        }
        'sid' { return (Resolve-ITSidValue -Map $Map -Value $Value) }
        'guid' {
            if ($expressions.keptGuids.IsMatch($Value) -or $Map.Catalog.PublicGuids.Contains($Value)) { return }
            if (-not $Map.IdentityGuids.Contains($Value) -and $Map.KeptGuids.Contains($Value)) { return }
            return (Get-ITPseudonym -Map $Map -Class 'guid' -Key $Value.ToUpperInvariant())
        }
        'mac' {
            $digits = $Value -replace '[^0-9A-Fa-f]', ''
            if ($digits -match '^(?:0+|[fF]+)$') { return }
            return (Get-ITPseudonym -Map $Map -Class 'mac' -Key $digits.ToUpperInvariant())
        }
        'ipv4' {
            if ($expressions.keptAddresses.IsMatch($Value) -or $Map.Versions.Contains($Value)) { return }
            $private = $expressions.privateAddresses.IsMatch($Value)
            # 27.2.0.0 is the version of a program, not a computer.
            if (-not $private -and $Value.EndsWith('.0', [StringComparison]::Ordinal)) { return }
            return (Get-ITPseudonym -Map $Map -Class $(if ($private) { 'privateAddress' } else { 'publicAddress' }) -Key $Value)
        }
        'ipv6' {
            if ($expressions.keptAddresses.IsMatch($Value)) { return }
            if (@($Value.Split(':') | Where-Object { $_ }).Count -lt 3 -and $Value -notmatch '^f[cde]') { return }
            $address = $null
            if (-not [System.Net.IPAddress]::TryParse($Value, [ref]$address)) { return }
            return (Get-ITPseudonym -Map $Map -Class 'ipv6Address' -Key $address.ToString())
        }
        { $_ -in 'host', 'urlHost' } { return (Resolve-ITHostValue -Map $Map -Value $Value) }
        'uncHost' {
            if ($Map.Catalog.NotServers.Contains($Value)) { return }
            return (Resolve-ITHostValue -Map $Map -Value $Value)
        }
        'hostText' {
            $regex = [regex]'(?i)(?<![a-z0-9._-])(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)+|[a-z0-9][a-z0-9_-]*(?=:\d{2,5}(?!\d)))'
            $builder = New-Object System.Text.StringBuilder
            $position = 0
            foreach ($match in $regex.Matches($Value)) {
                if ($match.Value -match '^\d+(?:\.\d+)+$' -or $match.Value -in 'http', 'https', 'socks', 'ftp') { continue }
                $new = Resolve-ITHostValue -Map $Map -Value $match.Value
                if ($null -eq $new) { continue }
                $null = $builder.Append($Value, $position, $match.Index - $position).Append($new)
                $position = $match.Index + $match.Length
            }
            if ($position -eq 0) { return }
            return $builder.Append($Value, $position, $Value.Length - $position).ToString()
        }
        'organisation' {
            $name = $Value.Trim()
            if ($Map.Catalog.KeptDomains.Contains($name) -or $expressions.wellKnownAccounts.IsMatch($name) -or $name -match '^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$') { return }
            if ($name -match '^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+$') { return (Resolve-ITHostValue -Map $Map -Value $name) }
            if ($name -match '^(?i:Microsoft|Apple)\b') { return }
            $mark = Get-ITPseudonym -Map $Map -Class 'organisation' -Key $name.ToUpperInvariant()
            if (-not $Map.Check) {
                $Map.Organisations[$name] = $mark
                # A name of more than one word is told apart from other words, so it is looked for everywhere. One word
                # (Contoso) is not: the names of apps and policies often begin with it, and those stay.
                if ($name -match '\S\s+\S' -or $name.Length -gt 64) { Add-ITKnownValue -Map $Map -Class 'organisation' -Value $name -Mark $mark }
            }
            return $mark
        }
        'issuer' {
            if ($expressions.publicIssuers.IsMatch($Value) -or $expressions.wellKnownAccounts.IsMatch($Value)) { return }
            $common = [regex]::Match($Value, '(?i)(?:^|[,;/]\s*)CN=("[^"]+"|[^,;/]+)')
            $name = $(if ($common.Success) { $common.Groups[1].Value.Trim('"', ' ') } else { $Value.Trim() })
            if (Test-ITPseudonym -Map $Map -Value $name) { return }
            $mark = Get-ITPseudonym -Map $Map -Class 'issuer' -Key $name.ToUpperInvariant()
            if (-not $Map.Check) {
                Add-ITKnownValue -Map $Map -Class 'issuer' -Value $Value.Trim() -Mark $mark
                Add-ITKnownValue -Map $Map -Class 'issuer' -Value $name -Mark $mark
            }
            return $mark
        }
        'ssid' {
            $mark = Get-ITPseudonym -Map $Map -Class 'ssid' -Key $Value
            if (-not $Map.Check -and $Value.Length -ge 5) { Add-ITKnownValue -Map $Map -Class 'ssid' -Value $Value -Mark $mark }
            return $mark
        }
        'ssidPath' { return (Resolve-ITPrivateValue -Map $Map -Class 'ssid' -Value ([Uri]::UnescapeDataString($Value))) }
        'ssidHex' {
            if ($Value.Length % 2) { return }
            $bytes = [byte[]]@(for ($index = 0; $index -lt $Value.Length; $index += 2) { [Convert]::ToByte($Value.Substring($index, 2), 16) })
            return (Resolve-ITPrivateValue -Map $Map -Class 'ssid' -Value ([System.Text.Encoding]::UTF8.GetString($bytes)))
        }
        'package' {
            $extension = [regex]::Match($Value, '(?i)\.(?:zip|cab|tgz|tar\.gz)$').Value
            if ($extension -and (Test-ITPseudonym -Map $Map -Value $Value.Substring(0, $Value.Length - $extension.Length))) { return }
            return (Get-ITPseudonym -Map $Map -Class 'package' -Key $Value) + $extension
        }
        'blockedFile' {
            # The whole path becomes one token, because its folders can name the program too. The type of the file stays.
            $path = $Value.Trim().Trim('*', '"', "'").Trim()
            $signed = [regex]::Match($path, '^O=.*\\([^\\]+)\\[\d.*]+$')
            $name = $(if ($signed.Success) { $signed.Groups[1].Value } else { $path.TrimEnd('\', '/').Split([char[]]'\/')[-1] })
            if (-not $name -or $name -in '-', '*') { return }
            $extension = [regex]::Match($name, '(?i)\.(?:exe|com|scr|dll|ocx|ms[ipt]|psm?1|bat|cmd|vb[se]|jse?|wsf|(?:appx|msix)(?:bundle)?|jar|py|hta|lnk|cpl|sys)$').Value
            $stem = $name.Substring(0, $name.Length - $extension.Length)
            # A token, or the mark an earlier rule left.
            if ((Test-ITPseudonym -Map $Map -Value $stem) -or $stem -match '^\uFDD0..\uFDD1$') { return }
            $mark = (Get-ITPseudonym -Map $Map -Class 'blockedFile' -Key $name.ToUpperInvariant()) + $extension.ToLowerInvariant()
            # The same name elsewhere in the report is this file too, unless many files have it (setup.exe) or an app is called so.
            if (-not $Map.Check -and $name.Length -ge 5 -and -not $expressions.commonFiles.IsMatch($name) -and -not $Map.AppNames.Contains($name)) { Add-ITKnownValue -Map $Map -Class 'blockedFile' -Value $name -Mark $mark }
            return $mark
        }
        default { throw "Data/Privacy.json names the class '$Class', which this version does not know." }
    }
}

function Get-ITAccountNumber {
    <#
    .SYNOPSIS
        The number of an account or a person, by the letters and digits of the name alone.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Value)
    $key = [regex]::Replace($Value, '[^\p{L}\p{N}]', '')
    if (-not $key) { $key = $Value }
    $number = 0
    if ($Map.Accounts.TryGetValue($key, [ref]$number)) { return $number }
    $number = Get-ITPseudonymNumber -Map $Map -Class 'user', 'person'
    $Map.Accounts[$key] = $number
    $number
}

function Get-ITAccountPseudonym {
    <#
    .SYNOPSIS
        The mark of the token of an account name.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Value)
    if ($Map.Check) { return (Get-ITPseudonym -Map $Map -Class 'user' -Key 'check') }
    $number = Get-ITAccountNumber -Map $Map -Value $Value
    Get-ITPseudonym -Map $Map -Class 'user' -Key "$number" -Number $number
}

function Resolve-ITAccountValue {
    <#
    .SYNOPSIS
        Redacts the value of a field that names an account: a name, DOMAIN\name, name@domain, or a name with words of the
        report after it ("TestAdmin, elevated").
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Value)
    $catalog = $Map.Catalog
    foreach ($regex in $catalog.AccountText) {
        $match = $regex.Match($Value)
        if (-not $match.Success) { continue }
        $group = $match.Groups['user']
        $new = Resolve-ITAccountValue -Map $Map -Value $group.Value
        if ($null -eq $new) { return }
        return $Value.Substring(0, $group.Index) + $new + $Value.Substring($group.Index + $group.Length)
    }
    if ($catalog.Expressions.wellKnownAccounts.IsMatch($Value) -or (Test-ITPseudonym -Map $Map -Value $Value)) { return }
    if ($Value -match '^S-1-\d+(?:-\d+)+$' -or $Value -match '^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$') { return }
    if ($Value -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { return (Resolve-ITPrivateValue -Map $Map -Class 'mail' -Value $Value) }
    $match = [regex]::Match($Value, '^([^\\]+)(\\{1,2})([^\\]+)$')
    if (-not $match.Success) { return (Resolve-ITPrivateValue -Map $Map -Class 'accountName' -Value $Value) }
    $domain = Resolve-ITNetBiosValue -Map $Map -Value $match.Groups[1].Value
    $name = $match.Groups[3].Value
    $account = $(if (-not (Test-ITPseudonym -Map $Map -Value $name)) { Resolve-ITPrivateValue -Map $Map -Class 'accountName' -Value $name })
    if ($null -eq $domain -and $null -eq $account) { return }
    "$(if ($null -ne $domain) { $domain } else { $match.Groups[1].Value })$($match.Groups[2].Value)$(if ($null -ne $account) { $account } else { $name })"
}

function Resolve-ITNetBiosValue {
    <#
    .SYNOPSIS
        Redacts the part in front of the backslash of DOMAIN\name: a computer, or a domain by its short name.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Value)
    if ($Map.Catalog.KeptDomains.Contains($Value) -or $Value -eq '.' -or $Value -eq 'Users' -or (Test-ITPseudonym -Map $Map -Value $Value)) { return }
    if ($Value.IndexOf('.') -gt 0) { return (Resolve-ITHostValue -Map $Map -Value $Value) }
    $known = $null
    if ($Map.Known.TryGetValue($Value, [ref]$known) -and $known.Class -eq 'device') { return $known.Mark }
    if (-not $Map.Check -and $Value.Length -le 64) { $null = $Map.NetBiosNames.Add($Value) }
    Get-ITPseudonym -Map $Map -Class 'netbios' -Key $Value.ToUpperInvariant()
}

function Resolve-ITSidValue {
    <#
    .SYNOPSIS
        Redacts a SID. The last part of a machine or domain SID stays (500 is the built-in Administrator).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Value)
    if ($Map.Catalog.Expressions.keptSids.IsMatch($Value)) { return }
    if ($Value -match '^S-1-12-1-') { return (Get-ITPseudonym -Map $Map -Class 'entraSid' -Key $Value) }
    $match = [regex]::Match($Value, '^S-1-5-21-(\d+-\d+-\d+)(-\d+)?$')
    if (-not $match.Success) { return (Get-ITPseudonym -Map $Map -Class 'otherSid' -Key $Value) }
    $machine = $match.Groups[1].Value
    if ((Test-ITPseudonym -Map $Map -Value "S-1-5-21-$machine")) { return }
    if ($Map.Check) { return (Get-ITPseudonym -Map $Map -Class 'sid' -Key $machine) }
    $number = 0
    if (-not $Map.Accounts.TryGetValue("sid|$machine", [ref]$number)) {
        $number = Get-ITPseudonymNumber -Map $Map -Class 'sid'
        $Map.Accounts["sid|$machine"] = $number
        $null = $Map.Allowed.Add(($Map.Catalog.Tokens['sid'] -f $number))
    }
    Get-ITPseudonym -Map $Map -Class 'sid' -Key $Value -Number $number -Suffix $match.Groups[2].Value
}

function Resolve-ITHostValue {
    <#
    .SYNOPSIS
        Redacts the name of a host or a domain, unless it is one of Microsoft, Apple or another public service.
    .DESCRIPTION
        The domain gets one token (domain0001.example) and the names before it another (host0001), so two hosts of one
        organisation can be seen to belong together. A tenant's own name under a Microsoft domain
        (contoso.onmicrosoft.com) is a domain of the organisation.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Value)
    $catalog = $Map.Catalog
    $name = $Value.Trim().TrimEnd('.').ToLowerInvariant()
    # The name of a host has at most 253 characters.
    if (-not $name -or $name.Length -gt 253 -or $name -match '^[\d.]+$' -or (Test-ITPseudonym -Map $Map -Value $name) -or $catalog.PublicHosts.Contains($name) -or $catalog.Expressions.keptHosts.IsMatch($name)) { return }
    $labels = $name.Split('.')
    $known = $null
    if ($labels.Count -eq 1) {
        if ($catalog.PublicDomains.Contains($name)) { return }
        if ($Map.Known.TryGetValue($name, [ref]$known) -and $known.Class -eq 'device') { return $known.Mark }
        $mark = Get-ITPseudonym -Map $Map -Class 'host' -Key $name
        if (-not $Map.Check -and $name.Length -ge 5) { Add-ITKnownValue -Map $Map -Class 'host' -Value $name -Mark $mark }
        return $mark
    }
    $size = 2
    $customer = $false
    for ($count = [Math]::Min(5, $labels.Count - 1); $count -ge 2; $count--) {
        if ($catalog.CustomerSuffixes.Contains(($labels[($labels.Count - $count)..($labels.Count - 1)] -join '.'))) { $size = $count + 1; $customer = $true; break }
    }
    if (-not $customer) {
        for ($count = [Math]::Min(4, $labels.Count); $count -ge 2; $count--) {
            if ($catalog.PublicDomains.Contains(($labels[($labels.Count - $count)..($labels.Count - 1)] -join '.'))) { return }
        }
        if ($labels.Count -ge 3 -and $labels[-1].Length -eq 2 -and $catalog.SecondLevelLabels.Contains($labels[-2])) { $size = 3 }
    }
    if ($labels.Count -eq 2 -and $labels[1] -in 'local', 'lan', 'home') {
        if (Test-ITPseudonym -Map $Map -Value $labels[0]) { return }
        if ($Map.Known.TryGetValue($labels[0], [ref]$known) -and $known.Class -eq 'device') { return "$($known.Mark).$($labels[1])" }
    }
    $domain = $labels[($labels.Count - $size)..($labels.Count - 1)] -join '.'
    $before = $(if ($labels.Count -gt $size) { $labels[0..($labels.Count - $size - 1)] -join '.' } else { '' })
    if (Test-ITPseudonym -Map $Map -Value $domain) {
        if (Test-ITPseudonym -Map $Map -Value $before) { return }
        $end = $domain
    }
    else {
        if (-not $Map.Check) { $null = $Map.Domains.Add($domain) }
        $end = Get-ITPseudonym -Map $Map -Class 'domain' -Key $domain
    }
    if (-not $before) { return $end }
    if ($Map.Known.TryGetValue($before, [ref]$known) -and $known.Class -eq 'device') { return "$($known.Mark).$end" }
    "$(Get-ITPseudonym -Map $Map -Class 'host' -Key "$before.$domain").$end"
}

function Test-ITKeyText {
    <#
    .SYNOPSIS
        Whether a long run of letters and digits looks like a key: digits among the letters and capitals among the small
        letters, as in base64. A hash written in hexadecimal is not one: it names a file, and it stays.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Value)
    $text = $Map.Catalog.Expressions.tokenForm.Replace($Value, '')
    if ($text.Length -lt 40 -or $text -match '^[0-9A-Fa-f-]+$') { return $false }
    $digits = 0
    $changes = 0
    $last = 0
    # A sample of the first characters is enough, and keeps a hash of thousands of characters cheap.
    $length = [Math]::Min($text.Length, 400)
    for ($index = 0; $index -lt $length; $index++) {
        $code = [int]$text[$index]
        $kind = $(if ($code -ge 48 -and $code -le 57) { $digits++; 1 } elseif ($code -ge 97 -and $code -le 122) { 2 } elseif ($code -ge 65 -and $code -le 90) { 3 } else { 4 })
        if ($kind -ne $last) { $changes++ }
        $last = $kind
    }
    $digits / $length -ge 0.05 -and $changes / $length -ge 0.45
}
