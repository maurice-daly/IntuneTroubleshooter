function Resolve-ITSettingValue {
    <#
    .SYNOPSIS
        What to put in the place of the value of a setting whose name says what it holds, or nothing when it may stay.
    .DESCRIPTION
        The rules are "settings" in Data/Privacy.json. A value is read in the forms the report has for it: plain, a list,
        the value of an ADMX-backed setting (<enabled/><data id="..." value="..."/>, or "Enabled: id = value"), and the
        sentence "Intune expects ...". Only the value in it is replaced.

        The values are remembered (SettingValues, and Known for the names), so that a finding that quotes one is
        redacted too.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)] $Rule, [Parameter(Mandatory)][AllowEmptyString()][string] $Value)
    $text = $Value.Trim()
    if (-not $text -or $Map.Catalog.Expressions.settingKept.IsMatch($text) -or (Test-ITPseudonym -Map $Map -Value $text)) { return }
    if ($null -ne $Rule.Keep -and $Rule.Keep.IsMatch($text)) { return }

    $inner = $null
    $xml = $false
    if ($text.StartsWith('Intune expects ', [StringComparison]::Ordinal)) { $inner = [regex]'(?s)^\s*Intune expects (?<value>.+)$' }
    elseif ($text -match '^<(?:enabled|disabled|data)\b') { $inner = [regex]'\bvalue\s*=\s*"(?<value>[^"]*)"'; $xml = $true }
    elseif ($text -cmatch '^(?:Enabled|Disabled): [^=;]{1,120} = ') { $inner = [regex]'(?s)(?:^\s*(?:Enabled|Disabled): |; )[^=;]{1,120} = (?<value>.*?)(?=; [^=;]{1,120} = |$)' }
    if ($null -ne $inner) {
        return (Edit-ITValuePart -Value $Value -Regex $inner -Script {
                param([string] $Part)
                if (-not $xml) { return (Resolve-ITSettingValue -Map $Map -Rule $Rule -Value $Part) }
                Resolve-ITSettingValue -Map $Map -Rule $Rule -Value ([System.Net.WebUtility]::HtmlDecode($Part))
            })
    }

    switch ($Rule.Class) {
        'accountList' {
            # Windows separates the entries of a user right with U+F000; the report shows them with "; ".
            return (Edit-ITValuePart -Value $Value -Regex ([regex]'(?<value>[^\uF000;,\s](?:[^\uF000;,]*[^\uF000;,\s])?)') -Script {
                    param([string] $Part)
                    if ($Part.StartsWith('*', [StringComparison]::Ordinal)) { return }
                    Resolve-ITPrivateValue -Map $Map -Class 'user' -Value $Part
                })
        }
        'hostList' {
            # A word before "=" is the name of a part (proxy=...), not a host.
            return (Edit-ITValuePart -Value $Value -Regex ([regex]'(?<![^\s,;|"''<>=(){}\[\]\uF000])(?:\*?\.)?(?<value>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?![A-Za-z0-9_-]|\.[A-Za-z0-9]|\s?=)') -Script {
                    param([string] $Part)
                    if ($Part -match '^[\d.]+$' -or $Part -in 'local', 'localhost', 'http', 'https', 'ftp', 'socks', 'socks4', 'socks5', 'direct', 'system', 'auto_detect', 'pac_script', 'fixed_servers', 'enabled', 'disabled') { return }
                    Resolve-ITPrivateValue -Map $Map -Class 'host' -Value $Part
                })
        }
        'nameTemplate' {
            return (Edit-ITValuePart -Value $Value -Regex ([regex]'(?:^|%)-?(?<value>[A-Za-z][A-Za-z0-9_-]*[A-Za-z0-9]|[A-Za-z])(?=-?(?:%|$))') -Script {
                    param([string] $Part)
                    # The words between two variables only: SERIAL and RAND are the variables.
                    if ($Part -match '^(?i:serial|rand)$' -or $Map.Catalog.CommonWords.Contains($Part) -or (Test-ITPseudonym -Map $Map -Value $Part)) { return }
                    Get-ITSettingPseudonym -Map $Map -Class 'organisation' -Value $Part
                })
        }
        'netbios' {
            if ($Map.Catalog.Expressions.wellKnownAccounts.IsMatch($text)) { return }
            $answer = Resolve-ITNetBiosValue -Map $Map -Value $text
            if ($null -ne $answer -and -not $Map.Check) { $Map.SettingValues[$text] = $answer }
            return $answer
        }
        'text' { return (Get-ITSettingPseudonym -Map $Map -Class 'text' -Value $text) }
        default {
            $answer = Resolve-ITPrivateValue -Map $Map -Class $Rule.Class -Value $text
            if ($null -eq $answer) { return }
            if (-not $Map.Check) { $Map.SettingValues[$text] = $answer }
            return $answer
        }
    }
}

function Get-ITSettingPseudonym {
    <#
    .SYNOPSIS
        The mark of the token for a text that is replaced as a whole, and remembers the text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Class, [Parameter(Mandatory)][string] $Value)
    $mark = Get-ITPseudonym -Map $Map -Class $Class -Key $Value.ToUpperInvariant()
    if (-not $Map.Check) {
        $Map.SettingValues[$Value] = $mark
        if ($Class -eq 'text' -and $Value.Length -ge 5) { Add-ITKnownValue -Map $Map -Class 'text' -Value $Value -Mark $mark }
    }
    $mark
}

function Edit-ITValuePart {
    <#
    .SYNOPSIS
        Replaces parts of one value: each match's group "value" by what the script answers for it.
    .OUTPUTS
        The new value, or nothing when no part was replaced.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Value, [Parameter(Mandatory)][regex] $Regex, [Parameter(Mandatory)][scriptblock] $Script)
    $builder = New-Object System.Text.StringBuilder
    $position = 0
    foreach ($match in $Regex.Matches($Value)) {
        $part = $match.Groups['value']
        if (-not $part.Length) { continue }
        $new = & $Script $part.Value
        if (-not $new) { continue }
        $null = $builder.Append($Value, $position, $part.Index - $position).Append([string]$new)
        $position = $part.Index + $part.Length
    }
    if ($position -eq 0) { return }
    $builder.Append($Value, $position, $Value.Length - $position).ToString()
}
