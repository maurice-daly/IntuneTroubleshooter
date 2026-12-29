function ConvertFrom-ITDsregcmd {
    <#
    .SYNOPSIS
        Turns the text of 'dsregcmd /status' into sections of name and value pairs.
    .DESCRIPTION
        Sections are headed by a line '| Name |' between two '+---+' lines. Each setting is 'Name : Value', with the name
        right-aligned. Values keeps the first occurrence of each name across all sections. Names are as printed, which
        is English on English systems; other display languages are not translated. Other lines (free text such as
        diagnostic hints) are ignored and not counted as malformed.
    .NOTES
        Commands in a diagnostic package run as SYSTEM, so user token fields such as AzureAdPrt do not describe the user.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text)

    $sections = [ordered]@{}
    $values = [ordered]@{}
    $current = $null
    # The two patterns are written so that a line is read once, whatever it holds: the text is from a package, and the
    # plain forms ('^\|\s*(?<name>.+?)\s*\|$' and '^\s*(?<name>[^:]+?)\s+:\s?(?<value>.*)$') took time with the cube of
    # the length of a run of spaces (over an hour for one line of 32,000 spaces and no colon). They match the same
    # lines with the same name and value: a heading is '|', a name without the white space around it (or one white
    # space character when there is nothing else), '|'; a setting is two or more characters that end in white space,
    # the first colon of the line, and the value.
    foreach ($line in ($Text -split '\r?\n')) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed -match '^\+-+\+$') { continue }
        $heading = [regex]::Match($trimmed, '^\|(?:(?>\s*)(?<name>\S(?:.*?\S)?)(?>\s*)|\s*(?<name>\s))\|$')
        if ($heading.Success) {
            $current = [ordered]@{}
            $sections[$heading.Groups['name'].Value] = $current
            continue
        }
        $pair = [regex]::Match($line, '^(?<name>(?>[^:]{2,}))(?<=\s):\s?(?<value>.*)$')
        if ($pair.Success -and $null -ne $current) {
            $name = $pair.Groups['name'].Value.Trim()
            $value = $pair.Groups['value'].Value.Trim()
            $current[$name] = $value
            if (-not $values.Contains($name)) { $values[$name] = $value }
        }
    }
    [pscustomobject]@{ Sections = $sections; Values = $values }
}

function ConvertFrom-ITWinHttpProxy {
    <#
    .SYNOPSIS
        Turns the text of 'netsh winhttp show proxy' into the proxy, bypass list and direct-access state.
    .DESCRIPTION
        Settings are 'Name : Value' lines; all of them are kept in Settings. ProxyServer and BypassList are filled from
        the English names 'Proxy Server(s)' and 'Bypass List'. DirectAccess is true when the English text
        'Direct access (no proxy server)' is present, false when a proxy server is named, and empty when the output is
        in another language and neither can be told.
    .NOTES
        This is the system (WinHTTP) proxy only. It says nothing about a user's proxy or PAC file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text)

    $settings = [ordered]@{}
    # The pattern reads a line once, whatever it holds (see ConvertFrom-ITDsregcmd): everything before the first colon
    # of the line is the name, as with '^\s*(?<name>[^:]+?)\s*:\s+(?<value>\S.*)$', which took time with the cube of
    # the length of a run of spaces.
    foreach ($line in ($Text -split '\r?\n')) {
        $pair = [regex]::Match($line, '^(?<name>(?>[^:]+)):\s+(?<value>\S.*)$')
        if ($pair.Success) { $settings[$pair.Groups['name'].Value.Trim()] = $pair.Groups['value'].Value.Trim() }
    }
    $proxy = $settings['Proxy Server(s)']
    $bypass = $settings['Bypass List']
    $direct = $null
    if ($Text -match 'Direct access \(no proxy server\)') { $direct = $true }
    elseif ($proxy) { $direct = $false }
    [pscustomobject]@{ DirectAccess = $direct; ProxyServer = $proxy; BypassList = $bypass; Settings = $settings }
}

function Read-ITCommandFile {
    <#
    .SYNOPSIS
        Reads a command output file from a package and converts it with the named converter.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][ValidateSet('Dsregcmd', 'WinHttpProxy')][string] $Kind,
        [string] $SourceFile = $Path
    )
    $content = $null
    $failure = $null
    $malformed = 0
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    try {
        $text = Read-ITTextFile -Path $Path
        # Output whose layout or language is not the one these converters know reads as nothing; say so, with what was
        # there, rather than let it pass as a device with no settings.
        $start = ($text.Trim() -split '\r?\n')[0]
        if ($start.Length -gt 80) { $start = $start.Substring(0, 80) + '...' }
        if ($Kind -eq 'Dsregcmd') {
            $content = ConvertFrom-ITDsregcmd -Text $text
            if ($content.Sections.Count -eq 0) { $warnings.Add("No '| Section |' heading was recognised, so no setting was read. The output starts: '$start'") }
            elseif ($content.Values.Count -eq 0) { $warnings.Add("No 'Name : Value' setting was recognised in $($content.Sections.Count) section(s).") }
        }
        else {
            $content = ConvertFrom-ITWinHttpProxy -Text $text
            if ($null -eq $content.DirectAccess) {
                $warnings.Add("Neither 'Direct access (no proxy server)' nor 'Proxy Server(s)' was recognised, so whether a WinHTTP proxy is set is unknown. The output starts: '$start'")
            }
        }
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    [pscustomobject]@{ Path = $SourceFile; Content = $content; Malformed = $malformed; Warnings = $warnings.ToArray(); Error = $failure }
}
