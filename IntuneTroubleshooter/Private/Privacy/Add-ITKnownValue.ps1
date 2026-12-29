function Add-ITKnownValue {
    <#
    .SYNOPSIS
        Remembers a value that names a person, a device or a part of the organisation, to look for it in every text.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][string] $Class,
        [Parameter(Mandatory)][AllowEmptyString()][string] $Value,
        [Parameter(Mandatory)][string] $Mark
    )
    $name = $Value.Trim()
    if (-not $name -or $name.IndexOf([char]0xFDD0) -ge 0) { return }
    $known = $null
    # An account keeps its token when its name is also met as a display name; a device wins over
    # both. The first class stands otherwise: a file can be named after the serial number where a name is expected.
    if ($Map.Known.TryGetValue($name, [ref]$known) -and ($Class -ne 'device' -or $known.Class -notin 'user', 'person')) { return }
    $Map.Known[$name] = [pscustomobject]@{ Class = $Class; Value = $name; Mark = $Mark }
}

function Test-ITWeakName {
    <#
    .SYNOPSIS
        Whether a name is also a common word, a word of the report, very short or only a number: "admin", "test", "sam1".
    .DESCRIPTION
        Such a name is replaced in its own fields and where the text says that it is a name ("account 'admin'"), and not
        elsewhere: replacing every "test" would change what the report says without hiding anything.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)] $Known)
    $name = $Known.Value
    if ($name.Length -le 2 -or $name -match '^\d{1,5}$') { return $true }
    if ($Known.Class -eq 'device' -and $Map.Catalog.Expressions.genericDevices.IsMatch($name)) { return $true }
    foreach ($word in $name.Split([char[]]' ._-', [StringSplitOptions]::RemoveEmptyEntries)) {
        if (-not $Map.Catalog.CommonWords.Contains($word) -and -not $Map.ReportWords.Contains($word)) { return $false }
    }
    $true
}

function Get-ITKnownForm {
    <#
    .SYNOPSIS
        The forms in which a known value can stand in a text: as it is, with other separators, and escaped.
    .OUTPUTS
        The texts to look for, without regard to case.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] $Known)
    $name = $Known.Value
    $forms = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $null = $forms.Add($name)
    if ($Known.Class -eq 'device') {
        # "Riley's MacBook" has the network name Rileys-MacBook, and Windows cuts a NetBIOS name to 15 characters.
        $plain = [regex]::Replace($name, "['\u2019]", '')
        $null = $forms.Add($plain)
        $null = $forms.Add([regex]::Replace($plain, '[^\p{L}\p{N}]+', '-').Trim('-'))
        if ($name.Length -gt 15 -and $name -match '^[A-Za-z0-9-]+$') { $null = $forms.Add($name.Substring(0, 15)) }
    }
    elseif ($Known.Class -in 'user', 'person') {
        $parts = @($name.Split([char[]]' ._', [StringSplitOptions]::RemoveEmptyEntries))
        if ($parts.Count -ge 2 -and @($parts | Where-Object { $_ -notmatch "^[\p{L}'\u2019-]+$" }).Count -eq 0) {
            foreach ($separator in '.', '_', '-', ' ', '') { $null = $forms.Add(($parts -join $separator)) }
            if ($parts.Count -eq 2) { foreach ($separator in ', ', ' ', '.') { $null = $forms.Add($parts[1] + $separator + $parts[0]) } }
        }
    }
    foreach ($form in @($forms)) {
        if ($form.IndexOf("'") -ge 0) { $null = $forms.Add($form.Replace("'", [string][char]0x2019)) }
        if ($form.IndexOf([char]0x2019) -ge 0) { $null = $forms.Add($form.Replace([string][char]0x2019, "'")) }
    }
    foreach ($form in @($forms)) {
        if ($form -match '^[A-Za-z0-9._-]+$') { continue }
        # Programs differ in whether they escape ! ' ( ) *, and so does .NET: Windows PowerShell 5.1 leaves them. So look for both.
        $full = [Uri]::EscapeDataString($form).Replace('!', '%21').Replace("'", '%27').Replace('(', '%28').Replace(')', '%29').Replace('*', '%2A')
        $bare = $full.Replace('%21', '!').Replace('%27', "'").Replace('%28', '(').Replace('%29', ')').Replace('%2A', '*')
        foreach ($text in $full, $bare) {
            $null = $forms.Add($text)
            $null = $forms.Add($text.Replace('%20', '+'))
        }
        $null = $forms.Add([System.Security.SecurityElement]::Escape($form))
        # JSON inside a text: once with only what JSON must escape, once with everything outside ASCII escaped too.
        $builder = New-Object System.Text.StringBuilder
        Write-ITJsonEscaped -Builder $builder -Text $form
        $escaped = $builder.ToString(1, $builder.Length - 2)
        $null = $forms.Add($escaped)
        $null = $forms.Add([regex]::Replace($escaped, '[^\x00-\x7f]', { param($match) '\u{0:x4}' -f [int][char]$match.Value }))
    }
    [string[]]@($forms)
}
