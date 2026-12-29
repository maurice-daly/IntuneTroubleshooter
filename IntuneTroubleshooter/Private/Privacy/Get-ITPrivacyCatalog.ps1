function Get-ITPrivacyCatalog {
    <#
    .SYNOPSIS
        Reads Data/Privacy.json: what a redacted report must not hold, and the tokens put in its place (ADR-0013).
    .DESCRIPTION
        Read on first use and kept for the session. It also collects the GUIDs and the addresses in the module's own data
        files: those are Microsoft's, Apple's or the project's, so they stay in a redacted report. The regular expressions
        are made here too, so a mistake in the data stops the first redaction, not the first text that meets it.

        A regular expression has a time limit of two minutes for one search. Reaching it is an error, and then nothing is
        written.
    #>
    [CmdletBinding()]
    param()
    if ($null -ne $script:ITPrivacyCatalog) { return $script:ITPrivacyCatalog }
    $folder = Join-Path $script:ModuleRoot 'Data'
    $data = ConvertFrom-ITJson -Text ([System.IO.File]::ReadAllText((Join-Path $folder 'Privacy.json')))
    if ([int]$data.schema -ne 1) { throw "Data/Privacy.json has schema '$(Format-ITFoundValue $data.schema)', which is not recognised." }
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase

    $tokens = @{}
    foreach ($property in $data.tokens.PSObject.Properties) { $tokens[$property.Name] = [string]$property.Value }
    $expressions = @{}
    foreach ($name in 'tokenForm', 'wellKnownAccounts', 'keptSids', 'keptGuids', 'keptAddresses', 'privateAddresses', 'genericDevices', 'placeholderSerials', 'publicIssuers', 'keptHosts', 'notFolders', 'commonFiles', 'settingKept', 'settingValues') {
        $expressions[$name] = New-ITPrivacyRegex -Pattern $data.$name
    }
    $fields = foreach ($field in $data.fields) { [pscustomobject]@{ Class = [string]$field.class; Regex = (New-ITPrivacyRegex -Pattern $field.match) } }
    $settings = foreach ($setting in $data.settings) {
        $keep = Get-ITPropertyValue $setting 'keep'
        if ([string]$setting.class -notin 'ssid', 'organisation', 'user', 'person', 'device', 'netbios', 'accountList', 'hostList', 'text') { throw "Data/Privacy.json names the setting class '$($setting.class)', which this version does not know." }
        [pscustomobject]@{ Class = [string]$setting.class; Regex = (New-ITPrivacyRegex -Pattern $setting.match); Keep = $(if ($keep) { New-ITPrivacyRegex -Pattern $keep }) }
    }
    $accountText = foreach ($pattern in $data.accountText) { New-ITPrivacyRegex -Pattern $pattern }

    $guids = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $hosts = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    foreach ($file in Get-ChildItem -LiteralPath $folder -Filter '*.json' -Recurse -File) {
        $text = [System.IO.File]::ReadAllText($file.FullName)
        foreach ($match in [regex]::Matches($text, '[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}')) { $null = $guids.Add($match.Value) }
        foreach ($match in [regex]::Matches($text, 'https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})')) { $null = $hosts.Add($match.Groups[1].Value) }
    }
    $set = { param($Values) , [System.Collections.Generic.HashSet[string]]::new([string[]]@($Values), $ignoreCase) }
    $catalog = @{
        Tokens              = $tokens
        Expressions         = $expressions
        Fields              = @($fields)
        # By the name of a setting; the number of a rule in this list is what Copy-ITResultText puts in a place.
        Settings            = @($settings)
        NameTemplate        = [pscustomobject]@{ Class = 'nameTemplate'; Keep = $null }
        SettingRules        = [System.Collections.Generic.Dictionary[string, int]]::new($ignoreCase)
        AccountText         = @($accountText)
        NamedFacts          = (& $set $data.namedFacts)
        Structural          = (& $set $data.structural)
        CommonWords         = (& $set $data.commonWords)
        KeptDomains         = (& $set $data.keptDomains)
        PublicDomains       = (& $set $data.publicDomains)
        CustomerSuffixes    = (& $set $data.customerSuffixes)
        SecondLevelLabels   = (& $set $data.secondLevelLabels)
        NotServers          = (& $set $data.notServers)
        PublicHosts         = $hosts
        PublicGuids         = $guids
        Patterns            = @($data.patterns)
        Labels              = @($data.labels)
        TextValues          = @($data.textValues)
        AccountContexts     = @($data.accountContexts)
        OrganisationContexts = @($data.organisationContexts)
        SettingContexts     = @($data.settingContexts)
        RemovedText         = [string]$data.removedText
        RemovedStatus       = [string]$data.removedStatus
        # The compiled forms of the patterns above, made when a text first needs them.
        Compiled            = @{}
    }
    foreach ($pattern in @($data.patterns) + @($data.labels) + @($data.textValues)) { $null = New-ITPrivacyRegex -Pattern $pattern.regex }
    $script:ITPrivacyCatalog = $catalog
    $catalog
}

function New-ITPrivacyRegex {
    <#
    .SYNOPSIS
        A regular expression for redaction: culture invariant, without regard to case unless asked, with a time limit.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Makes an object only.')]
    [CmdletBinding()]
    [OutputType([regex])]
    param(
        [Parameter(Mandatory)][string] $Pattern,
        [switch] $CaseSensitive,
        [switch] $Compiled
    )
    $options = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    if (-not $CaseSensitive) { $options = $options -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
    if ($Compiled) { $options = $options -bor [System.Text.RegularExpressions.RegexOptions]::Compiled }
    New-Object System.Text.RegularExpressions.Regex ($Pattern, $options, [TimeSpan]::FromMinutes(2))
}

function Get-ITPrivacyPatternRegex {
    <#
    .SYNOPSIS
        The regular expression of one entry of Data/Privacy.json. Compiled for a large text: compiling costs more than
        it saves on a small one.
    #>
    [CmdletBinding()]
    [OutputType([regex])]
    param(
        [Parameter(Mandatory)][hashtable] $Catalog,
        [Parameter(Mandatory)] $Entry,
        [Parameter(Mandatory)][int] $TextLength
    )
    $compile = $TextLength -gt 1000000
    $key = "$compile|$($Entry.regex)"
    if (-not $Catalog.Compiled.ContainsKey($key)) {
        $Catalog.Compiled[$key] = New-ITPrivacyRegex -Pattern $Entry.regex -Compiled:$compile -CaseSensitive:([bool](Get-ITPropertyValue $Entry 'caseSensitive'))
    }
    $Catalog.Compiled[$key]
}
