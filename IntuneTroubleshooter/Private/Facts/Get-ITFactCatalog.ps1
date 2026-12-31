function Get-ITFactCatalog {
    <#
    .SYNOPSIS
        One of the fact readers' data files, Data/Facts/<Name>.json, read once per module load.
    .DESCRIPTION
        The files are versioned data (ADR-0009): schema says the layout, version the content. A file whose schema is not
        one this code reads is an error, never read as if it were, so a reader that gets one reports it as its problem.
        Read with ConvertFrom-ITJson, so both editions get the same values (PowerShell 7's ConvertFrom-Json would turn
        the date strings into dates).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Device', 'Services', 'Settings', 'SettingsAreas', 'Network', 'NetworkMac', 'SettingsMac', 'IdentityMac', 'SsoErrorsMac', 'SecurityMac', 'AdministratorsMac', 'AgentMac', 'SetupMac', 'UpdatesMac', 'AppUpdatesMac', 'Autopilot', 'StateHistory', 'DeliveryOptimization', 'Entra', 'BitLocker', 'Identity', 'LocalAdministrators', 'LocalIdentity', 'Updates')][string] $Name)
    # Created here, not in the .psm1: strict mode makes reading a script variable that was never set an error.
    if ($null -eq (Get-Variable -Name ITFactCatalogs -Scope Script -ErrorAction Ignore)) { $script:ITFactCatalogs = @{} }
    $catalog = $script:ITFactCatalogs[$Name]
    if ($null -ne $catalog) { return $catalog }
    $path = Join-Path -Path $script:ModuleRoot -ChildPath "Data/Facts/$Name.json"
    # The error names the file: not every reader that asks for a data file names it in its own problem.
    try { $catalog = ConvertFrom-ITJson -Text ([System.IO.File]::ReadAllText($path)) }
    catch { throw "Data/Facts/$Name.json could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
    $schema = Get-ITPropertyValue $catalog 'schema'
    if ($schema -ne 1) { throw "Data/Facts/$Name.json has schema '$(Format-ITFoundValue $schema)', which this version of the module does not read." }
    $script:ITFactCatalogs[$Name] = $catalog
    $catalog
}

function New-ITFact {
    <#
    .SYNOPSIS
        One fact of the report headline: its value and where it came from, or why there is none.
    .DESCRIPTION
        Status is Found (Value holds it), NotFound (no source in the package holds it), Unreadable (the source is there
        but could not be read: Detail says why), Unrecognised (the source holds something this module does not
        recognise: Value is empty and Detail quotes what was found) or NotDetermined (the sources were read but do not
        settle it: Detail says why). Source names the file, item or session source the value came from.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Name,
        [AllowNull()] $Value,
        [ValidateSet('Found', 'NotFound', 'Unreadable', 'Unrecognised', 'NotDetermined')][string] $Status = 'Found',
        [AllowNull()][string] $Source,
        [AllowNull()][string] $Detail
    )
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.Fact'
        Name       = $Name
        Value      = $(if ($Status -eq 'Found') { $Value })
        Status     = $Status
        Source     = $Source
        Detail     = $Detail
    }
}

function Add-ITFactProblem {
    <#
    .SYNOPSIS
        Records that a source could not be read, or held something unexpected, with the source's name and the message.
    .DESCRIPTION
        The owner's rule (DEVELOPING.md, Errors and unexpected values): a failure is never swallowed. Each reader
        collects its problems in a list it returns, so they reach the result, the report and the log.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()] $List,
        [Parameter(Mandatory)][string] $Area,
        [Parameter(Mandatory)][AllowEmptyString()][string] $Source,
        [Parameter(Mandatory)][string] $Message,
        [ValidateSet('Error', 'Unrecognised')][string] $Kind = 'Error'
    )
    $List.Add([pscustomobject]@{
            PSTypeName = 'IntuneTroubleshooter.FactProblem'
            Area       = $Area
            Kind       = $Kind
            Source     = $Source
            Message    = $Message
        })
}

function Get-ITErrorText {
    <#
    .SYNOPSIS
        The innermost message of an error record, for a problem record.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $ErrorRecord)
    Format-ITFoundValue $ErrorRecord.Exception.GetBaseException().Message 300
}

function Find-ITFactSourceName {
    <#
    .SYNOPSIS
        The name of a session source that matches a pattern (registry exports are named by the request as written in
        results.xml, whose case and root name vary), or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)][string] $Pattern)
    $names = [string[]]@(foreach ($source in $Session.Sources.Values) { if ($source.Name -match $Pattern -and $source.Present) { $source.Name } })
    if ($names.Count -eq 0) { return }
    [Array]::Sort([Array]$names, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    $names[0]
}

function Read-ITPackageItemText {
    <#
    .SYNOPSIS
        Finds a package item from its catalogue definition and reads the text of its file.
    .DESCRIPTION
        Returns an object with Found (the item is in the package with data), Path (the package-relative path),
        Text, Collected (the artifact's status when it is listed but holds no data) and Error (why it could not be
        read). Never throws: a read that fails is returned as Error, for the caller to record as its problem.
        The file is read with Read-ITTextFile (byte order mark, else UTF-8, else Latin-1). Package content is only
        read, never run.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)] $Definition
    )
    $result = [pscustomobject]@{ Found = $false; Path = $null; Text = $null; Status = $null; HResult = $null; Error = $null }
    try {
        $records = @(Find-ITPackageArtifact -Artifacts @($Session.Artifacts) -Definition $Definition)
        # A record whose item holds no data (No Results) still says the item was asked for and why it is empty.
        $listed = @(foreach ($record in $Session.Artifacts) {
                $artifact = $record.Artifact
                $byRequest = $artifact.Type -eq $Definition.type -and $artifact.Request -match $Definition.match
                $byName = $Definition.itemName -and $artifact.ItemName -and $artifact.ItemName -match $Definition.itemName
                if ($byRequest -or $byName) { $artifact }
            })
        if ($listed.Count) { $result.Status = $listed[0].Status; $result.HResult = $listed[0].HResult }
        $file = $null
        foreach ($record in $records) {
            foreach ($candidate in $record.Item.Files) {
                $leaf = $candidate.Path.Replace('\', '/').Split('/')[-1]
                if ($leaf -match $Definition.file) { $file = $candidate; break }
            }
            if ($null -ne $file) { break }
        }
        if ($null -eq $file) { return $result }
        $result.Found = $true
        $result.Path = $file.Path
        $reference = New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length
        $local = Get-ITSessionFile -Session $Session -File $reference
        $result.Text = Read-ITTextFile -Path $local
    }
    catch { $result.Error = Get-ITErrorText $_ }
    $result
}
