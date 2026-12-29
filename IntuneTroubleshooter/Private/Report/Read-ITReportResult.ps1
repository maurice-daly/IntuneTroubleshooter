function Get-ITResultSchemaVersion {
    <#
    .SYNOPSIS
        The schema version of the analysis results this module writes (resultSchemaVersion in Data/AnalysisRules.json),
        read once per module load.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    if ($null -ne $script:ITAnalysisKnowledge) { return [string]$script:ITAnalysisKnowledge.ResultSchemaVersion }
    if (-not $script:ITResultSchemaVersion) {
        $path = Join-Path $script:ModuleRoot 'Data\AnalysisRules.json'
        $rules = ConvertFrom-ITJson -Text ([System.IO.File]::ReadAllText($path))
        $version = [string](Get-ITPropertyValue $rules 'resultSchemaVersion')
        if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Data/AnalysisRules.json has the result schema version '$(Format-ITFoundValue $version)', which is not recognised." }
        $script:ITResultSchemaVersion = $version
    }
    $script:ITResultSchemaVersion
}

function Test-ITReportResult {
    <#
    .SYNOPSIS
        Checks that an object is an analysis result this module can make a report of.
    .DESCRIPTION
        It must have a SchemaVersion of the form major.minor.patch. A major version above this module's cannot be read
        (a breaking change, ADR-0004) and is refused. A newer minor or patch version is read with a warning: the page
        shows what this version knows. An older one, or one with parts missing, is read as it is; the page shows what
        is there.
    .OUTPUTS
        An object with Error (an ErrorRecord, or empty) and Warning (text, or empty).
    #>
    [CmdletBinding()]
    param([AllowNull()] $InputObject, [string] $Source = 'The input')
    $outcome = [pscustomobject]@{ Error = $null; Warning = $null }
    $fail = {
        param([string] $Message, [string] $ErrorId, [string] $Category)
        $outcome.Error = New-Object System.Management.Automation.ErrorRecord((New-Object System.IO.InvalidDataException($Message)), $ErrorId, $Category, $Source)
        $outcome
    }
    if ($null -eq $InputObject -or $InputObject -is [string] -or $InputObject -is [ValueType] -or $InputObject -is [System.Collections.IList]) {
        return (& $fail "$Source is not an IntuneTroubleshooter analysis result: it is $(if ($null -eq $InputObject) { 'empty' } else { "a $($InputObject.GetType().Name)" })." 'NotAnAnalysisResult' 'InvalidArgument')
    }
    $schema = Get-ITPropertyValue $InputObject 'SchemaVersion'
    if ($null -eq $schema) { return (& $fail "$Source is not an IntuneTroubleshooter analysis result: it has no SchemaVersion." 'NotAnAnalysisResult' 'InvalidArgument') }
    # [0-9], not \d: \d also matches the digits of other scripts, which [int] below refuses with an error.
    $match = [regex]::Match([string]$schema, '^([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})$')
    if (-not $match.Success) { return (& $fail "$Source has the SchemaVersion '$(Format-ITFoundValue $schema)', which is not recognised (expected major.minor.patch)." 'ResultSchemaNotRecognised' 'InvalidData') }
    $known = [regex]::Match((Get-ITResultSchemaVersion), '^(\d+)\.(\d+)\.(\d+)$')
    $found = [int[]]@([int]$match.Groups[1].Value, [int]$match.Groups[2].Value, [int]$match.Groups[3].Value)
    $mine = [int[]]@([int]$known.Groups[1].Value, [int]$known.Groups[2].Value, [int]$known.Groups[3].Value)
    if ($found[0] -gt $mine[0]) {
        return (& $fail "$Source has result schema $schema, which a newer version of IntuneTroubleshooter wrote; this version reads schema $($mine[0]).x ($($known.Value)) and older. Update the module (Update-Module IntuneTroubleshooter)." 'ResultSchemaTooNew' 'InvalidData')
    }
    if ($found[0] -eq $mine[0] -and ($found[1] -gt $mine[1] -or ($found[1] -eq $mine[1] -and $found[2] -gt $mine[2]))) {
        $outcome.Warning = "$Source has result schema $schema, newer than $($known.Value), which this version writes; the report shows the parts this version knows."
    }
    $outcome
}

function Read-ITReportResult {
    <#
    .SYNOPSIS
        Reads an analysis result saved as JSON (Invoke-IntuneTroubleshooter -JsonPath) for a report.
    .DESCRIPTION
        Read with ConvertFrom-ITJson, which gives the same objects on both editions and keeps every string as text: a
        time stays the ISO 8601 text the result was saved with, so the report data written from the file is the same,
        byte for byte, as from the object it was saved from. Throws with the path when the file cannot be read or is
        not JSON. A file that holds a list returns the list as one object, so the caller refuses it as not a result.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseOutputTypeCorrectly', '', Justification = 'Returns the parsed JSON as one object, which the analyzer reads as an array.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)
    $text = $null
    try { $text = [System.IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false, $true))) }
    catch { throw (New-ITReportException -Message "The saved result '$Path' could not be read: $($_.Exception.GetBaseException().Message)" -ErrorId 'JsonNotReadable' -Category ReadError -Target $Path) }
    try { $parsed = ConvertFrom-ITJson -Text $text }
    catch { throw (New-ITReportException -Message "The saved result '$Path' is not valid JSON: $($_.Exception.GetBaseException().Message)" -ErrorId 'JsonNotValid' -Category InvalidData -Target $Path) }
    # The comma keeps a list whole. Write-Output -NoEnumerate does not, in Windows PowerShell 5.1.
    , $parsed
}
