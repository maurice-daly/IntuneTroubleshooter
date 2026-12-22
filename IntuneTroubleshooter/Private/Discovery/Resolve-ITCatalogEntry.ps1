function Get-ITArtifactCatalog {
    <#
    .SYNOPSIS
        The artifact catalogue shipped in Data/ArtifactCatalog.json, read once per session.
    #>
    [CmdletBinding()]
    param()
    if ($null -eq $script:ArtifactCatalog) {
        $path = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/ArtifactCatalog.json'
        $script:ArtifactCatalog = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
    }
    $script:ArtifactCatalog
}

function Resolve-ITCatalogEntry {
    <#
    .SYNOPSIS
        Finds what a requested item is, from its type and text. The first match wins; returns nothing when unknown.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Type,
        [Parameter(Mandatory)][AllowEmptyString()][string] $Request
    )
    foreach ($entry in (Get-ITArtifactCatalog).artifacts) {
        if ($entry.type -eq $Type -and $Request -match $entry.match) { return $entry }
    }
}
