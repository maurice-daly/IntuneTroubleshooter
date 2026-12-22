function Get-ITSourceCatalog {
    <#
    .SYNOPSIS
        The source catalogue shipped in Data/SourceCatalog.json, read once per module load.
    #>
    [CmdletBinding()]
    param()
    if ($null -eq $script:SourceCatalog) {
        $path = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/SourceCatalog.json'
        $script:SourceCatalog = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
    }
    $script:SourceCatalog
}

function Find-ITPackageArtifact {
    <#
    .SYNOPSIS
        Finds the collected artifacts for a catalogue item definition: by manifest type and request text, or, when the
        manifest is missing, by the item's name.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Artifacts,
        [Parameter(Mandatory)] $Definition
    )
    foreach ($record in $Artifacts) {
        if ($null -eq $record.Item) { continue }
        $artifact = $record.Artifact
        $byRequest = $artifact.Type -eq $Definition.type -and $artifact.Request -match $Definition.match
        $byName = $Definition.itemName -and $artifact.Category -eq 'Unrecognised' -and $artifact.ItemName -match $Definition.itemName
        if ($byRequest -or $byName) { $record }
    }
}

function Get-ITSupplementFile {
    <#
    .SYNOPSIS
        Lists IntuneTroubleshooter-Autopilot-*.zip files in the IME logs item of a package listing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Artifacts)
    $catalog = Get-ITSourceCatalog
    foreach ($record in (Find-ITPackageArtifact -Artifacts $Artifacts -Definition $catalog.items.imeLogs)) {
        foreach ($file in $record.Item.Files) {
            $leaf = $file.Path.Split('/')[-1]
            if ($leaf -match $catalog.nested.supplement.file) { $file }
        }
    }
}
