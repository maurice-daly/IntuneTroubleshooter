function Read-ITJsonFile {
    <#
    .SYNOPSIS
        Reads a JSON file from a package into objects.
    .NOTES
        The encoding comes from Get-ITTextEncoding. JSON whose property names differ only by case cannot be represented
        as PowerShell objects; that is reported as the error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path
    )
    $content = $null
    $failure = $null
    try { $content = ConvertFrom-ITJson -Text (Read-ITTextFile -Path $Path) }
    catch { $failure = $_.Exception.GetBaseException().Message }
    [pscustomobject]@{ Path = $SourceFile; Content = $content; Malformed = $(if ($failure) { 1 } else { 0 }); Error = $failure }
}

function Read-ITXmlFile {
    <#
    .SYNOPSIS
        Reads an XML file from a package, such as MDMDiagReport.xml, with DTDs and external resources disabled.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path
    )
    $content = $null
    $failure = $null
    try { $content = ConvertFrom-ITXml -Path $Path }
    catch { $failure = $_.Exception.GetBaseException().Message }
    [pscustomobject]@{ Path = $SourceFile; Content = $content; Malformed = $(if ($failure) { 1 } else { 0 }); Error = $failure }
}

function Read-ITTextDocument {
    <#
    .SYNOPSIS
        Reads a plain text file from a package, such as TPM command output, without interpreting it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path
    )
    $content = $null
    $failure = $null
    try { $content = Read-ITTextFile -Path $Path }
    catch { $failure = $_.Exception.GetBaseException().Message }
    [pscustomobject]@{ Path = $SourceFile; Content = $content; Malformed = 0; Error = $failure }
}
