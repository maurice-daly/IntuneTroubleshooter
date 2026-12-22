function ConvertFrom-ITManifest {
    <#
    .SYNOPSIS
        Reads the entries of results.xml in order. An entry's position is the number in its item's name.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Xml)

    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $document = New-Object System.Xml.XmlDocument
    $document.XmlResolver = $null
    $text = New-Object System.IO.StringReader($Xml.TrimStart([char]0xFEFF))
    $reader = [System.Xml.XmlReader]::Create($text, $settings)
    try { $document.Load($reader) } finally { $reader.Dispose(); $text.Dispose() }

    $number = 0
    foreach ($node in $document.DocumentElement.ChildNodes) {
        # Only requested items carry an HRESULT; ID and SasUrl do not.
        if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element -or -not $node.HasAttribute('HRESULT')) { continue }
        $number++
        # Written as a signed decimal number in the packages seen; HResultText keeps it as written, so a caller can
        # report a form ConvertTo-ITHResult does not recognise (HResult then empty).
        $written = $node.GetAttribute('HRESULT')
        [pscustomobject]@{
            Number      = $number
            Type        = $node.LocalName
            Request     = $node.InnerText.Trim().Trim('"')
            HResult     = ConvertTo-ITHResult -Text $written
            HResultText = $written
        }
    }
}
