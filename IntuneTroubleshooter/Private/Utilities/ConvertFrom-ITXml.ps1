function ConvertFrom-ITXml {
    <#
    .SYNOPSIS
        Loads XML from text or a file with DTDs and external resources disabled.
    .DESCRIPTION
        Package content is untrusted, so a document type definition is refused rather than processed and no external
        entity or schema is ever fetched. Returns an XmlDocument.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    [OutputType([System.Xml.XmlDocument])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Text')][AllowEmptyString()][string] $Text,
        [Parameter(Mandatory, ParameterSetName = 'Path')][string] $Path
    )

    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.IgnoreProcessingInstructions = $true
    $document = New-Object System.Xml.XmlDocument
    $document.XmlResolver = $null

    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        $source = $stream
    }
    else {
        $source = New-Object System.IO.StringReader($Text.TrimStart([char]0xFEFF))
    }
    try {
        $reader = [System.Xml.XmlReader]::Create($source, $settings)
        try { $document.Load($reader) } finally { $reader.Dispose() }
    }
    finally { $source.Dispose() }
    $document
}
