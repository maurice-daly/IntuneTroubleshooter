function New-ITReportException {
    <#
    .SYNOPSIS
        An exception that carries the error ID and category the public commands report it with.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Makes an object only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Message,
        [Parameter(Mandatory)][string] $ErrorId,
        [System.Management.Automation.ErrorCategory] $Category = 'NotSpecified',
        [string] $Target,
        [System.Exception] $Inner
    )
    $exception = $(if ($null -ne $Inner) { New-Object System.InvalidOperationException($Message, $Inner) } else { New-Object System.InvalidOperationException($Message) })
    $exception.Data['ITErrorId'] = $ErrorId
    $exception.Data['ITCategory'] = [string]$Category
    $exception.Data['ITTarget'] = $Target
    $exception
}

function Merge-ITReportTemplate {
    <#
    .SYNOPSIS
        Puts the report data and its content security policy into the report template, and checks the template first.
    .DESCRIPTION
        The template (Data/Report/Report.html) must hold, each exactly once:
        - <meta http-equiv="Content-Security-Policy" content="__IT_CSP__">, the only content security policy, and
        - <script type="application/json" id="it-report">__IT_REPORT_DATA__</script>,
        and no <script src=...>. Anything else is a damaged template, and nothing is written.

        __IT_CSP__ becomes: default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src with one SHA-256
        hash per inline script element that is not application/json data (or 'none' when there is none); base-uri
        'none'; form-action 'none'. A hash is of the exact text between the script's tags, as UTF-8, in base 64, worked
        out here every time, so the template can change without anyone updating hashes. Line ends are made LF first,
        because a browser reads CR LF and CR as LF before it hashes, and the file is written that way. An inline script
        that holds '<!--' is refused: browsers may then end the element somewhere else than here, and the hash would
        not match.

        __IT_REPORT_DATA__ becomes the JSON as given. It must hold no '<' (ConvertTo-ITAnalysisJson writes it as
        \u003c), so no value can end the element or start a comment. Both tokens are replaced by position, never by a
        pattern, so nothing in the data is read as a substitution. The policy goes in first and the data last, so a
        token written in a log line is never replaced.

        Inline event handlers (onclick=...) are blocked by the policy; when the template has any, a warning names them.
    .OUTPUTS
        The page, as text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string] $Template,
        [Parameter(Mandatory)][string] $DataJson,
        [string] $TemplateName = 'the report template'
    )
    $damaged = { param([string] $What) throw (New-ITReportException -Message "The report template '$TemplateName' is damaged: $What" -ErrorId 'ReportTemplateDamaged' -Category InvalidData -Target $TemplateName) }
    $text = $Template.TrimStart([char]0xFEFF).Replace("`r`n", "`n").Replace("`r", "`n")
    $ignoreCase = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    $singleLine = [System.Text.RegularExpressions.RegexOptions]::Singleline

    foreach ($token in '__IT_CSP__', '__IT_REPORT_DATA__') {
        $count = 0
        $at = $text.IndexOf($token, [StringComparison]::Ordinal)
        while ($at -ge 0) { $count++; $at = $text.IndexOf($token, $at + $token.Length, [StringComparison]::Ordinal) }
        if ($count -ne 1) { & $damaged "it holds $token $count times; it must hold it exactly once." }
    }
    $policies = @([regex]::Matches($text, '<meta\b[^>]*\bhttp-equiv\s*=\s*["'']?Content-Security-Policy\b[^>]*>', $ignoreCase))
    if ($policies.Count -ne 1) { & $damaged "it has $($policies.Count) content security policy elements; it must have exactly one, <meta http-equiv=""Content-Security-Policy"" content=""__IT_CSP__"">." }
    if ($policies[0].Value.IndexOf('content="__IT_CSP__"', [StringComparison]::Ordinal) -lt 0) { & $damaged "its content security policy element is not <meta http-equiv=""Content-Security-Policy"" content=""__IT_CSP__""> (found: $(Format-ITFoundValue $policies[0].Value 200))." }
    $dataElement = '<script type="application/json" id="it-report">__IT_REPORT_DATA__</script>'
    if ($text.IndexOf($dataElement, [StringComparison]::Ordinal) -lt 0) { & $damaged "__IT_REPORT_DATA__ is not in the data element $dataElement." }

    $openings = [regex]::Matches($text, '<script\b', $ignoreCase).Count
    $elements = @([regex]::Matches($text, '<script\b(?<attributes>[^>]*)>(?<body>.*?)</script\s*>', ($ignoreCase -bor $singleLine)))
    if ($elements.Count -ne $openings) { & $damaged "it has $openings <script> start tags but $($elements.Count) complete script elements." }
    $hashes = [System.Collections.Generic.List[string]]::new()
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($element in $elements) {
            $attributes = $element.Groups['attributes'].Value
            if ($attributes -match '(?i)\bsrc\s*=') { & $damaged "it loads a script from a file or address (<script$(Format-ITFoundValue $attributes 200)>), which the report does not allow." }
            $type = [regex]::Match($attributes, '(?i)\btype\s*=\s*["'']?(?<type>[^"''\s>;]+)')
            if ($type.Success -and $type.Groups['type'].Value -eq 'application/json') { continue }
            $body = $element.Groups['body'].Value
            if ($body.IndexOf('<!--', [StringComparison]::Ordinal) -ge 0) { & $damaged "an inline script holds '<!--', after which browsers may end the script element elsewhere than its </script>." }
            $hash = "'sha256-" + [Convert]::ToBase64String($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($body))) + "'"
            if (-not $hashes.Contains($hash)) { $hashes.Add($hash) }
        }
    }
    finally { $sha.Dispose() }
    $outside = [regex]::Replace($text, '<script\b[^>]*>.*?</script\s*>', '', ($ignoreCase -bor $singleLine))
    $handlers = @([regex]::Matches($outside, '<[a-z][^>]*?\s(?<name>on[a-z]+)\s*=', $ignoreCase) | ForEach-Object { $_.Groups['name'].Value.ToLowerInvariant() } | Select-Object -Unique)
    if ($handlers.Count) { Write-Warning "The report template '$TemplateName' has inline event handlers ($($handlers -join ', ')), which its content security policy blocks: they will not run." }

    $scripts = $(if ($hashes.Count) { $hashes -join ' ' } else { "'none'" })
    $policy = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src $scripts; base-uri 'none'; form-action 'none'"
    if ($DataJson.IndexOf('<') -ge 0) { throw (New-ITReportException -Message 'The report data holds ''<'', which must be written as \u003c; it is not put in the page.' -ErrorId 'ReportDataNotSafe' -Category InvalidData) }
    $at = $text.IndexOf('__IT_CSP__', [StringComparison]::Ordinal)
    $text = $text.Substring(0, $at) + $policy + $text.Substring($at + '__IT_CSP__'.Length)
    $at = $text.IndexOf('__IT_REPORT_DATA__', [StringComparison]::Ordinal)
    $text.Substring(0, $at) + $DataJson + $text.Substring($at + '__IT_REPORT_DATA__'.Length)
}

function Write-ITReportHtml {
    <#
    .SYNOPSIS
        Writes the HTML report: the template with the report data and its content security policy put in
        (Merge-ITReportTemplate), as UTF-8 without a byte order mark.
    .DESCRIPTION
        Never replaces an existing file unless -Force is given. A file left half written by a failure is deleted (and
        a deletion that fails is reported). Errors carry the path: the template that could not be read or is damaged,
        or the report that could not be written.
    .OUTPUTS
        System.IO.FileInfo of the report.
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory)][string] $DataJson,
        [Parameter(Mandatory)][string] $Path,
        [string] $TemplatePath,
        [switch] $Force
    )
    if (-not $TemplatePath) { $TemplatePath = $script:ITSettings['ReportTemplatePath'] }
    if (-not $TemplatePath) { $TemplatePath = Join-Path $script:ModuleRoot 'Data\Report\Report.html' }
    $template = $null
    try { $template = [System.IO.File]::ReadAllText($TemplatePath, (New-Object System.Text.UTF8Encoding($false, $true))) }
    catch { throw (New-ITReportException -Message "The report template '$TemplatePath' could not be read: $($_.Exception.GetBaseException().Message)" -ErrorId 'ReportTemplateNotReadable' -Category ReadError -Target $TemplatePath) }
    $page = Merge-ITReportTemplate -Template $template -DataJson $DataJson -TemplateName $TemplatePath

    $folder = [System.IO.Path]::GetDirectoryName($Path)
    if ($folder -and -not [System.IO.Directory]::Exists($folder)) { throw (New-ITReportException -Message "The folder of '$Path' does not exist." -ErrorId 'ReportNotWritten' -Category ObjectNotFound -Target $Path) }
    if ([System.IO.Directory]::Exists($Path)) { throw (New-ITReportException -Message "'$Path' is a folder; give the path of the HTML file to write." -ErrorId 'ReportNotWritten' -Category InvalidArgument -Target $Path) }
    $mode = $(if ($Force) { [System.IO.FileMode]::Create } else { [System.IO.FileMode]::CreateNew })
    $stream = $null
    try { $stream = New-Object System.IO.FileStream($Path, $mode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None) }
    catch {
        if (-not $Force -and [System.IO.File]::Exists($Path)) { throw (New-ITReportException -Message "'$Path' exists. Use -Force to replace it." -ErrorId 'ReportFileExists' -Category ResourceExists -Target $Path) }
        throw (New-ITReportException -Message "The report '$Path' could not be written: $($_.Exception.GetBaseException().Message)" -ErrorId 'ReportNotWritten' -Category WriteError -Target $Path)
    }
    $written = $false
    try {
        $writer = New-Object System.IO.StreamWriter($stream, (New-Object System.Text.UTF8Encoding($false)))
        try { $writer.Write($page) } finally { $writer.Dispose() }
        $written = $true
    }
    catch { throw (New-ITReportException -Message "The report '$Path' could not be written: $($_.Exception.GetBaseException().Message)" -ErrorId 'ReportNotWritten' -Category WriteError -Target $Path) }
    finally {
        $stream.Dispose()
        if (-not $written) {
            try { [System.IO.File]::Delete($Path) }
            catch { Write-Warning "The half-written report '$Path' could not be deleted: $($_.Exception.GetBaseException().Message)" }
        }
    }
    Get-Item -LiteralPath $Path -Force -ErrorAction Stop
}
