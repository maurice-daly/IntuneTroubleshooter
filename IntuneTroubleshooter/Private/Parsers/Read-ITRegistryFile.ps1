function Read-ITRegistryFile {
    <#
    .SYNOPSIS
        Reads a registry export (.reg) or the MDM diagnostics registry dump into keys and values.
    .DESCRIPTION
        Two dialects exist in a package:

        Export   The RegistryKey items. Normal regedit output: UTF-16 with a byte order mark, a "Windows Registry Editor
                 Version 5.00" header, escaped strings (\\ and \"), dword:, and hex(n): lists continued with a trailing \.
        Dump     MdmDiagReport_RegistryDump.reg from the MDM cab. Single-byte text with no header, values indented by four
                 spaces, DWORD: and QWORD: in capitals, MULTI_SZ:"...", hex(n): on one line, and strings written without
                 escaping, so a value can hold quotes, JSON or XML and run over several lines. A string value therefore
                 ends at the line before the next value or key.

        The file is read in blocks that end at a key line, and each block is matched with one pattern, so memory stays
        bounded and the per-line work is done by the regular expression engine.

        Value types use the names of Microsoft.Win32.RegistryValueKind where one exists. Data is a string for String and
        ExpandString (not expanded), string[] for MultiString, [long] for DWord, [UInt64] for QWord, and byte[] otherwise.
        The default value has the name ''. Root names are shortened to HKLM, HKCU, HKU, HKCR and HKCC. Multi-line dump
        strings are joined with a line feed.

        Text that cannot be read is counted as malformed and skipped. This function must not use module state.
    .OUTPUTS
        IntuneTroubleshooter.Registry
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'These hashtables need ordinal, case-sensitive keys; a literal is case-insensitive.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path,
        [ValidateRange(4096, 1073741823)][int] $BufferChars = 4194304
    )

    $keys = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $roots = @{ HKEY_LOCAL_MACHINE = 'HKLM'; HKEY_CURRENT_USER = 'HKCU'; HKEY_USERS = 'HKU'; HKEY_CLASSES_ROOT = 'HKCR'; HKEY_CURRENT_CONFIG = 'HKCC' }
    $hexTypes = @{ '0' = 'None'; '1' = 'String'; '2' = 'ExpandString'; '3' = 'Binary'; '4' = 'DWord'; '5' = 'DWordBigEndian'; '6' = 'Link'; '7' = 'MultiString'; '8' = 'ResourceList'; '9' = 'FullResourceDescriptor'; 'a' = 'ResourceRequirementsList'; 'b' = 'QWord' }
    $ordinal = [System.StringComparison]::OrdinalIgnoreCase
    $options = [System.Text.RegularExpressions.RegexOptions]'Multiline, Singleline, Compiled, CultureInvariant'
    # Each pattern starts with (?:\G\s*)?, which takes white space straight after the previous match into the next one,
    # so the text between two matches is either empty or holds something that is not white space (malformed).
    $keyPart = '^\[(?<key>HKEY_[^\r\n]*)\][ \t]*\r?$'
    $dumpPattern = '(?:\G\s*)?(?:' + $keyPart + '|^[ \t]+(?:"(?<name>[^"\r\n]*)"|(?<default>@))=(?<rest>.*?)(?=\r?\n(?:[ \t]+(?:"[^"\r\n]*"|@)=|\[HKEY_)|\s*\z))'
    # A quoted string may run over several lines (regedit writes line breaks in REG_SZ data as they are).
    $exportPattern = '(?:\G\s*)?(?:' + $keyPart + '|^(?:"(?<name>(?:[^"\\\r\n]|\\.)*)"|(?<default>@))=(?<rest>"(?:[^"\\]|\\.)*"|(?:[^\r\n]*\\\r?\n)*[^\r\n]*))'
    $unescape = New-Object System.Text.RegularExpressions.Regex('\\(.)', [System.Text.RegularExpressions.RegexOptions]'CultureInvariant')
    $quoted = New-Object System.Text.RegularExpressions.Regex('"([^"]*)"', [System.Text.RegularExpressions.RegexOptions]'CultureInvariant')
    # Copies of prepared objects are much cheaper to make than new ones (see Read-ITCmTraceLog).
    $keyTemplate = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.RegistryKey'; Path = $null; Values = $null }
    $valueTemplate = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.RegistryValue'; Name = $null; Type = $null; Data = $null }
    $texts = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)

    $key = $null
    $valueCount = 0
    $malformed = 0
    $format = 'Dump'
    $failure = $null

    try {
        $encoding = Get-ITTextEncoding -Path $Path
        $reader = New-Object System.IO.StreamReader($Path, $encoding, $true)
        try {
            $firstLine = $reader.ReadLine()
            $carry = ''
            if ($null -ne $firstLine) {
                $firstLine = $firstLine.TrimStart([char]0xFEFF)
                if ($firstLine -eq 'Windows Registry Editor Version 5.00' -or $firstLine -eq 'REGEDIT4') { $format = 'Export' }
                else { $carry = $firstLine + "`r`n" }
            }
            $isExport = $format -eq 'Export'
            $regex = New-Object System.Text.RegularExpressions.Regex($(if ($isExport) { $exportPattern } else { $dumpPattern }), $options, [timespan]::FromSeconds(60))
            $keyNumber = $regex.GroupNumberFromName('key')
            $nameNumber = $regex.GroupNumberFromName('name')
            $defaultNumber = $regex.GroupNumberFromName('default')
            $restNumber = $regex.GroupNumberFromName('rest')
            $buffer = New-Object char[] $BufferChars
            $atEnd = $null -eq $firstLine
            while (-not $atEnd -or $carry.Length -gt 0) {
                $text = $carry
                if (-not $atEnd) {
                    $read = $reader.ReadBlock($buffer, 0, $buffer.Length)
                    $atEnd = $read -lt $buffer.Length
                    $text = $carry + [string]::new($buffer, 0, $read)
                }
                $carry = ''
                if (-not $atEnd) {
                    $cut = $text.LastIndexOf("`n[HKEY_", [System.StringComparison]::Ordinal)
                    if ($cut -gt 0) {
                        $carry = $text.Substring($cut + 1)
                        $text = $text.Substring(0, $cut + 1)
                    }
                    elseif ($text.Length -lt 4 * $BufferChars) { $carry = $text; continue }
                }

                $position = 0
                foreach ($match in $regex.Matches($text)) {
                    if ($match.Index -gt $position) { $malformed++ }
                    $position = $match.Index + $match.Length
                    $groups = $match.Groups

                    $keyGroup = $groups[$keyNumber]
                    if ($keyGroup.Success) {
                        # The root is the text before the first backslash, or all of it.
                        $keyPath = $keyGroup.Value
                        if ($keyPath -match '^([^\\]*)(.*)') {
                            $short = $roots[$Matches[1]]
                            if ($null -ne $short) { $keyPath = $short + $Matches[2] }
                        }
                        $key = $keys[$keyPath]
                        if ($null -eq $key) {
                            $key = $keyTemplate.PSObject.Copy()
                            $key.Path = $keyPath
                            $key.Values = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
                            $keys[$keyPath] = $key
                        }
                        continue
                    }
                    if ($null -eq $key) { $malformed++; continue }

                    $name = ''
                    if (-not $groups[$defaultNumber].Success) {
                        $name = $groups[$nameNumber].Value
                        if ($isExport -and $name -match '\\') { $name = $unescape.Replace($name, '$1') }
                    }
                    $rest = $groups[$restNumber].Value.TrimEnd()
                    $type = $null
                    $data = $null
                    if ($rest.Length -and $rest[0] -ceq '"') {
                        if ($rest.Length -ge 2 -and $rest[-1] -ceq '"') {
                            $type = 'String'
                            $data = $rest.Substring(1, $rest.Length - 2)
                            if ($isExport -and $data -match '\\') { $data = $unescape.Replace($data, '$1') }
                            if ($data -match '\r') { $data = $data -replace '\r\n', "`n" }
                        }
                    }
                    # A number or a list of bytes that cannot be read leaves $type empty in the three catch blocks
                    # below, and the value is then counted as malformed and skipped: Malformed is how this reader
                    # reports text it cannot read.
                    elseif ($rest.StartsWith('dword:', $ordinal)) {
                        try { $type = 'DWord'; $data = [long][Convert]::ToUInt32($rest.Substring(6).Trim(), 16) } catch { $type = $null }
                    }
                    elseif ($rest.StartsWith('qword:', $ordinal)) {
                        try { $type = 'QWord'; $data = [Convert]::ToUInt64($rest.Substring(6).Trim(), 16) } catch { $type = $null }
                    }
                    elseif ($rest.StartsWith('multi_sz:', $ordinal)) {
                        $type = 'MultiString'
                        $items = New-Object 'System.Collections.Generic.List[string]'
                        foreach ($item in $quoted.Matches($rest.Substring(9))) { $items.Add($item.Groups[1].Value) }
                        $data = $items.ToArray()
                    }
                    elseif ($rest.StartsWith('hex', $ordinal)) {
                        $colon = $rest.IndexOf([char]':')
                        $kind = '3'
                        if ($colon -gt 3) { $kind = $rest.Substring(3, $colon - 3).Trim('(', ')').ToLowerInvariant().TrimStart('0') }
                        if (-not $kind) { $kind = '0' }
                        if ($colon -gt 0) {
                            try {
                                $hex = $rest.Substring($colon + 1).Replace('\', '').Replace("`r", '').Replace("`n", '').Replace(' ', '').Trim(',')
                                $bytes = [byte[]]@()
                                if ($hex) { $bytes = [byte[]](('0x' + $hex.Replace(',', ',0x')).Split(',')) }
                                $type = $hexTypes[$kind]
                                if (-not $type) { $type = "Unknown($kind)" }
                                $data = $bytes
                                if ($type -eq 'String' -or $type -eq 'ExpandString') { $data = [System.Text.Encoding]::Unicode.GetString($bytes).TrimEnd([char]0) }
                                elseif ($type -eq 'MultiString') {
                                    $joined = [System.Text.Encoding]::Unicode.GetString($bytes).TrimEnd([char]0)
                                    $data = $(if ($joined) { [string[]]$joined.Split([char]0) } else { [string[]]@() })
                                }
                                elseif ($type -eq 'DWord' -and $bytes.Length -eq 4) { $data = [long][BitConverter]::ToUInt32($bytes, 0) }
                                elseif ($type -eq 'QWord' -and $bytes.Length -eq 8) { $data = [BitConverter]::ToUInt64($bytes, 0) }
                            }
                            catch { $type = $null }
                        }
                    }
                    if ($null -eq $type) { $malformed++; continue }
                    # Names and strings that repeat are kept once per file (see Read-ITCmTraceLog).
                    $shared = $texts[$name]
                    if ($null -eq $shared) { $texts[$name] = $name } else { $name = $shared }
                    if ($data -is [string]) {
                        $shared = $texts[$data]
                        if ($null -eq $shared) { $texts[$data] = $data } else { $data = $shared }
                    }
                    $value = $valueTemplate.PSObject.Copy()
                    $value.Name = $name
                    $value.Type = $type
                    $value.Data = $data
                    $key.Values[$name] = $value
                    $valueCount++
                }
                if ($position -lt $text.Length -and -not [string]::IsNullOrWhiteSpace($text.Substring($position))) { $malformed++ }
            }
        }
        finally { $reader.Dispose() }
    }
    catch { $failure = $_.Exception.GetBaseException().Message }

    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.Registry'
        Path       = $SourceFile
        Format     = $format
        Keys       = $keys
        KeyCount   = $keys.Count
        ValueCount = $valueCount
        Malformed  = $malformed
        Error      = $failure
    }
}
