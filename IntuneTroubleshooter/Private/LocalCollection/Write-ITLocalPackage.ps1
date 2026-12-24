function Write-ITLocalManifest {
    <#
    .SYNOPSIS
        Writes results.xml for a local collection, in the form of Intune's: one line, the items in order, each with its
        HRESULT as a signed decimal and its request text, so the module's existing readers pair and identify the items.
    .DESCRIPTION
        As in Intune's packages: <Collection HRESULT="0">, a new <ID>, <SasUrl>SasUrlPlaceHolder</SasUrl>, the items,
        and <OutputFileFormat>flattened</OutputFileFormat>. <ClientTimeoutInSeconds> is left out: it is the time limit
        Intune set for its own collection, which a local collection does not have. Readers skip elements without an
        HRESULT, as before.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes only into the run''s private folder.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)][object[]] $Outcome)
    $settings = New-Object System.Xml.XmlWriterSettings
    $settings.OmitXmlDeclaration = $true
    $settings.Indent = $false
    $settings.Encoding = New-Object System.Text.UTF8Encoding($false)
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $writer = [System.Xml.XmlWriter]::Create($stream, $settings)
        try {
            $writer.WriteStartElement('Collection')
            $writer.WriteAttributeString('HRESULT', '0')
            $writer.WriteElementString('ID', [guid]::NewGuid().ToString())
            $writer.WriteElementString('SasUrl', 'SasUrlPlaceHolder')
            foreach ($item in $Outcome) {
                $writer.WriteStartElement([string]$item.type)
                $hresult = [Convert]::ToInt32(([string]$item.hresult).Substring(2), 16)
                $writer.WriteAttributeString('HRESULT', $hresult.ToString([cultureinfo]::InvariantCulture))
                $writer.WriteString([string]$item.request)
                $writer.WriteEndElement()
            }
            $writer.WriteElementString('OutputFileFormat', 'flattened')
            $writer.WriteEndElement()
        }
        finally { $writer.Dispose() }
        $newLine = [System.Text.Encoding]::ASCII.GetBytes("`r`n")
        $stream.Write($newLine, 0, $newLine.Length)
    }
    finally { $stream.Dispose() }
}

function Write-ITLocalRecord {
    <#
    .SYNOPSIS
        Writes a record of the module's own into IntuneTroubleshooter-LocalCollection, as a new file: collection.json
        (how, by what kind of account, and with what result each item was collected), device.json (the device details
        read from WMI), delivery-optimization.json (what the Delivery Optimization cmdlets report), administrators.json
        (who is a local administrator: account names and SIDs) or bitlocker.json (how BitLocker protects each drive, without
        a recovery password or an ID). Only administrators.json holds a user name or a SID.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes only into the run''s private folder.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)][System.Collections.IDictionary] $Record)
    $json = ConvertTo-Json -InputObject $Record -Depth 6
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($json)
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

function Test-ITReparsePath {
    <#
    .SYNOPSIS
        The first part of a path, from the path itself up to its root, that exists and is a link (reparse point:
        symbolic link, junction, mount point), or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Path)
    $current = $Path
    while ($current) {
        if ([System.IO.Directory]::Exists($current) -or [System.IO.File]::Exists($current)) {
            if (([System.IO.File]::GetAttributes($current) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $current }
        }
        $parent = [System.IO.Path]::GetDirectoryName($current)
        if (-not $parent -or $parent -eq $current) { break }
        $current = $parent
    }
}

function Resolve-ITOutputFolder {
    <#
    .SYNOPSIS
        Checks the folder a local collection is kept in, and returns its full path.
    .DESCRIPTION
        The folder must be on a local drive (not a network path, so nothing leaves the device), must not be in the Windows
        folder or a Program Files folder, and no part of its path may be a link (reparse point), so an elevated run cannot
        be led to write somewhere else. When it does not exist and is the default, it is created; a folder given with
        -OutputPath must exist. A warning says when the folder is in a OneDrive folder, whose contents are uploaded.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Path, [switch] $Create)
    if ($Path -match '^(\\\\|//)') { throw "'$Path' is a network path. The package is kept on this device only; choose a local folder." }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full -match '^(\\\\|//)') { throw "'$Path' is a network path. The package is kept on this device only; choose a local folder." }
    $root = [System.IO.Path]::GetPathRoot($full)
    try { $drive = New-Object System.IO.DriveInfo($root) } catch { throw "'$Path' is not on a drive of this device: $($_.Exception.Message)" }
    if ($drive.DriveType -eq [System.IO.DriveType]::Network) { throw "'$Path' is on a network drive. The package is kept on this device only; choose a local folder." }
    foreach ($name in 'Windows', 'ProgramFiles', 'ProgramFilesX86') {
        $protected = [Environment]::GetFolderPath($name)
        if ($protected -and ($full -eq $protected -or $full.StartsWith($protected + '\', [System.StringComparison]::OrdinalIgnoreCase))) {
            throw "'$Path' is in '$protected'. Choose a folder outside the Windows and Program Files folders."
        }
    }
    if (-not [System.IO.Directory]::Exists($full)) {
        if (-not $Create) { throw "The folder '$full' does not exist." }
        $link = Test-ITReparsePath -Path $full
        if ($link) { throw "'$link' is a link (reparse point), so the package is not written under it." }
        $null = New-Item -ItemType Directory -Path $full -Force -ErrorAction Stop
    }
    $link = Test-ITReparsePath -Path $full
    if ($link) { throw "'$link' is a link (reparse point), so the package is not written under it." }
    foreach ($variable in 'OneDrive', 'OneDriveCommercial', 'OneDriveConsumer') {
        $synced = [Environment]::GetEnvironmentVariable($variable)
        if ($synced -and ($full -eq $synced.TrimEnd('\') -or $full.StartsWith($synced.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase))) {
            Write-Warning "'$full' is in a OneDrive folder ($synced). OneDrive uploads what is saved there, and the package holds device data."
            break
        }
    }
    $full
}

function Protect-ITOutputItem {
    <#
    .SYNOPSIS
        Gives a kept package (folder or ZIP) its own access list: full control for the account that ran the collection,
        SYSTEM and Administrators, and nothing inherited, so other users of the device cannot read it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Called only for the package New-IntuneDiagnosticPackage has just created.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)
    $isFolder = [System.IO.Directory]::Exists($Path)
    $acl = $(if ($isFolder) { New-Object System.Security.AccessControl.DirectorySecurity } else { New-Object System.Security.AccessControl.FileSecurity })
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = $(if ($isFolder) { [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' } else { [System.Security.AccessControl.InheritanceFlags]::None })
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try { $user = $identity.User } finally { $identity.Dispose() }
    foreach ($sid in @($user, (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')), (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}
