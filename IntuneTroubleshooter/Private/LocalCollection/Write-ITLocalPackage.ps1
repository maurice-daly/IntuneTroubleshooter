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
        a recovery password or an ID), certificates.json (the computer's certificates, reduced), hello.json (the Windows
        Hello for Business policy keys) or hybrid-join.json (what steers a hybrid join). administrators.json holds user
        names and SIDs; hello.json can hold the SID of a user with a user policy in a key name; hybrid-join.json holds
        the domain's name, and netsetup.log beside it the names of domain controllers and of the accounts used to join.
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

        On a Mac the same is checked in the Mac's terms (Resolve-ITUnixOutputFolder).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Path, [switch] $Create)
    if (-not (Test-ITWindowsHost)) { return (Resolve-ITUnixOutputFolder -Path $Path -Create:$Create) }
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

function Resolve-ITUnixOutputFolder {
    <#
    .SYNOPSIS
        Resolve-ITOutputFolder for a Mac (and Linux): checks the folder a package or report is kept in, and returns its
        full path.
    .DESCRIPTION
        A relative path and '~' are resolved from the PowerShell location. /tmp, /var and /etc, which macOS itself
        links to /private, are written as the folders they are, so they are not refused as links. Then, as on Windows:
        the folder must not be on a network volume (so nothing leaves the device), must not be in a folder of the system
        or its apps (/System, /Library, /Applications, /usr, /bin, /sbin, /private/etc), and no part of its path may be
        a link. When it does not exist and is the default, it is created with every folder above it that is missing,
        for its owner only (mode 700); a folder given with -OutputPath must exist. A warning says when the folder is one
        that iCloud Drive or a cloud storage app syncs (~/Library/Mobile Documents, ~/Library/CloudStorage). Whether
        iCloud syncs Desktop and Documents cannot be told from the path, and nothing is said about it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates only the default folder of New-IntuneDiagnosticPackage, which asks ShouldProcess.')]
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Path, [switch] $Create)
    $full = [System.IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
    if ($full.Length -gt 1) { $full = $full.TrimEnd('/') }
    foreach ($linked in '/tmp', '/var', '/etc') {
        if ($IsMacOS -and ($full -ceq $linked -or $full.StartsWith("$linked/", [System.StringComparison]::Ordinal))) { $full = "/private$full"; break }
    }
    # The volume the folder is on: the mounted volume with the longest path in front of it.
    $volume = $null
    try {
        foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
            $mount = $drive.Name
            if ($mount.Length -gt 1) { $mount = $mount.TrimEnd('/') }
            if ($full -ceq $mount -or $mount -eq '/' -or $full.StartsWith("$mount/", [System.StringComparison]::Ordinal)) {
                if ($null -eq $volume -or $mount.Length -gt $volume.Mount.Length) { $volume = [pscustomobject]@{ Mount = $mount; Type = $drive.DriveType } }
            }
        }
    }
    catch { throw "Whether '$Path' is on a volume of this device could not be checked: $($_.Exception.GetBaseException().Message)" }
    if ($null -eq $volume) { throw "'$Path' is not on a volume of this device." }
    if ($volume.Type -eq [System.IO.DriveType]::Network) { throw "'$Path' is on a network volume ($($volume.Mount)). The package is kept on this device only; choose a local folder." }
    foreach ($protected in '/System', '/Library', '/Applications', '/usr', '/bin', '/sbin', '/private/etc') {
        if ($full -ceq $protected -or $full.StartsWith("$protected/", [System.StringComparison]::Ordinal)) {
            throw "'$Path' is in '$protected'. Choose a folder outside the folders of the system and its apps."
        }
    }
    if (-not [System.IO.Directory]::Exists($full)) {
        if (-not $Create) { throw "The folder '$full' does not exist." }
        $link = Test-ITReparsePath -Path $full
        if ($link) { throw "'$link' is a link, so the package is not written under it." }
        # Each missing folder is made on its own, from the top: .NET gives the mode to the last folder only.
        $missing = New-Object 'System.Collections.Generic.List[string]'
        for ($level = $full; $level -and -not [System.IO.Directory]::Exists($level); $level = [System.IO.Path]::GetDirectoryName($level)) { $missing.Insert(0, $level) }
        foreach ($level in $missing) { $null = [System.IO.Directory]::CreateDirectory($level, [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute') }
    }
    $link = Test-ITReparsePath -Path $full
    if ($link) { throw "'$link' is a link, so the package is not written under it." }
    $userFolder = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ($userFolder) {
        foreach ($synced in (Join-Path $userFolder 'Library/Mobile Documents'), (Join-Path $userFolder 'Library/CloudStorage')) {
            if ($full -ceq $synced -or $full.StartsWith("$synced/", [System.StringComparison]::Ordinal)) {
                Write-Warning "'$full' is in a folder that iCloud Drive or a cloud storage app syncs ($synced). What is saved there is uploaded, and the package holds device data."
                break
            }
        }
    }
    $full
}

function Protect-ITOutputItem {
    <#
    .SYNOPSIS
        Gives a kept package (folder or ZIP) its own access list: full control for the account that ran the collection,
        SYSTEM and Administrators, and nothing inherited, so other users of the device cannot read it.
    .DESCRIPTION
        A Mac has no such access lists: the item's mode is set to its owner only (a folder 700, a file 600), and read
        back, so a mode that did not take is an error.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Called only for the package New-IntuneDiagnosticPackage has just created.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)
    $isFolder = [System.IO.Directory]::Exists($Path)
    if (-not (Test-ITWindowsHost)) {
        $ownerOnly = $(if ($isFolder) { [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute' } else { [System.IO.UnixFileMode]'UserRead, UserWrite' })
        [System.IO.File]::SetUnixFileMode($Path, $ownerOnly)
        if ([System.IO.File]::GetUnixFileMode($Path) -ne $ownerOnly) { throw "The mode of '$Path' could not be set to its owner only." }
        return
    }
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
