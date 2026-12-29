function New-ITTempFolder {
    <#
    .SYNOPSIS
        Creates a private temporary folder for one analysis and holds a lock on it until Remove-ITTempFolder.
    .DESCRIPTION
        The folder is named IntuneTroubleshooter-<guid> under -Root (the user's temporary folder by default). Its access
        list is replaced with full control for the current user only, without inheritance, so other users of the computer
        cannot read extracted package content even when the temporary folder is shared. On macOS and Linux, which
        have no such access lists, the folder's mode is set to its owner only (700), which needs PowerShell 7.3 or
        later.

        A file named session.lock stays open without sharing while the folder is in use. Folders left behind by a process
        that was killed have no open lock; they are removed the next time a folder is created, once they are older than
        ten minutes.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates the session''s own private temporary folder only.')]
    [CmdletBinding()]
    param([string] $Root)

    if (-not $Root) { $Root = [System.IO.Path]::GetTempPath() }
    Remove-ITOrphanTempFolder -Root $Root

    $path = Join-Path -Path $Root -ChildPath ('IntuneTroubleshooter-' + [guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $path) { throw "Temporary folder '$path' already exists." }
    $null = [System.IO.Directory]::CreateDirectory($path)
    $lock = $null
    $prepared = $false
    try {
        if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
            # macOS and Linux have no Windows access lists: the folder's mode is set to its owner only (700).
            $ownerOnly = [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute'
            [System.IO.File]::SetUnixFileMode($path, $ownerOnly)
            if ([System.IO.File]::GetUnixFileMode($path) -ne $ownerOnly) { throw 'its mode could not be set to the owner only.' }
        }
        else {
            $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true, $false)
            $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($user, 'FullControl', $inherit, 'None', 'Allow')
            $acl.AddAccessRule($rule)
            Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
        }
        $lock = New-Object System.IO.FileStream((Join-Path $path 'session.lock'), [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $prepared = $true
    }
    catch {
        throw "The private temporary folder could not be prepared: $($_.Exception.GetBaseException().Message)"
    }
    finally {
        # Also when stopped (Ctrl+C), which a catch block does not see.
        if (-not $prepared) {
            if ($null -ne $lock) { $lock.Dispose() }
            Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Verbose "Created temporary folder '$path'."
    [pscustomobject]@{ Path = $path; Lock = $lock; Counter = 0 }
}

function New-ITTempSubfolder {
    <#
    .SYNOPSIS
        Creates a new, empty, numbered folder inside a temporary folder, so each extracted file gets its own folder.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates a folder inside the session''s private temporary folder only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $TempFolder)
    $TempFolder.Counter++
    $path = Join-Path -Path $TempFolder.Path -ChildPath ([string]$TempFolder.Counter)
    $null = [System.IO.Directory]::CreateDirectory($path)
    $path
}

function Remove-ITTempFolder {
    <#
    .SYNOPSIS
        Releases the lock on a temporary folder and deletes it with everything in it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Removes only the private folder this session created.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $TempFolder)
    if ($null -ne $TempFolder.Lock) { $TempFolder.Lock.Dispose(); $TempFolder.Lock = $null }
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        if (-not (Test-Path -LiteralPath $TempFolder.Path)) { return }
        try { Remove-Item -LiteralPath $TempFolder.Path -Recurse -Force -ErrorAction Stop; return }
        catch {
            if ($attempt -eq 5) { Write-Warning "The temporary folder '$($TempFolder.Path)' could not be deleted: $($_.Exception.Message) Delete it when it is no longer in use." }
            else { Start-Sleep -Milliseconds (200 * $attempt) }
        }
    }
}

function Remove-ITOrphanTempFolder {
    <#
    .SYNOPSIS
        Deletes IntuneTroubleshooter temporary folders whose lock is no longer held, which happens when a process is killed.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Removes only folders this module created that no live session holds.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Root)
    $cutoff = [datetime]::UtcNow.AddMinutes(-10)
    $folders = Get-ChildItem -LiteralPath $Root -Directory -Filter 'IntuneTroubleshooter-*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^IntuneTroubleshooter-[0-9a-f]{32}$' -and $_.CreationTimeUtc -lt $cutoff }
    foreach ($folder in $folders) {
        $lockPath = Join-Path $folder.FullName 'session.lock'
        try {
            if (Test-Path -LiteralPath $lockPath) {
                $probe = New-Object System.IO.FileStream($lockPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
                $probe.Dispose()
            }
            Remove-Item -LiteralPath $folder.FullName -Recurse -Force -ErrorAction Stop
            Write-Verbose "Removed temporary folder '$($folder.FullName)' left by an earlier analysis."
        }
        # Usually another live session holding its lock, which is expected; the reason is kept for when it is not.
        catch { Write-Verbose "Temporary folder '$($folder.FullName)' is in use or cannot be removed: $($_.Exception.GetBaseException().Message)" }
    }
}
