#Requires -Version 7.4
#Requires -Modules Microsoft.PowerShell.PSResourceGet
<#
.SYNOPSIS
    Publishes the module to the PowerShell Gallery (ADR-0016).
.DESCRIPTION
    Copies the module to a temporary folder (New-ModuleStage.ps1, which checks what it needs is there), builds the
    package and shows its files. With -Publish it then asks for an API key and a confirmation, and publishes. A
    published version can be unlisted but never deleted.

    The Gallery gets only what is on GitHub in the public repository (owner's decision, 22 December 2026): -Publish
    runs only in a clone of https://github.com/maurice-daly/IntuneTroubleshooter with nothing uncommitted, whose HEAD
    is origin/main. Checking without -Publish works in any clone.

    Create the key at https://www.powershellgallery.com/account/apikeys: scope "Push new packages and package versions",
    glob pattern "IntuneTroubleshooter", shortest expiry. The key is not stored or shown.
.EXAMPLE
    ./build/Publish-ToGallery.ps1
    Checks and builds only.
.EXAMPLE
    ./build/Publish-ToGallery.ps1 -Publish
#>
[CmdletBinding()]
param([switch] $Publish)

$ErrorActionPreference = 'Stop'
$name = 'IntuneTroubleshooter'
$work = Join-Path ([IO.Path]::GetTempPath()) "$name-$([guid]::NewGuid().ToString('N'))"
$stage = Join-Path $work $name
$out = Join-Path $work 'out'

try {
    if ($Publish) {
        $root = Split-Path -Path $PSScriptRoot -Parent
        $remote = [string](git -C $root remote get-url origin 2>$null)
        if ($remote -notmatch '^https://github\.com/maurice-daly/IntuneTroubleshooter(\.git)?$') { throw "Publish from a clone of https://github.com/maurice-daly/IntuneTroubleshooter, not of '$remote'." }
        git -C $root fetch --quiet origin main
        if ($LASTEXITCODE) { throw "origin/main could not be fetched, so this clone cannot be compared with GitHub." }
        if (git -C $root status --porcelain) { throw 'This clone has changes that are not committed. Only what is on GitHub is published.' }
        $head = [string](git -C $root rev-parse HEAD)
        $main = [string](git -C $root rev-parse origin/main)
        if ($head -ne $main) { throw "HEAD ($head) is not origin/main ($main). Check out main and pull first." }
        Write-Output "Source: $remote at $head (origin/main)."
    }
    $null = New-Item -ItemType Directory -Path $out -Force
    $null = & (Join-Path $PSScriptRoot 'New-ModuleStage.ps1') -Destination $stage
    foreach ($file in 'LICENSE', 'THIRD-PARTY-NOTICES.txt') { if (-not (Test-Path -LiteralPath (Join-Path $stage $file))) { throw "$file is missing from the module." } }

    $manifest = Test-ModuleManifest -Path (Join-Path $stage "$name.psd1")
    $label = $manifest.PrivateData.PSData['Prerelease']
    $version = "$($manifest.Version)" + $(if ($label) { "-$label" })

    Compress-PSResource -Path $stage -DestinationPath $out
    $package = Get-ChildItem -LiteralPath $out -Filter '*.nupkg'
    $zip = [IO.Compression.ZipFile]::OpenRead($package.FullName)
    try { Write-Output "Files in ${name} ${version}:"; $zip.Entries.FullName | Sort-Object } finally { $zip.Dispose() }

    if (-not $Publish) { Write-Output 'Checked only. Run again with -Publish to publish.'; return }

    $existing = Find-PSResource -Name $name -Repository PSGallery -Prerelease -ErrorAction SilentlyContinue
    if ($existing) { Write-Output "On the Gallery now: $($existing.Version)-$($existing.Prerelease), by $($existing.Author)" }
    else { Write-Output "'$name' was not found on the Gallery." }

    $key = Read-Host -Prompt 'PowerShell Gallery API key' -AsSecureString
    if ((Read-Host -Prompt "Type $version to publish it permanently") -ne $version) { throw 'Not published.' }
    Publish-PSResource -Path $stage -Repository PSGallery -ApiKey ([Net.NetworkCredential]::new('', $key).Password)
    Write-Output "Published $name $version. It can take a few minutes to appear."
    Write-Output 'For the Autopilot collector to use it, run ./build/Set-CollectorModulePin.ps1 in the development repository once it is there, and commit the collector.'
}
finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
