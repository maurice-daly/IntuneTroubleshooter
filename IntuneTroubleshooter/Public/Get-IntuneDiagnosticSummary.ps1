function Get-IntuneDiagnosticSummary {
    <#
    .SYNOPSIS
        Shows what an Intune diagnostic package contains.
    .DESCRIPTION
        Reads a ZIP from Intune's Collect diagnostics action, or a folder it was extracted to, and lists every item that
        was requested: what it is, which area it helps with, and whether it was collected.

        Items are identified from the package's manifest (results.xml), because their numbers differ between devices.
        The package is only read. Nothing is extracted, changed or sent anywhere.

        LocalCollection is empty for a package from Intune. For a package New-IntuneDiagnosticPackage collected on the
        device, it says so, by which kind of account (not SYSTEM, which Intune's collection runs as), elevated or not, and
        how each item went; some items then differ from what Intune collects (see the help of New-IntuneDiagnosticPackage).

        Supplements lists any IntuneTroubleshooter Autopilot collector ZIPs found in the Intune Management Extension
        logs, which add evidence from while the device was being provisioned.

        This command describes the package. It does not say whether the device is healthy.
    .PARAMETER Path
        The diagnostic ZIP file, or the folder it was extracted to.
    .EXAMPLE
        Get-IntuneDiagnosticSummary -Path C:\Diagnostics\DeviceLogs.zip

        Shows an overview of the package.
    .EXAMPLE
        (Get-IntuneDiagnosticSummary -Path C:\Diagnostics\DeviceLogs.zip).Artifacts | Where-Object Status -eq 'NotCollected'

        Lists what was requested but not collected.
    .OUTPUTS
        IntuneTroubleshooter.DiagnosticSummary
    .LINK
        https://learn.microsoft.com/intune/device-management/actions/collect-diagnostics
    #>
    [CmdletBinding()]
    [OutputType('IntuneTroubleshooter.DiagnosticSummary')]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )
    process {
        try {
            $resolved = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName
            Write-Verbose "Reading '$resolved'."
            $listing = Get-ITPackageListing -Path $resolved -MaxEntries $script:ITSettings.MaxArchiveEntries
        }
        catch {
            $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($_.Exception, 'PackageNotReadable', 'InvalidData', $Path)))
            return
        }

        # A package the collector for macOS made has no results.xml and no items of Intune's list: its summary comes
        # from the collector's own record.
        $mac = $null
        try { $mac = Get-ITMacCollection -Listing $listing }
        catch {
            $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($_.Exception, 'PlatformNotRead', 'InvalidData', $Path)))
            return
        }
        if ($null -ne $mac) {
            $record = $mac.Record
            $collectedAt = Get-ITCollectionTime -Path $resolved
            if ($null -eq $collectedAt -and $record.StartedUtc -is [datetime]) {
                $start = $record.StartedUtc
                $collectedAt = [datetime]::SpecifyKind($start.AddTicks(-($start.Ticks % [timespan]::TicksPerSecond)), [System.DateTimeKind]::Utc)
            }
            $limitations = New-Object 'System.Collections.Generic.List[string]'
            foreach ($problem in (Get-ITPropertyValue $listing 'Problems')) { if ($problem) { $limitations.Add($problem) } }
            if ($listing.UnsafeEntries.Count) { $limitations.Add("$($listing.UnsafeEntries.Count) entry(ies) of the ZIP have a name that is not safe to read, and were left out.") }
            if ($record.Error) { $limitations.Add($record.Error) }
            foreach ($note in $record.Unrecognised) { $limitations.Add("$($mac.Prefix)collection.json: $note") }
            $size = [long]0
            foreach ($file in $mac.Files.Values) { $size += [long]$file.Length }
            return [pscustomobject]@{
                PSTypeName        = 'IntuneTroubleshooter.DiagnosticSummary'
                Path              = $resolved
                SourceType        = $listing.SourceType
                CollectedAtUtc    = $collectedAt
                ManifestFound     = $false
                CollectedCount    = [int]$record.Collected
                NotCollectedCount = [int]$record.NotFound + [int]$record.Failed + [int]$record.Skipped + [int]$record.TimedOut
                # Items whose outcome is not one the module knows: counted as neither collected nor not collected.
                UnrecognisedCount = @($record.Items | Where-Object { $null -eq $_.Outcome }).Count
                SizeBytes         = $size
                Supplements       = @()
                LocalCollection   = $record
                CatalogVersion    = (Get-ITArtifactCatalog).version
                Limitations       = $limitations.ToArray()
                Artifacts         = @()
                # Only the summary of a Mac package has it, as with a session (Test-ITMacSession).
                Platform          = 'macOS'
            }
        }

        $discovery = Get-ITPackageArtifact -Listing $listing
        if ($discovery.Artifacts.Count -eq 0) {
            # What could not be listed or read may be why nothing was recognised, so it is said with the refusal.
            $unread = @($listing.Problems | Where-Object { $_ })
            $exception = New-Object System.IO.InvalidDataException("'$resolved' does not look like an Intune diagnostic package.$(if ($unread.Count) { " Not all of it could be read: $(Format-ITFoundValue (@($unread | Select-Object -First 3) -join ' ') 600)" })")
            $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($exception, 'NotADiagnosticPackage', 'InvalidData', $Path)))
            return
        }
        $artifacts = @($discovery.Artifacts | ForEach-Object { $_.Artifact })

        [pscustomobject]@{
            PSTypeName        = 'IntuneTroubleshooter.DiagnosticSummary'
            Path              = $resolved
            SourceType        = $listing.SourceType
            CollectedAtUtc    = Get-ITCollectionTime -Path $resolved
            ManifestFound     = $discovery.ManifestFound
            CollectedCount    = @($artifacts | Where-Object Status -EQ 'Collected').Count
            NotCollectedCount = @($artifacts | Where-Object Status -EQ 'NotCollected').Count
            UnrecognisedCount = @($artifacts | Where-Object Category -EQ 'Unrecognised').Count
            SizeBytes         = [long]($artifacts | Measure-Object -Property SizeBytes -Sum).Sum
            Supplements       = @(Get-ITSupplementFile -Artifacts $discovery.Artifacts | ForEach-Object { $_.Path })
            LocalCollection   = Get-ITLocalCollection -Listing $listing -Item $discovery.LocalRecord
            CatalogVersion    = (Get-ITArtifactCatalog).version
            Limitations       = $discovery.Limitations
            Artifacts         = $artifacts
        }
    }
}
