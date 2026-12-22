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

        $discovery = Get-ITPackageArtifact -Listing $listing
        if ($discovery.Artifacts.Count -eq 0) {
            $exception = New-Object System.IO.InvalidDataException("'$resolved' does not look like an Intune diagnostic package.")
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
