@{
    RootModule           = 'IntuneTroubleshooter.psm1'
    ModuleVersion        = '1.0.1'
    GUID                 = 'd44d10ef-de75-4c5c-b86c-4fbd7bf21b02'
    Author               = 'Maurice Daly'
    Copyright            = '(c) 2026 Maurice Daly. All rights reserved.'
    Description          = 'Reads a Microsoft Intune diagnostic package (the ZIP from the Collect diagnostics action, or one collected on the device) and reports what went wrong, where it stopped, and how sure that is. New-IntuneDiagnosticPackage collects the same items on the device itself, analyses them and opens the report; it uploads nothing, but sends network traffic: an endpoint test (-SkipEndpointTest turns it off) and dsregcmd /status, which contacts Microsoft Entra ID; when the IME logs no longer name the apps it restarts the Intune Management Extension once (-SkipAppNameRefresh turns it off). Get-IntuneDiagnosticSummary recognises a package and lists what was collected, what was not, and what each item is for. Invoke-IntuneTroubleshooter analyses a package offline, with rules kept as data: Win32, Store and line-of-business apps, platform scripts, remediations, policy settings, Windows Update, the IME check-in, MDM sync, enrollment and Autopilot, each finding with its severity, confidence and evidence; it runs nothing from the package and sends nothing anywhere. Its HTML report (-ReportPath, or Export-IntuneTroubleshooterReport) is one self-contained page that loads nothing; writing it asks the PowerShell Gallery once for the newest version of this module, sending only the module name (-NoVersionCheck turns that off), and a PDF is printed with Microsoft Edge or Google Chrome. Uses no AI. Source-available under the PolyForm Shield License 1.0.0. An independent community project, not affiliated with Microsoft.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FormatsToProcess     = @('IntuneTroubleshooter.Format.ps1xml')
    FunctionsToExport    = @('Export-IntuneTroubleshooterReport', 'Get-IntuneDiagnosticSummary', 'Invoke-IntuneTroubleshooter', 'New-IntuneDiagnosticPackage')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags         = @('Intune', 'Diagnostics', 'Troubleshooting', 'Autopilot', 'Win32App', 'IME', 'MDM', 'Windows', 'PSEdition_Desktop', 'PSEdition_Core')
            LicenseUri   = 'https://polyformproject.org/licenses/shield/1.0.0'
            ProjectUri   = 'https://github.com/maurice-daly/IntuneTroubleshooter'
            IconUri      = 'https://raw.githubusercontent.com/maurice-daly/IntuneTroubleshooter/main/assets/logo-128.png'
            ReleaseNotes = 'New in 1.0.1: a Security page with BitLocker findings, how each drive is encrypted now, and how that compares with the BitLocker policy from Intune; an Identity page with findings about the MDM addresses; who is a local administrator, with a finding for an unexpected one and what Intune was running when it was made; and one detail pop-up in the report for apps, scripts and settings. New-IntuneDiagnosticPackage now also reads the local administrators and how BitLocker protects the drives, read only, and never a password or a recovery key.'
        }
    }
}
