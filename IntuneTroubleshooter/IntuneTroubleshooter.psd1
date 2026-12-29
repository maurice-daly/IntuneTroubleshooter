@{
    RootModule           = 'IntuneTroubleshooter.psm1'
    ModuleVersion        = '1.0.2'
    GUID                 = 'd44d10ef-de75-4c5c-b86c-4fbd7bf21b02'
    Author               = 'Maurice Daly'
    Copyright            = '(c) 2026 Maurice Daly. All rights reserved.'
    Description          = @'
Intune Troubleshooter reads a Microsoft Intune diagnostic package from a Windows device or a Mac and reports what went wrong, where it stopped, and how sure that is. The result is one HTML report that you can search, filter and print. Support for macOS is a preview.

COLLECT ON THE DEVICE: New-IntuneDiagnosticPackage collects on the Windows device or Mac you are using, analyses what it collected and opens the report.

ANALYSE A PACKAGE: Invoke-IntuneTroubleshooter reads the ZIP from Intune's Collect diagnostics action, or one that was collected on a device or a Mac. Export-IntuneTroubleshooterReport writes the report later from a saved result, and Get-IntuneDiagnosticSummary lists what a package holds and what is missing.

ON WINDOWS it follows Win32, Store and line-of-business apps, platform scripts, remediations, policy settings, Windows Update, the check-in of the Intune Management Extension, MDM sync, enrollment and Autopilot.

ON A MAC (preview) it follows DMG and PKG apps, shell scripts, configuration profiles, updates of macOS and of Microsoft apps, enrollment and setup, Platform SSO and FileVault.

YOUR DATA stays with you. Nothing from the device or the package is uploaded, nothing inside a package is run, and no AI is used. -Redact writes a report with names, addresses and IDs replaced, to share.

NETWORK: collecting tests the Microsoft endpoints Intune needs, and on a Mac Apple's too (-SkipEndpointTest turns that off). On Windows it also runs dsregcmd /status, which contacts Microsoft Entra ID. Writing a report asks the PowerShell Gallery once for the newest version of this module, sending only its name (-NoVersionCheck turns that off).

CHANGES TO THE DEVICE: on Windows, when the logs no longer name the apps, an elevated collection restarts the Intune Management Extension once (-SkipAppNameRefresh turns that off). On a Mac it only reads.

REQUIREMENTS: Windows with Windows PowerShell 5.1 or PowerShell 7. To collect on a Mac: macOS 15 or later, PowerShell 7.3 or later and an administrator account.

Source-available under the PolyForm Shield License 1.0.0. An independent community project, not affiliated with Microsoft.
'@
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FormatsToProcess     = @('IntuneTroubleshooter.Format.ps1xml')
    FunctionsToExport    = @('Export-IntuneTroubleshooterReport', 'Get-IntuneDiagnosticSummary', 'Invoke-IntuneTroubleshooter', 'New-IntuneDiagnosticPackage')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags         = @('Intune', 'Diagnostics', 'Troubleshooting', 'Autopilot', 'Win32App', 'IME', 'MDM', 'PlatformSSO', 'Windows', 'MacOS', 'PSEdition_Desktop', 'PSEdition_Core')
            LicenseUri   = 'https://polyformproject.org/licenses/shield/1.0.0'
            ProjectUri   = 'https://github.com/maurice-daly/IntuneTroubleshooter'
            IconUri      = 'https://raw.githubusercontent.com/maurice-daly/IntuneTroubleshooter/main/assets/logo-128.png'
            ReleaseNotes = @'
1.0.2: a preview of support for macOS, a report you can share, and findings that are linked across areas.

MACOS (PREVIEW)
- New-IntuneDiagnosticPackage also collects on a Mac, and opens the same kind of report as on Windows. It needs macOS 15 or later, PowerShell 7.3 or later and an administrator account.
- Follows DMG and PKG apps, shell scripts, and the updates of macOS and of Microsoft apps, step by step.
- Shows how the Mac was enrolled and set up, Platform SSO and its sign-in errors, FileVault, and the local administrators.
- For another Mac, run the collector in the module's Collector folder as a shell script from Intune, and read its ZIP with Invoke-IntuneTroubleshooter on Windows or a Mac.
- -AppleLogHours adds Apple's own log to the package. -MacLapsAccount names the administrator account that Intune creates.

REPORT
- -Redact replaces user and device names, addresses, IDs, passwords and keys with tokens such as DEVICE-0001. The names of apps, scripts and policies stay, and free text can hold more, so read the file before you share it.
- A mark on the activity timeline opens its details: the error code and its meaning, the finding, and what else was recorded within five minutes. Device events have a lane of their own.
- The Overview groups the issues by kind and by the step where they stopped.
- The Updates page separates updates that still fail from earlier failures.

ANALYSIS
- An expired Intune certificate, a stopped service, an endpoint that was not reached or a failed sign-in is shown as the possible cause of what failed with it. These links are by time only, so they are marked Possible.
- A service that the endpoint test could not reach is now a finding.
- 47 more enrollment and Autopilot codes have their meaning from Microsoft's documentation.
- A refused enrollment is no longer reported as a failed certificate renewal.
- A value in an unexpected form no longer costs a section of the report.
- -Mode has the names Agent and Setup. IME and Autopilot still work.

COLLECTING ON WINDOWS
- Also records the computer's certificates (never a private key), the Windows Hello for Business policy, what steers a domain or hybrid join, and the updates Windows offered at its last scan. All read only.
'@
        }
    }
}
