@{
    RootModule           = 'IntuneTroubleshooter.psm1'
    ModuleVersion        = '1.0.3'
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
1.0.3: the Autopilot files and TPM details by default, where updates come from, and more causes explained.

COLLECTING ON WINDOWS
- As administrator, New-IntuneDiagnosticPackage now collects Intune's Autopilot files and the TPM details without a switch. They change the device in small ways, so it asks first. Answer no, or add -SkipAutopilot, and everything else is still collected. Where nobody can answer, they are left out with a warning unless you give -Force.
- When the run with Intune's Autopilot and TPM areas fails or passes its time limit, the MDM report is collected again without them, and the report says so.
- Also records where Windows gets each type of update (Windows Update or WSUS), read only and without a server name.

ANALYSIS
- Updates: a finding when WSUS, a partly set update source or another target version overrides Intune.
- BitLocker: a policy from Intune that Windows never put to work.
- Enrollment: why automatic enrollment failed (events 75 and 76), a failed remote wipe (event 400), and the sign-in details of another tenant as the cause of 0x8018002b.
- An Intune Management Extension that gets no token for the user is a finding again; it was filed as setup noise. With AADSTS7000112 in the log, it names an app that is disabled in the tenant.
- Eight more error codes and three more services have their meaning from Microsoft's documentation.
- macOS: keychain error -25244 is shown as the cause when a Mac is not enrolled.

NETWORK
- The endpoint test tries the three regional push hosts (go-amer, go-eu and go-apac), and the Network page names the one the agent uses, with its last connection.

REPORT
- Six links to Microsoft's pages that had moved are updated.
- A card asks whether the report was useful, with a link to the project on GitHub. Nothing is loaded, and it is not printed.
- Mac: "Setup, step by step" scrolls in its frame like the other long tables.
'@
        }
    }
}
