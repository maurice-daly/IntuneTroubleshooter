<p align="center"><img src="assets/logo-128.png" width="96" alt=""></p>
<h1 align="center">Intune Troubleshooter</h1>
<p align="center"><b>Intune troubleshooting, without the log overload.</b><br>A PowerShell module that runs on your own computer. Built for the community.</p>
<p align="center">
  <a href="https://www.intunetroubleshooter.com">Website</a> ·
  <a href="https://www.powershellgallery.com/packages/IntuneTroubleshooter">PowerShell Gallery</a> ·
  <a href="https://github.com/maurice-daly/IntuneTroubleshooter/issues">Report a problem</a>
</p>

Intune Troubleshooter reads a Microsoft Intune diagnostic package and tells you what went wrong on the device, where it
stopped, and what to do next. It goes through the logs, event logs and registry exports for you, and writes one HTML
report that you can search, filter and print. It works for Windows and, as a preview, for macOS.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/report-overview-dark.png">
  <img src="assets/report-overview-light.png" alt="The Overview page of a sample report: the device details, rings that show the health of apps, settings, updates and network, a timeline of the problems, and a map of an app deployment that failed at step 8, Return code.">
</picture>

*The Overview page of a sample report. The device, the person and the apps are made up.*

## What it does

- **Finds the step that failed.** It follows each app, script, remediation, policy setting, update, enrollment and Autopilot
  setup through its steps, and marks where it stopped. On a Mac it follows apps, shell scripts, updates, enrollment and setup.
- **Shows the evidence.** Every finding has a severity, a confidence, the log entries behind it, likely causes, and next
  steps with links to Microsoft's documentation.
- **Says what it cannot tell.** A step the logs do not cover is shown as "No evidence", not guessed.
- **Keeps your data with you.** It uploads nothing and uses no AI. See [Your data](#your-data).

## Install

| To | You need |
|---|---|
| Use it on Windows | PowerShell 7 or Windows PowerShell 5.1 |
| Collect on a Mac (preview) | macOS 15 or later, [PowerShell 7.3 or later](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-macos) and an administrator account |

```powershell
Install-Module IntuneTroubleshooter -Scope CurrentUser
```

If you're asked to install the NuGet provider or to trust the PowerShell Gallery, answer **Y**. On Windows, PowerShell 7 is
also used for the analysis when it is installed, whichever PowerShell you start from.

<details>
<summary><b>Windows PowerShell 5.1: allow scripts once</b></summary>

Windows 10 and 11 block scripts in Windows PowerShell until you allow them for your account:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

If Group Policy sets the policy, ask whoever manages it rather than working around it.

</details>

## Quick start

### You are at the Windows device

Getting started takes three commands. Open PowerShell as administrator and run:

```powershell
Install-Module IntuneTroubleshooter -Scope CurrentUser
Import-Module IntuneTroubleshooter
New-IntuneDiagnosticPackage
```

`New-IntuneDiagnosticPackage` collects the same items as Intune's *Collect diagnostics*, analyses them and opens the
report. The report is saved in `C:\ProgramData\IntuneTroubleshooter\Reports`. Without administrator rights it collects
what it can and lists what it skipped.

That includes Intune's Autopilot files and the TPM details. Collecting those two changes the device in small ways, so the
command says what changes and asks first. Answer no, or add `-SkipAutopilot`, and everything else is still collected.

While it runs, each phase is shown in its own colour: phases in cyan, what went well in green, warnings in yellow and
failures in red. Set the `NO_COLOR` environment variable for plain text.

If the logs it collected don't name your apps, it restarts the Intune Management Extension service once and waits up to
five minutes for the IME to log the app list again, so the report shows app names instead of IDs. Add
`-SkipAppNameRefresh` to leave the service alone.

> [!TIP]
> An install with `-Scope CurrentUser` is only there for your own account. If you run PowerShell as administrator under a
> different account, install with `-Scope AllUsers` from that elevated window.

### You have a package from Intune

1. In the Intune admin center, open the device, choose
   [**Collect diagnostics**](https://learn.microsoft.com/intune/device-management/actions/collect-diagnostics) and
   download the ZIP.
2. Analyse it on any Windows computer:

   ```powershell
   Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DeviceLogs.zip -ReportPath C:\Diagnostics\report.html
   ```

A full analysis of a Windows package took 12 to 41 seconds in our tests, with packages of 10 to 55 MB. Collecting on the
device adds 8 to 30 seconds, and about a minute more with the Autopilot files and the TPM details. On Windows, each command shows its own estimate before it starts.

### You are at the Mac (preview)

> [!NOTE]
> Support for macOS is a preview: the part that collects on a Mac is new and has run on few Macs. If something looks wrong,
> tell us in [Issues](https://github.com/maurice-daly/IntuneTroubleshooter/issues).

Open Terminal, start PowerShell with `pwsh`, and run:

```powershell
Install-Module IntuneTroubleshooter -Scope CurrentUser
Import-Module IntuneTroubleshooter
New-IntuneDiagnosticPackage
```

Run it as yourself, from an administrator account. It asks for your password (`sudo`), because some logs and profiles can
only be read as root. It only reads: it changes no setting and installs nothing. The report opens when it is finished, and
stays in `~/Library/Application Support/IntuneTroubleshooter/Reports`.

The collector leaves its ZIP at `/Library/Logs/IntuneTroubleshooter/MacDiagnostics.zip`, which only root and the Mac's
administrators can read. The next run replaces it.

### You need the logs of another Mac

Intune's *Collect diagnostics* does not cover macOS. Let Intune run the module's collector as a shell script instead:

1. Find the script, `Start-IntuneTroubleshooterMacCollector.sh`, in the module's `Collector` folder:

   ```powershell
   Invoke-Item (Join-Path (Get-Module IntuneTroubleshooter -ListAvailable)[0].ModuleBase Collector)
   ```

2. In the Intune admin center, add it as a
   [shell script for macOS](https://learn.microsoft.com/intune/device-management/tools/run-shell-scripts-macos), with **Run
   script as signed-in user** set to **No**, and assign it to a group that holds the Mac.
3. When its status is **Success**, select the Mac under the script's device status, choose **Collect logs** and enter
   `/Library/Logs/IntuneTroubleshooter/MacDiagnostics.zip`.
4. Download the logs, and analyse the ZIP on Windows or on a Mac:

   ```powershell
   Invoke-IntuneTroubleshooter -Path ./MacDiagnostics.zip -ReportPath ./report.html
   ```

## Commands

| Command | Use it to |
|---|---|
| [`New-IntuneDiagnosticPackage`](#new-intunediagnosticpackage) | Collect on this device, analyse, and write the report |
| [`Invoke-IntuneTroubleshooter`](#invoke-intunetroubleshooter) | Analyse a package you already have, and write the report |
| [`Export-IntuneTroubleshooterReport`](#export-intunetroubleshooterreport) | Write the report later, from a saved result |
| [`Get-IntuneDiagnosticSummary`](#get-intunediagnosticsummary) | See what a package contains, without analysing it |

`Get-Help <command> -Full` has the complete help for each one.

## Switches

### New-IntuneDiagnosticPackage

Every switch is optional. On a Mac, the switches under *Collecting more* stop the command, because they collect from Windows
only.

**The report**

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-Mode` | Reports on one or more areas only. Everything is still collected. See [Modes](#modes). |
| `-NoOpen` | Does not open the report when it is finished. |
| `-Redact` | Writes a redacted report, to share: see [Your data](#your-data). A package that is kept is not redacted. |
| `-NoReport` | Collects only: no analysis and no report. Add `-Zip` or `-KeepFolder` to keep what was collected. |

**Keeping the package** (by default it is deleted after the analysis)

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-Zip` | Keeps the package as a ZIP. |
| `-KeepFolder` | Keeps the package as a folder. |
| `-OutputPath` | Where to keep it: an existing local folder. On its own it keeps a ZIP there. Default: `%LOCALAPPDATA%\IntuneTroubleshooter\Packages`, on a Mac `~/Library/Application Support/IntuneTroubleshooter/Packages`. |

**Autopilot files and TPM details** (Windows only, on by default when run as administrator)

| Switch | What it does |
|---|---|
| `-SkipAutopilot` | Leaves out Intune's Autopilot files and the TPM details, and asks nothing. |
| `-IncludeTpm:$false` | Leaves out the TPM details only. |
| `-IncludeAutopilot`, `-IncludeTpm` | Not needed. Named, they are required: with the answer no, or where nobody can answer, the command stops and collects nothing. |

> [!IMPORTANT]
> These come from the same Windows tool that Intune runs. It can create a TPM identity key and Autopilot markers in UEFI,
> and Windows then removes its oldest Autopilot trace. The module does not undo this. The command lists the changes and asks
> before it collects anything. Where nobody can answer, such as in a scheduled task, it leaves the two out with a warning,
> unless you give `-Force`.

**Collecting more** (Windows only, off by default)

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it adds | Time or effect |
|---|---|---|
| `-IncludeDism` | The two DISM package lists | Can take many minutes. Needs administrator rights. |
| `-IncludeMsInfo` | The System Information report (`msinfo32`) | Can take more than five minutes. |
| `-IncludeEnergyReport` | The energy report (`powercfg /energy`) | About two minutes. Needs administrator rights. |
| `-IncludePing` | 50 pings of the computer itself | About 50 seconds. |

The analysis does not need these. They are there to match Intune's own collection.

**On a Mac only**

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-AppleLogHours` | Also collects this many hours (1 to 168) of Apple's own log for device management and single sign-on. |
| `-MacLapsAccount` | The name of the administrator account that Intune creates on the Mac ([macOS LAPS](https://learn.microsoft.com/intune/device-security/laps/setup-macos)), so the report can show it as expected. `{{serialNumber}}` is filled in. |

**Network, safety and PowerShell**

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-SkipEndpointTest` | Does not test the Microsoft endpoints that Intune and Autopilot need, and on a Mac Apple's too. |
| `-SkipAppNameRefresh` | Windows only. Does not restart the Intune Management Extension to get the app names. By default, when its logs no longer hold the app list, an elevated run restarts it and waits up to five minutes for the list, so the report shows app names instead of IDs. The check-in that follows can install or retry a required app, as after a restart of Windows. |
| `-NoVersionCheck` | Does not ask the PowerShell Gallery for a newer version of the module. |
| `-WhatIf` | Shows what would be collected, and runs nothing. |
| `-Force` | Answers yes to the question about the Autopilot files and the TPM details. Needed to collect them where nobody can answer, such as a scheduled task. `-Confirm:$false` does the same. |
| `-NoRelaunch` | Stays in Windows PowerShell 5.1 for the analysis, also when PowerShell 7 is installed. |

### Invoke-IntuneTroubleshooter

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-Path` | **Required.** The ZIP from Intune, the folder it was extracted to, a package you kept with `New-IntuneDiagnosticPackage`, or the `MacDiagnostics.zip` of a Mac. |
| `-Mode` | Analyses one or more areas only. See [Modes](#modes). |
| `-MacLapsAccount` | For a package from a Mac: the name of the administrator account that Intune creates. |
| `-ReportPath` | Writes the HTML report to this file and opens it. |
| `-PdfPath` | Prints a shorter report to this PDF file. Needs Windows, with Microsoft Edge or Google Chrome. |
| `-JsonPath` | Saves the result as JSON, to compare runs or write the report later. |
| `-NoOpen` | Does not open the report when it is finished. |
| `-Redact` | Writes redacted files, to share: see [Your data](#your-data). The result on the screen is not redacted. |
| `-Force` | Replaces the report, PDF and JSON files if they exist. Without it, an existing file is never replaced. |
| `-NoVersionCheck` | Does not ask the PowerShell Gallery for a newer version of the module. |
| `-NoRelaunch` | Stays in Windows PowerShell 5.1, also when PowerShell 7 is installed. |

### Export-IntuneTroubleshooterReport

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-Path` | **Required.** The HTML file to write. |
| `-JsonPath` | The result to read, saved earlier with `Invoke-IntuneTroubleshooter -JsonPath`. |
| `-InputObject` | The result itself, usually from the pipeline. Use this or `-JsonPath`. |
| `-PdfPath` | Also prints a shorter report to this PDF file. Needs Windows, with Microsoft Edge or Google Chrome. |
| `-Redact` | Writes a redacted report, to share: see [Your data](#your-data). |
| `-Force` | Replaces the files if they exist. |
| `-NoVersionCheck` | Does not ask the PowerShell Gallery for a newer version of the module. |

### Get-IntuneDiagnosticSummary

| Switch&nbsp; | What it does |
|---|---|
| `-Path` | **Required.** The ZIP, or the folder it was extracted to. |

### Modes

`-Mode` takes one name or several, separated by commas, and Tab completes them. A limited report leaves out the pages it
does not need, and says so.

| Mode | What it follows on Windows | What it follows on a Mac |
|---|---|---|
| `All` | Everything below. This is the default. | Everything below. This is the default. |
| `Applications` | Win32, Microsoft Store and line-of-business (MSI) apps | The apps the Intune agent installs (DMG and PKG) |
| `Scripts` | Platform scripts and remediations | Shell scripts |
| `Policies` | Policy settings and compliance readings | Settings in the installed profiles, compliance, FileVault and the protection of macOS |
| `Updates` | Windows Update and Store app updates | Updates of macOS and of Microsoft apps |
| `Agent` | The Intune Management Extension: its check-in, Win32 apps, scripts and remediations | The Intune agent: its check-in, apps and shell scripts |
| `Enrollment` | Enrollment and MDM sync | Enrollment and setup, and the check-ins with the MDM server |
| `Setup` | Enrollment, the Enrollment Status Page and device preparation, with the apps and scripts of the setup | Enrollment and setup, with the apps and shell scripts |

`IME` is another name for `Agent`, and `Autopilot` for `Setup`. Both work for a Mac too; its report then says `Agent` or
`Setup`.

## Examples

Run the first two in PowerShell as administrator, on Windows.

```powershell
# At the device: every item of Intune's Collect diagnostics, the slow ones too
# (can take half an hour: the two DISM lists took about ten minutes each on a test computer)
New-IntuneDiagnosticPackage -IncludeDism -IncludeMsInfo -IncludeEnergyReport -IncludePing

# At the device: without the Autopilot files and the TPM details, so nothing is asked
New-IntuneDiagnosticPackage -SkipAutopilot

# At the device: report on apps and updates only
New-IntuneDiagnosticPackage -Mode Applications, Updates

# At the device: keep the package as a ZIP too
New-IntuneDiagnosticPackage -Zip -OutputPath D:\Cases

# At the device: an Autopilot problem
New-IntuneDiagnosticPackage -Mode Autopilot, Enrollment

# At a Mac: also a day of Apple's own log, and the name of the administrator account Intune creates
New-IntuneDiagnosticPackage -AppleLogHours 24 -MacLapsAccount '{{serialNumber}}-admin'

# A package from Intune, in the current folder: HTML report and PDF
Invoke-IntuneTroubleshooter -Path .\DeviceLogs.zip -ReportPath .\report.html -PdfPath .\report.pdf

# Work with the result in PowerShell
$result = Invoke-IntuneTroubleshooter -Path .\DeviceLogs.zip
$result.Findings | Format-Table
$result.Applications | Where-Object Outcome -ne 'Installed'

# Save the result, and write the report from it later
Invoke-IntuneTroubleshooter -Path .\DeviceLogs.zip -JsonPath .\analysis.json
Export-IntuneTroubleshooterReport -JsonPath .\analysis.json -Path .\report.html

# What did Intune ask for, and not get?
(Get-IntuneDiagnosticSummary -Path .\DeviceLogs.zip).Artifacts | Where-Object Status -eq 'NotCollected'
```

## What is in the report

The report is one HTML file. It loads nothing from the internet, so it also opens offline.

| Page | What it shows |
|---|---|
| Overview | The device, the health of each area, a timeline of the problems, and where the main issue stopped the process |
| Findings | Every problem, with its evidence, likely causes and next steps |
| Timeline | What happened on the device, in order |
| Apps and scripts | Each deployment, its outcome and the step it reached |
| Settings | The settings applied from Intune, and the ones that failed |
| Identity | How the device is joined and enrolled, its certificates, and who is a local administrator. On a Mac also its setup and Platform SSO |
| Security | BitLocker, or on a Mac FileVault and the protection of macOS |
| Updates | Windows and Store app updates, or updates of macOS and of Microsoft apps |
| Network | Adapters, and the result of the endpoint test |
| Delivery Optimization | Its configuration, and where downloads came from. Windows only |
| Coverage and limits | What was read, and what could not be |
| Useful links | Microsoft's documentation, and tools for the next step |

## Your data

Nothing from the device or the package is uploaded. Nothing inside a package is ever run. These are the only times the module
uses the network:

| When | What is sent | How to turn it off&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; |
|---|---|---|
| A report is written | One request to the PowerShell Gallery for the newest version, with the module name only | `-NoVersionCheck` |
| You collect on a device | A test of the Microsoft endpoints that Intune and Autopilot need, and on a Mac Apple's too, without device or user data | `-SkipEndpointTest` |
| You collect on Windows | Two Windows tools that Intune also runs use the network themselves: `dsregcmd /status` contacts Microsoft Entra ID, and `MdmDiagnosticsTool` looks up the name of the MDM server | Cannot be turned off |
| A PDF is printed | Nothing from the report. Microsoft Edge may try background traffic of its own. | Do not ask for a PDF |

> [!WARNING]
> Without `-Redact`, reports and saved results hold device names, user names, IDs and log lines, and with Autopilot files
> also the hardware hash. Packages are never redacted: one you keep holds the hardware hash and the TPM's public key too,
> unless the Autopilot files were left out. Share them only with people who may see that, and never attach
> them to a public issue.

### Sharing a report: `-Redact`

```powershell
Invoke-IntuneTroubleshooter -Path C:\Diagnostics\DeviceLogs.zip -ReportPath C:\Diagnostics\to-share.html -Redact
```

The report, the PDF and the JSON file then hold tokens such as `DEVICE-0001` and `user0001` in place of what names a person, a
device or your organisation. One value has the same token everywhere, so the report can still be followed.

| | |
|---|---|
| Replaced | User names, display names and mail addresses, device names, serial numbers, SIDs, the IDs of the tenant, the device and accounts, IP and MAC addresses, Wi-Fi names, your organisation's name in the fields and settings that hold it, its domains and servers, its support contacts and sign-in messages, user names in paths, the names of files a policy or the antivirus blocked, passwords, keys and tokens |
| Taken out | The Autopilot hardware hash and the Windows product ID |
| **Still shown** | The names and Intune IDs of apps, scripts, policies and profiles, product names, the names of firewall rules, and the values of other settings. They can hold the name of your organisation or of a person. |

If a value that should be gone is still found after redacting, no file is written. But redaction works with known places and
known forms, so something in free text can be missed. **Read the file before you share it.**

## Feedback

Tell us what works and what does not in [Issues](https://github.com/maurice-daly/IntuneTroubleshooter/issues). Please include:

- the module version (`Get-InstalledModule IntuneTroubleshooter`) and the PowerShell version (`$PSVersionTable.PSVersion`);
- the command you ran;
- the error message, or what you expected to see, with names and IDs removed.

## Licence

Free to use under [PolyForm Shield 1.0.0](LICENSE), except to provide a product that competes with it.

Intune Troubleshooter is an independent community project. It is not affiliated with, endorsed by or supported by Microsoft.
