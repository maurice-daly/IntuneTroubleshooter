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
report that you can search, filter and print.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/report-overview-dark.png">
  <img src="assets/report-overview-light.png" alt="The Overview page of a sample report: the device details, rings that show the health of apps, settings, updates and network, a timeline of the problems, and a map of an app deployment that failed at step 8, Return code.">
</picture>

*The Overview page of a sample report. The device, the person and the apps are made up.*

## What it does

- **Finds the step that failed.** It follows each app, script, remediation, policy setting, update, enrollment and Autopilot
  setup through its steps, and marks where it stopped.
- **Shows the evidence.** Every finding has a severity, a confidence, the log entries behind it, likely causes, and next
  steps with links to Microsoft's documentation.
- **Says what it cannot tell.** A step the logs do not cover is shown as "No evidence", not guessed.
- **Keeps your data with you.** It uploads nothing and uses no AI. See [Your data](#your-data).

## Install

You need Windows, with PowerShell 7 or Windows PowerShell 5.1.

```powershell
Install-Module IntuneTroubleshooter -Scope CurrentUser
```

If you're asked to install the NuGet provider or to trust the PowerShell Gallery, answer **Y**. PowerShell 7 is also used
for the analysis when it is installed, whichever PowerShell you start from.

<details>
<summary><b>Windows PowerShell 5.1: allow scripts once</b></summary>

Windows 10 and 11 block scripts in Windows PowerShell until you allow them for your account:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

If Group Policy sets the policy, ask whoever manages it rather than working around it.

</details>

## Quick start

### You are at the device

Getting started takes three commands. Open PowerShell as administrator and run:

```powershell
Install-Module IntuneTroubleshooter -Scope CurrentUser
Import-Module IntuneTroubleshooter
New-IntuneDiagnosticPackage
```

`New-IntuneDiagnosticPackage` collects the same items as Intune's *Collect diagnostics*, analyses them and opens the
report. The report is saved in `C:\ProgramData\IntuneTroubleshooter\Reports`. Without administrator rights it collects
what it can and lists what it skipped.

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

A full analysis took 12 to 41 seconds in our tests, with packages of 10 to 55 MB. Collecting on the device adds 8 to 30
seconds. Each command shows its own estimate before it starts.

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

Every switch is optional.

**The report**

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-Mode` | Reports on one or more areas only. Everything is still collected. See [Modes](#modes). |
| `-NoOpen` | Does not open the report when it is finished. |
| `-NoReport` | Collects only: no analysis and no report. Add `-Zip` or `-KeepFolder` to keep what was collected. |

**Keeping the package** (by default it is deleted after the analysis)

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-Zip` | Keeps the package as a ZIP. |
| `-KeepFolder` | Keeps the package as a folder. |
| `-OutputPath` | Where to keep it: an existing local folder. On its own it keeps a ZIP there. Default: `%LOCALAPPDATA%\IntuneTroubleshooter\Packages`. |

**Collecting more** (off by default)

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it adds | Time or effect |
|---|---|---|
| `-IncludeAutopilot` | Intune's Autopilot files, for Autopilot and enrollment problems | About a minute. **Changes the device**, so it asks first. Needs administrator rights. |
| `-IncludeTpm` | The TPM details. Only together with `-IncludeAutopilot` | About 8 seconds. Asks first. Needs administrator rights. |
| `-IncludeDism` | The two DISM package lists | Can take many minutes. Needs administrator rights. |
| `-IncludeMsInfo` | The System Information report (`msinfo32`) | Can take more than five minutes. |
| `-IncludeEnergyReport` | The energy report (`powercfg /energy`) | About two minutes. Needs administrator rights. |
| `-IncludePing` | 50 pings of the computer itself | About 50 seconds. |

The analysis does not need the last four. They are there to match Intune's own collection.

> [!IMPORTANT]
> `-IncludeAutopilot` runs the same Windows tool as Intune does. It can create a TPM identity key and Autopilot markers in
> UEFI, and Windows then removes its oldest Autopilot trace. The module does not undo this. The command lists the changes and asks
> before it collects anything.

**Network, safety and PowerShell**

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-SkipEndpointTest` | Does not test the Microsoft endpoints that Intune and Autopilot need. |
| `-SkipAppNameRefresh` | Does not restart the Intune Management Extension to get the app names. By default, when its logs no longer hold the app list, an elevated run restarts it and waits up to five minutes for the list, so the report shows app names instead of IDs. The check-in that follows can install or retry a required app, as after a restart of Windows. |
| `-NoVersionCheck` | Does not ask the PowerShell Gallery for a newer version of the module. |
| `-WhatIf` | Shows what would be collected, and runs nothing. |
| `-Force` | Answers yes to the question of `-IncludeAutopilot` and `-IncludeTpm`. Needed where nobody can answer, such as a scheduled task. `-Confirm:$false` does the same. |
| `-NoRelaunch` | Stays in Windows PowerShell 5.1 for the analysis, also when PowerShell 7 is installed. |

### Invoke-IntuneTroubleshooter

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-Path` | **Required.** The ZIP from Intune, the folder it was extracted to, or a package you kept with `New-IntuneDiagnosticPackage`. |
| `-Mode` | Analyses one or more areas only. See [Modes](#modes). |
| `-ReportPath` | Writes the HTML report to this file and opens it. |
| `-PdfPath` | Prints a shorter report to this PDF file. Needs Microsoft Edge or Google Chrome. |
| `-JsonPath` | Saves the result as JSON, to compare runs or write the report later. |
| `-NoOpen` | Does not open the report when it is finished. |
| `-Force` | Replaces the report, PDF and JSON files if they exist. Without it, an existing file is never replaced. |
| `-NoVersionCheck` | Does not ask the PowerShell Gallery for a newer version of the module. |
| `-NoRelaunch` | Stays in Windows PowerShell 5.1, also when PowerShell 7 is installed. |

### Export-IntuneTroubleshooterReport

| Switch&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | What it does |
|---|---|
| `-Path` | **Required.** The HTML file to write. |
| `-JsonPath` | The result to read, saved earlier with `Invoke-IntuneTroubleshooter -JsonPath`. |
| `-InputObject` | The result itself, usually from the pipeline. Use this or `-JsonPath`. |
| `-PdfPath` | Also prints a shorter report to this PDF file. |
| `-Force` | Replaces the files if they exist. |
| `-NoVersionCheck` | Does not ask the PowerShell Gallery for a newer version of the module. |

### Get-IntuneDiagnosticSummary

| Switch&nbsp; | What it does |
|---|---|
| `-Path` | **Required.** The ZIP, or the folder it was extracted to. |

### Modes

`-Mode` takes one name or several, separated by commas, and Tab completes them. A limited report leaves out the pages it
does not need, and says so.

| Mode | What it follows |
|---|---|
| `All` | Everything below. This is the default. |
| `Applications` | Win32, Microsoft Store and line-of-business (MSI) apps |
| `Scripts` | Platform scripts and remediations |
| `Policies` | Policy settings and compliance readings |
| `Updates` | Windows Update and Store app updates |
| `IME` | The Intune Management Extension: its check-in, Win32 apps, scripts and remediations |
| `Enrollment` | Enrollment and MDM sync |
| `Autopilot` | Enrollment, the Enrollment Status Page and device preparation, with the apps and scripts of the setup |

## Examples

Run the first two in PowerShell as administrator.

```powershell
# At the device: every item of Intune's Collect diagnostics, the slow ones too, but not its Autopilot and TPM areas
# (can take half an hour: the two DISM lists took about ten minutes each on a test computer)
New-IntuneDiagnosticPackage -IncludeDism -IncludeMsInfo -IncludeEnergyReport -IncludePing

# The same, with Intune's Autopilot files and the TPM details
# (these change the device, so the command lists the changes and asks first; -Force answers yes)
New-IntuneDiagnosticPackage -IncludeDism -IncludeMsInfo -IncludeEnergyReport -IncludePing -IncludeAutopilot -IncludeTpm

# At the device: report on apps and updates only
New-IntuneDiagnosticPackage -Mode Applications, Updates

# At the device: keep the package as a ZIP too
New-IntuneDiagnosticPackage -Zip -OutputPath D:\Cases

# At the device: an Autopilot problem, with Intune's Autopilot files
New-IntuneDiagnosticPackage -Mode Autopilot, Enrollment -IncludeAutopilot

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
| Updates | Windows and Store app updates |
| Network | Adapters, and the result of the endpoint test |
| Delivery Optimization | Its configuration, and where downloads came from |
| Coverage and limits | What was read, and what could not be |
| Useful links | Microsoft's documentation, and tools for the next step |

## Your data

Nothing from the device or the package is uploaded. Nothing inside a package is ever run. These are the only times the module
uses the network:

| When | What is sent | How to turn it off&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; |
|---|---|---|
| A report is written | One request to the PowerShell Gallery for the newest version, with the module name only | `-NoVersionCheck` |
| You collect on a device | A test of the Microsoft endpoints that Intune and Autopilot need, without device or user data | `-SkipEndpointTest` |
| You collect on a device | Two Windows tools that Intune also runs use the network themselves: `dsregcmd /status` contacts Microsoft Entra ID, and `MdmDiagnosticsTool` looks up the name of the MDM server | Cannot be turned off |
| A PDF is printed | Nothing from the report. Microsoft Edge may try background traffic of its own. | Do not ask for a PDF |

> [!WARNING]
> Reports, saved results and packages are not redacted. They hold device names, user names, IDs and log lines, and with
> Autopilot files also the hardware hash. Share them only with people who may see that, and never attach them to a public
> issue.

## Feedback

Tell us what works and what does not in [Issues](https://github.com/maurice-daly/IntuneTroubleshooter/issues). Please include:

- the module version (`Get-InstalledModule IntuneTroubleshooter`) and the PowerShell version (`$PSVersionTable.PSVersion`);
- the command you ran;
- the error message, or what you expected to see, with names and IDs removed.

## Licence

Free to use under [PolyForm Shield 1.0.0](LICENSE), except to provide a product that competes with it.

Intune Troubleshooter is an independent community project. It is not affiliated with, endorsed by or supported by Microsoft.
