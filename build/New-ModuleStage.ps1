<#
.SYNOPSIS
    Copies the module to a new folder ready to package, and checks what it needs is there (ADR-0011, ADR-0021).
.DESCRIPTION
    The module's device tests, Collector\Invoke-DeviceTest.ps1, are required: the Autopilot collector downloads the
    published package and runs that file, and New-IntuneDiagnosticPackage uses its functions. The collector itself is not
    in the package: it holds the package's SHA-256 (build/Set-CollectorModulePin.ps1).

    The collector for macOS, Collector\Start-IntuneTroubleshooterMacCollector.sh, is required as well: on a Mac,
    New-IntuneDiagnosticPackage runs it, and could collect nothing without it.

    The report page, Data\Report\Report.html (ADR-0011), is required too: without it, or with a page that does not hold
    each of the writer's two placeholders (__IT_CSP__ in the content security policy, __IT_REPORT_DATA__ in the data
    element) exactly once, no stage is made, because the staged module could not write HTML or PDF reports. All three files are
    checked byte for byte after the copy. Destination must not exist.

    Works in Windows PowerShell 5.1 and PowerShell 7, so the tests can run it on both.
.OUTPUTS
    The path of the staged module folder.
.EXAMPLE
    ./build/New-ModuleStage.ps1 -Destination $env:TEMP\stage\IntuneTroubleshooter
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string] $Destination)

$ErrorActionPreference = 'Stop'
$repository = Split-Path -Path $PSScriptRoot -Parent
$module = Join-Path $repository 'IntuneTroubleshooter'
$tests = Join-Path $module 'Collector\Invoke-DeviceTest.ps1'
if (Test-Path -LiteralPath $Destination) { throw "'$Destination' already exists." }
if (-not (Test-Path -LiteralPath $tests -PathType Leaf)) { throw "The device tests '$tests' were not found; the collector could run nothing from this package." }
$macCollector = Join-Path $module 'Collector\Start-IntuneTroubleshooterMacCollector.sh'
if (-not (Test-Path -LiteralPath $macCollector -PathType Leaf)) { throw "The collector for macOS '$macCollector' was not found; New-IntuneDiagnosticPackage could collect nothing on a Mac from this package." }
$report = Join-Path $module 'Data\Report\Report.html'
if (-not (Test-Path -LiteralPath $report -PathType Leaf)) { throw "The report page '$report' was not found; the staged module could not write HTML or PDF reports." }
# The same placeholder checks Write-ITReportHtml makes, so a damaged page fails here rather than on a user's computer.
$page = [IO.File]::ReadAllText($report, [Text.Encoding]::UTF8)
foreach ($token in '__IT_CSP__', '__IT_REPORT_DATA__') {
    $count = ([regex]::Matches($page, [regex]::Escape($token))).Count
    if ($count -ne 1) { throw "The report page '$report' holds $token $count times; it must hold it exactly once." }
}
if ($page.IndexOf('content="__IT_CSP__"', [StringComparison]::Ordinal) -lt 0) { throw "The report page '$report' has __IT_CSP__ outside its content security policy element." }
if ($page.IndexOf('<script type="application/json" id="it-report">__IT_REPORT_DATA__</script>', [StringComparison]::Ordinal) -lt 0) { throw "The report page '$report' has __IT_REPORT_DATA__ outside its data element." }

Copy-Item -LiteralPath $module -Destination $Destination -Recurse
foreach ($name in 'Collector\Invoke-DeviceTest.ps1', 'Collector\Start-IntuneTroubleshooterMacCollector.sh', 'Data\Report\Report.html') {
    $copy = Join-Path $Destination $name
    if (-not (Test-Path -LiteralPath $copy -PathType Leaf) -or (Get-FileHash -LiteralPath (Join-Path $module $name) -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash) {
        throw "The staged $name differs from the module's."
    }
}
$Destination
