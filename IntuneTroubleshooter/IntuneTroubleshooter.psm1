Set-StrictMode -Version Latest

$script:ModuleRoot = $PSScriptRoot
$script:ArtifactCatalog = $null
$script:SourceCatalog = $null
# The analysis engine's compiled knowledge (Data/IssueFlows.json and Data/AnalysisRules.json), read on first use.
$script:ITAnalysisKnowledge = $null
# What a redacted report must not hold and the tokens put in its place (Data/Privacy.json), read on first use.
$script:ITPrivacyCatalog = $null
# The names of the analysis modes, for tab completion of -Mode (Get-ITAnalysisModeName), read on first use.
$script:ITAnalysisModeNames = $null
# Set while one command of the module runs another as a step of its own: the inner one does not introduce itself.
$script:ITStepOfCommand = $false
# Set by Invoke-IntuneTroubleshooter while it waits for packages from the pipeline, and read by
# New-IntuneDiagnosticPackage in front of it, which then leaves the report to it (Test-ITPipelineAnalysis).
$script:ITPipelineAnalysis = $null
# The folder New-IntuneDiagnosticPackage adds to a package it collects on the device: its record and endpoint test.
$script:ITLocalRecordFolder = 'IntuneTroubleshooter-LocalCollection'
# The schema version of the results this module writes, read from Data/AnalysisRules.json on first use by the report.
$script:ITResultSchemaVersion = $null

# Limits and timings used by ingestion, the PowerShell 7 relaunch and the report. Tests lower some of them.
# ReportFolder: where New-IntuneDiagnosticPackage writes its reports; empty means IntuneTroubleshooter\Reports in the common
# application data folder (C:\ProgramData). ReportTemplatePath: the report page; empty means Data/Report/Report.html. Tests point it at a template of their own.
$script:ITSettings = @{
    MaxArchiveEntries           = 200000
    MaxArchiveBytes             = 32GB
    MaxSessionBytes             = 16GB
    MaxCabinetEntries           = 20000
    MaxCabinetBytes             = 16GB
    MaxLogBufferChars           = 4MB
    HandshakeTimeoutSeconds     = 20
    ParallelThrottleLimit       = [Math]::Max(2, [Math]::Min(8, [Environment]::ProcessorCount))
    TempRoot                    = $null
    VersionCheckTimeoutSeconds  = 5
    ReportBrowserTimeoutSeconds = 120
    ReportTemplatePath          = $null
    ReportFolder                = $null
}

foreach ($folder in 'Private', 'Public') {
    $files = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $folder) -Filter '*.ps1' -Recurse -File
    foreach ($file in $files) { . $file.FullName }
}

Export-ModuleMember -Function 'Export-IntuneTroubleshooterReport', 'Get-IntuneDiagnosticSummary', 'Invoke-IntuneTroubleshooter', 'New-IntuneDiagnosticPackage'
