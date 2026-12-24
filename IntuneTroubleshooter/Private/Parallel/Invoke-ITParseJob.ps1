function Invoke-ITParseJob {
    <#
    .SYNOPSIS
        Runs the parser a parse job names on its local file. Used directly and inside parallel runspaces.
    .DESCRIPTION
        A job is a hashtable with Index, Parser and Arguments (splatted to the parser). Parser errors are returned, not
        thrown, so one bad file never stops the others.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable] $Job)
    $arguments = $Job.Arguments
    try {
        switch ($Job.Parser) {
            'CmTrace' { Read-ITCmTraceLog @arguments }
            'EventLog' { Read-ITEventLogFile @arguments }
            'Registry' { Read-ITRegistryFile @arguments }
            'RegistrySnapshot' { Read-ITRegistrySnapshot @arguments }
            'NetworkSnapshot' { Read-ITNetworkSnapshot @arguments }
            'Connectivity' { Read-ITConnectivityCheck @arguments }
            'DeliveryOptimization' { Read-ITDeliveryOptimization @arguments }
            'Administrators' { Read-ITAdministratorRecord @arguments }
            'BitLockerState' { Read-ITBitLockerRecord @arguments }
            'Json' { Read-ITJsonFile @arguments }
            'Xml' { Read-ITXmlFile @arguments }
            'Text' { Read-ITTextDocument @arguments }
            'Dsregcmd' { Read-ITCommandFile @arguments -Kind 'Dsregcmd' }
            'WinHttpProxy' { Read-ITCommandFile @arguments -Kind 'WinHttpProxy' }
            default { throw "Unknown parser '$($Job.Parser)'." }
        }
    }
    catch {
        $file = $null
        if ($arguments -is [System.Collections.IDictionary]) { $file = $arguments['SourceFile'] }
        [pscustomobject]@{ Path = $file; Malformed = 0; Error = $_.Exception.GetBaseException().Message }
    }
}

function Invoke-ITParallel {
    <#
    .SYNOPSIS
        Runs parse jobs, in parallel on PowerShell 7 and one after another otherwise, and returns results in job order.
    .DESCRIPTION
        On PowerShell 7 with more than one job and -Parallel, jobs run with ForEach-Object -Parallel. Each runspace gets
        the parser functions by definition (their text) and runs in strict mode like the module, so the same code runs
        either way and results are identical; a test checks this. Results come back in the order of the jobs, matched by
        their Index, whatever order they finish in.

        Every job gets a result. A job that fails outside its parser (in its runspace, for example) or returns nothing
        gets one with Error saying so, and the other jobs keep their own results.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable[]] $Jobs,
        [switch] $Parallel,
        [ValidateRange(1, 64)][int] $ThrottleLimit = 4
    )
    if ($Jobs.Count -eq 0) { return , @() }
    $byIndex = @{}
    if (-not $Parallel -or $Jobs.Count -lt 2 -or $PSVersionTable.PSEdition -ne 'Core') {
        foreach ($job in $Jobs) {
            try { $byIndex[$job.Index] = Invoke-ITParseJob -Job $job }
            catch { $byIndex[$job.Index] = [pscustomobject]@{ Path = $null; Malformed = 0; Error = "The parse job failed: $($_.Exception.GetBaseException().Message)" } }
        }
    }
    else {
        $names = 'Invoke-ITParseJob', 'Read-ITCmTraceLog', 'Read-ITEventLogFile', 'Read-ITRegistryFile', 'Read-ITRegistrySnapshot',
        'Read-ITNetworkSnapshot', 'Read-ITConnectivityCheck', 'Read-ITDeliveryOptimization', 'Read-ITAdministratorRecord', 'Read-ITBitLockerRecord', 'Resolve-ITCapturedUtc', 'Format-ITFoundValue',
        'Read-ITJsonFile', 'Read-ITXmlFile', 'Read-ITTextDocument', 'Read-ITCommandFile', 'ConvertFrom-ITDsregcmd',
        'ConvertFrom-ITWinHttpProxy', 'ConvertTo-ITUtcValue', 'Get-ITPropertyValue', 'Get-ITTextEncoding', 'Read-ITTextFile',
        'ConvertFrom-ITXml', 'ConvertFrom-ITJson', 'ConvertFrom-ITJsonNumber', 'ConvertFrom-ITJsonDate', 'Get-ITJsonArray'
        $definitions = @{}
        foreach ($name in $names) { $definitions[$name] = (Get-Item -LiteralPath "function:$name").ScriptBlock.ToString() }

        $completed = $Jobs | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
            $job = $_
            try {
                Set-StrictMode -Version Latest
                $functions = $using:definitions
                foreach ($entry in $functions.GetEnumerator()) {
                    $null = New-Item -Path "function:$($entry.Key)" -Value ([scriptblock]::Create($entry.Value)) -Force
                }
                [pscustomobject]@{ Index = $job.Index; Result = (Invoke-ITParseJob -Job $job) }
            }
            catch {
                [pscustomobject]@{ Index = $job.Index; Result = [pscustomobject]@{ Path = $null; Malformed = 0; Error = "The parse job failed in its runspace: $($_.Exception.GetBaseException().Message)" } }
            }
        }
        foreach ($item in @($completed)) { if ($null -ne $item) { $byIndex[$item.Index] = $item.Result } }
    }
    $results = foreach ($job in $Jobs) {
        $result = $byIndex[$job.Index]
        if ($null -eq $result) { $result = [pscustomobject]@{ Path = $null; Malformed = 0; Error = 'The parse job returned no result.' } }
        , $result
    }
    , @($results)
}
