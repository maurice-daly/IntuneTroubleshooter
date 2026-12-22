# Functions the module puts in place of the test script's own, in that script's scope: the proxy text comes from netsh run
# by Invoke-ITLocalProcess (full path, fixed arguments, private environment), and the user agent names the module. When the
# module could not run netsh, the proxy object has an Error, which is thrown here as the script's own netsh call would
# throw, so its Get-ITProxySetting records it and tests the endpoints directly.
$script:ITDeviceTestOverride = {
    function Get-ITWinHttpProxyText {
        if ($script:ITLocalProxy.Error) { throw [string]$script:ITLocalProxy.Error }
        [pscustomobject]@{ Text = [string]$script:ITLocalProxy.Text; ExitCode = $script:ITLocalProxy.ExitCode }
    }
    function Get-ITUserAgent { "IntuneTroubleshooter/$($script:ITLocalVersion)" }
}

function Import-ITDeviceTest {
    <#
    .SYNOPSIS
        Loads the device tests (Collector\Invoke-DeviceTest.ps1) into a scope of their own, apart from the module's functions.
    .DESCRIPTION
        The Autopilot collector runs that script on its own; the module uses its functions, so the endpoint list, the
        probes and the Delivery Optimization reader are written once (ADR-0020, ADR-0021). They have the same 'IT' names as
        many of the module's own, so they are never loaded into the module: they live in a dynamic module that exports
        nothing. Dot-sourcing the script runs no test.
    .OUTPUTS
        The dynamic module (PSModuleInfo), with the script's path and version as notes (TestPath, TestVersion).
    #>
    [CmdletBinding()]
    param([string] $Path = (Join-Path (Join-Path $script:ModuleRoot 'Collector') 'Invoke-DeviceTest.ps1'))
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "The module's device tests were not found: '$Path'." }
    $module = New-Module -Name 'IntuneTroubleshooter.DeviceTest' -ArgumentList $Path, $script:ITDeviceTestOverride.ToString() -ScriptBlock {
        param($Path, $Override)
        Set-StrictMode -Off   # as it runs on its own
        . $Path
        $script:ITLocalProxy = [pscustomobject]@{ Text = ''; ExitCode = 1 }
        $script:ITLocalVersion = ''
        . ([scriptblock]::Create($Override))
        Export-ModuleMember -Function @() -Variable @() -Alias @()
    }
    Add-Member -InputObject $module -NotePropertyName TestPath -NotePropertyValue $Path
    Add-Member -InputObject $module -NotePropertyName TestVersion -NotePropertyValue (& $module { $script:ITVersion })
    $module
}

function Invoke-ITLocalEndpointTest {
    <#
    .SYNOPSIS
        Runs the endpoint test in this session and returns the document of the connectivity contract.
    .DESCRIPTION
        The document is the one the collector's run writes (Get-ITConnectivityDocument), with trigger 'Local' and one more
        field, ranAs, which says which kind of account ran it: the module runs as the signed-in account, not as SYSTEM as
        the collector does. Readers ignore fields they do not know. Faults lists what could not be read on the way.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Module,
        [Parameter(Mandatory)] $Proxy,
        [Parameter(Mandatory)][string] $ModuleVersion,
        [Parameter(Mandatory)][datetime] $Now,
        [Parameter(Mandatory)] $Account
    )
    & $Module {
        param($Proxy, $Version, $Now, $Account)
        $script:ITLocalProxy = $Proxy
        $script:ITLocalVersion = $Version
        $script:ITFaultLog.Clear()
        $document = Get-ITConnectivityDocument -Now $Now -Trigger 'Local'
        $document.ranAs = [ordered]@{ account = $Account.Account; elevated = [bool]$Account.Elevated; collectorVersion = $script:ITVersion }
        [pscustomobject]@{ Document = $document; Faults = @($script:ITFaultLog) }
    } $Proxy $ModuleVersion $Now $Account
}
