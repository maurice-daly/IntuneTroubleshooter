function Get-ITEncryptableVolume {
    <#
    .SYNOPSIS
        The drives BitLocker can encrypt (Win32_EncryptableVolume), read in-process through CIM with a time limit. Kept apart
        so tests replace it: tests never query the real system.
    .DESCRIPTION
        A read-only query. Windows allows it to an administrator in an elevated session only; else it throws, for the caller
        to record.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([ValidateRange(1, 600)][int] $TimeoutSeconds = 30)
    , [object[]]@(Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -OperationTimeoutSec $TimeoutSeconds -ErrorAction Stop)
}

function Invoke-ITEncryptableVolumeMethod {
    <#
    .SYNOPSIS
        Calls one of the methods of Win32_EncryptableVolume that only read (the names below, and no other). Kept apart so
        tests replace it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Volume,
        [Parameter(Mandatory)][ValidateSet('GetConversionStatus', 'GetProtectionStatus', 'GetEncryptionMethod', 'GetKeyProtectors')][string] $Name,
        [hashtable] $Arguments = @{},
        [ValidateRange(1, 600)][int] $TimeoutSeconds = 30
    )
    $call = @{ InputObject = $Volume; MethodName = $Name; OperationTimeoutSec = $TimeoutSeconds; ErrorAction = 'Stop' }
    if ($Arguments.Count) { $call.Arguments = $Arguments }
    Invoke-CimMethod @call
}

function Get-ITLocalBitLocker {
    <#
    .SYNOPSIS
        Reads how BitLocker protects each drive now, for IntuneTroubleshooter-LocalCollection/bitlocker.json.
    .DESCRIPTION
        For each drive with a letter: its type, whether it is encrypted and protected, how much of it, the encryption method,
        and how many key protectors of each type it has. The values are Windows' own numbers; what they mean is in
        Data/Facts/BitLocker.json. Read only, in-process, no program is started and nothing is sent.

        Never a recovery password, a key protector ID or a volume ID (ADR-0013): Windows gives the IDs of the protectors of
        one type, and only their number is kept.

        Also what turns the policy into encryption, which needs no elevated session to be recorded:
        - policy: the names of the values under HKLM\SOFTWARE\Policies\Microsoft\FVE, where Windows keeps the BitLocker policy it
          works with. Only the names: a value can hold an organization's own text.
        - tasks: the tasks in \Microsoft\Windows\BitLocker\, each with its state, when it last ran and the result. 'BitLocker MDM
          policy Refresh' copies the policy from Intune to that key, as Microsoft describes.

        References:
        https://learn.microsoft.com/troubleshoot/mem/intune/device-protection/troubleshoot-bitlocker-policies

        A value that cannot be read is null, with the reason in the drive's errors, and the others are still read. After
        -Seconds the drives not read by then are recorded as such. Without an elevated session no drive can be read, and
        the record says why.
    .OUTPUTS
        An object with Document (the ordered dictionary to write as bitlocker.json), Errors (one object with part and message
        per failure) and Summary (one line for collection.json).
    #>
    [CmdletBinding()]
    param([ValidateRange(1, 600)][int] $Seconds = 60, [ValidateRange(1, 600)][int] $TimeoutSeconds = 30)
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $limit = [timespan]::FromSeconds($Seconds)
    $culture = [cultureinfo]::InvariantCulture
    $captured = [datetime]::UtcNow
    $errors = New-Object 'System.Collections.Generic.List[object]'
    $volumes = [ordered]@{ error = $null; durationMs = [long]0; withoutLetter = 0; items = @() }
    # A number of WMI as it is, but the 'unknown' of an unsigned value (4294967295) as -1, as Microsoft documents it.
    $number = { param($Value) if ($null -ne $Value) { $whole = [long]$Value; if ($whole -eq 4294967295L) { $whole = [long]-1 }; $whole } }
    try {
        # Assigned first: the function returns its array as one object.
        $found = Get-ITEncryptableVolume -TimeoutSeconds $TimeoutSeconds
        $rows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($volume in $found) {
            if ($null -eq $volume) { continue }
            $letter = [string](Get-ITPropertyValue $volume 'DriveLetter')
            if ($letter -notmatch '^[A-Za-z]:$') { $volumes.withoutLetter++; continue }
            $row = [ordered]@{ drive = $letter.ToUpperInvariant(); type = $null; conversion = $null; percentage = $null; flags = $null; protection = $null; method = $null; protectors = $null; errors = @() }
            $failures = New-Object 'System.Collections.Generic.List[string]'
            $call = {
                param([string] $Name, [hashtable] $Arguments = @{}, [long[]] $Allowed = @())
                if ($watch.Elapsed -ge $limit) { throw "Not read within $($limit.TotalSeconds) seconds." }
                $answer = Invoke-ITEncryptableVolumeMethod -Volume $volume -Name $Name -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds
                $code = Get-ITPropertyValue $answer 'ReturnValue'
                if ($null -ne $code -and [long]$code -ne 0 -and $Allowed -notcontains [long]$code) { throw ('Windows returned 0x{0:x8}.' -f ([long]$code -band 0xFFFFFFFFL)) }
                $answer
            }
            $read = {
                param([string] $Name, [scriptblock] $Block)
                try { . $Block } catch { $failures.Add("$($Name): $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)") }
            }
            . $read 'VolumeType' { $row.type = & $number (Get-ITPropertyValue $volume 'VolumeType') }
            . $read 'GetConversionStatus' {
                $answer = & $call 'GetConversionStatus'
                $row.conversion = & $number (Get-ITPropertyValue $answer 'ConversionStatus')
                $row.percentage = & $number (Get-ITPropertyValue $answer 'EncryptionPercentage')
                $row.flags = & $number (Get-ITPropertyValue $answer 'EncryptionFlags')
            }
            . $read 'GetProtectionStatus' { $answer = & $call 'GetProtectionStatus'; $row.protection = & $number (Get-ITPropertyValue $answer 'ProtectionStatus') }
            . $read 'GetEncryptionMethod' { $answer = & $call 'GetEncryptionMethod'; $row.method = & $number (Get-ITPropertyValue $answer 'EncryptionMethod') }
            . $read 'GetKeyProtectors' {
                $counts = [ordered]@{}
                foreach ($type in 1..10) {
                    # 0x80310008: BitLocker is not enabled on the drive, so it has no protector.
                    $answer = & $call 'GetKeyProtectors' @{ KeyProtectorType = [uint32]$type } @(0x80310008L)
                    $ids = Get-ITPropertyValue $answer 'VolumeKeyProtectorID'
                    $count = @(foreach ($id in $ids) { if ($id) { 1 } }).Count
                    if ($count) { $counts["$type"] = $count }
                }
                $row.protectors = $counts
            }
            $row.errors = [string[]]$failures.ToArray()
            foreach ($failure in $failures) { $errors.Add([pscustomobject]@{ part = $row.drive; message = $failure }) }
            $rows.Add([pscustomobject]$row)
        }
        $volumes.items = @($rows | Sort-Object -Property drive)
    }
    catch {
        $volumes.error = Format-ITFoundValue $_.Exception.GetBaseException().Message 500
        $volumes.items = @()
        $errors.Add([pscustomobject]@{ part = 'volumes'; message = $volumes.error })
    }
    $volumes.durationMs = $watch.ElapsedMilliseconds
    $part = Get-ITLocalRegistryPart -SubKey 'SOFTWARE\Policies\Microsoft\FVE' -Errors $errors
    $policy = [ordered]@{ path = $part.path; present = $part.present; error = $part.error; names = [string[]]@(foreach ($value in $part.values) { if ($value.name) { [string]$value.name } }); truncated = $part.truncated }
    $tasks = Get-ITLocalTaskPart -TaskPath '\Microsoft\Windows\BitLocker\' -Errors $errors
    $document = [ordered]@{
        schemaVersion = 1
        capturedUtc   = $captured.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $culture)
        trigger       = 'Local'
        durationMs    = $watch.ElapsedMilliseconds
        volumes       = $volumes
        policy        = $policy
        tasks         = $tasks
    }
    $count = @($volumes.items).Count
    $summary = $(if ($null -ne $volumes.error) { 'The drives could not be read.' } else { [string]::Format($culture, '{0} drive{1} read in {2:N1} s.', $count, $(if ($count -ne 1) { 's' }), $watch.Elapsed.TotalSeconds) })
    if ($errors.Count) { $summary += ' Not read: ' + (@($errors | ForEach-Object { "$($_.part) ($($_.message))" }) -join '; ') + '.' }
    [pscustomobject]@{ Document = $document; Errors = $errors.ToArray(); Summary = $summary }
}
