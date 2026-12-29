function Get-ITMacAppleRecord {
    <#
    .SYNOPSIS
        What macOS holds about Apple's enrollment record for this Mac, from "profiles show -type enrollment -cached".
    .DESCRIPTION
        Not the same question as how the Mac was enrolled ("profiles status -type enrollment", Get-ITMacManagementFact):
        that is about the enrollment on the Mac, this is about the settings Apple's service gives a Mac that belongs to an
        organization. The two can differ, as when a Mac is released in Apple Business after it enrolled.

        With -cached the command answers from the Mac's own cache, so an answer can be out of date. Its messages were read
        in the command of macOS 27.2 on 28 December 2026, and Apple documents none of them:
        - "Client is not DEP enabled": NoRecord;
        - "We can't determine if this machine is DEP enabled": CannotTell;
        - "There is no Device Enrollment configuration information in the cache", or (null) under the heading: NotCached;
        - the settings themselves: Found. How they look was not seen on a Mac, so only their names are used.
        The command writes a message to its error output and ends with exit code 1, so the collector saves no file and
        keeps the message as the reason of the item. That is why the reason is read too.

        NotedUtc is the date of the file .cloudConfigNoActivationRecord (commands/enrollment-markers.txt, collector 0.1.9),
        given only with NoRecord. macOS makes the file, and its programs call it a "hint flag file"; what writes it, and
        when, is not documented.
    .OUTPUTS
        An object with State (Found, NoRecord, CannotTell, NotCached, Unrecognised or NoEvidence), Text, Detail, Answer
        (the command's own words), NotedUtc, Unexpected (set by the caller) and Source.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $request = 'profiles show -type enrollment -cached'
    $read = Read-ITMacText -Session $Session -Path 'commands/enrollment-settings.txt' -Request $request
    $out = [pscustomobject]@{ State = 'NoEvidence'; Text = 'No evidence'; Detail = $null; Answer = $null; NotedUtc = $null; Unexpected = $false; Source = "$($read.Path) ($request)" }
    if ($read.Error) {
        Add-ITFactProblem -List $Problems -Area 'Identity' -Source $read.Path -Message $read.Error
        $out.Detail = [string]$read.Error
        return $out
    }
    $said = "$($read.Text)`n$($read.Reason)"
    if ($said -match '(?i)Client is not DEP enabled') {
        $out.State = 'NoRecord'; $out.Text = 'No record'; $out.Answer = $Matches[0]
        $out.Detail = "macOS answered '$($out.Answer)' from its own cache, so the answer can be out of date."
    }
    elseif ($said -match '(?i)determine if this machine is DEP enabled') {
        $out.State = 'CannotTell'; $out.Text = 'macOS could not tell'; $out.Answer = "We can't $($Matches[0])"
        $out.Detail = 'macOS could not find out whether Apple has an enrollment record for this Mac.'
    }
    elseif ($said -match '(?i)There is no Device Enrollment configuration information in the cache') {
        $out.State = 'NotCached'; $out.Text = 'Not in the cache'; $out.Answer = $Matches[0]
        $out.Detail = 'The Mac keeps no copy of the enrollment settings from Apple, which does not say whether Apple has a record.'
    }
    elseif ($read.Found -and $read.Text -match '(?im)^\s*"?(ConfigurationURL|ConfigurationWebURL|OrganizationName|IsMandatory|IsSupervised|IsMDMUnremovable|AwaitDeviceConfigured|SkipSetup)"?\s*[=:]') {
        $out.State = 'Found'; $out.Text = 'On record'
        $out.Detail = 'The Mac has a copy of its enrollment settings from Apple. The copy can be older than the collection.'
    }
    elseif ($read.Found -and $read.Text -match '(?im)^[^\r\n]*\(null\)\s*$') {
        $out.State = 'NotCached'; $out.Text = 'Not in the cache'; $out.Answer = '(null)'
        $out.Detail = 'The command shows no enrollment settings from Apple, which does not say whether Apple has a record.'
    }
    elseif ($read.Found) {
        $line = @("$($read.Text)`n$($read.Reason)" -split '\r?\n' | Where-Object { $_.Trim() }) | Select-Object -First 1
        $out.State = 'Unrecognised'; $out.Text = 'Unrecognised'; $out.Answer = Format-ITFoundValue ([string]$line).Trim() 160
        $out.Detail = "The command answered in a form this module does not read: '$($out.Answer)'"
        Add-ITFactProblem -List $Problems -Area 'Identity' -Source $read.Path -Kind Unrecognised -Message "The answer of $request is not in a form this module reads: '$($out.Answer)'"
    }
    else { $out.Detail = [string]$read.Reason }
    if ($out.State -ne 'NoRecord') { return $out }

    $markers = Read-ITMacText -Session $Session -Path 'commands/enrollment-markers.txt' -Request 'Enrollment markers of macOS'
    if ($markers.Error) { Add-ITFactProblem -List $Problems -Area 'Identity' -Source $markers.Path -Message $markers.Error }
    elseif ($markers.Found -and $markers.Text -match '(?m)^(?<v>[^\t\r\n]*)\t\.cloudConfigNoActivationRecord[ \t]*\r?$') {
        $value = [string]$Matches['v']
        $parsed = [datetime]::MinValue
        $toUtc = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
        if ([datetime]::TryParseExact($value.Trim(), 'yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture, $toUtc, [ref] $parsed)) { $out.NotedUtc = $parsed }
        else { Add-ITFactProblem -List $Problems -Area 'Identity' -Source $markers.Path -Kind Unrecognised -Message "The date of .cloudConfigNoActivationRecord is not a time this module reads: '$(Format-ITFoundValue $value 80)'" }
    }
    $out
}
