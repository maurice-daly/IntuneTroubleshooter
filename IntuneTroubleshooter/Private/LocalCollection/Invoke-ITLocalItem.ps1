function Get-ITLocalSkipReason {
    <#
    .SYNOPSIS
        Why an item is not collected in this run, with the HRESULT recorded for it, or nothing when it is collected.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Item, [Parameter(Mandatory)] $Run)
    $cancelled = -2147023673   # ERROR_CANCELLED, 0x800704c7
    $skip = Get-ITPropertyValue $Item 'skip'
    if ($skip) { return [pscustomobject]@{ Reason = [string]$skip; HResult = $cancelled } }
    # Before the elevation check: an item left out by default is not one that elevation alone would collect.
    $optIn = Get-ITPropertyValue $Item 'optIn'
    # Assigned first: Get-ITPropertyValue returns an array as one object, which @(...) around the call would nest.
    $included = Get-ITPropertyValue $Run 'OptIn'
    if ($null -ne $optIn -and @($included) -cnotcontains [string]$optIn) {
        # The item's own reason (optInReason, required with optIn by Get-ITLocalItemList): the items are off by default
        # for different reasons, and msinfo32 is replaced (device.json), not unused.
        $why = [string](Get-ITPropertyValue $Item 'optInReason')
        return [pscustomobject]@{ Reason = "Not run: off by default$(if ($why.Trim()) { ", because $($why.Trim())" }); -$optIn runs it."; HResult = $cancelled }
    }
    if ((Get-ITPropertyValue $Item 'needsElevation') -eq $true -and -not $Run.Elevated) {
        return [pscustomobject]@{ Reason = 'Not run: it needs an elevated session (Run as administrator), and this one is not elevated.'; HResult = -2147024156 }   # ERROR_ELEVATION_REQUIRED
    }
    $producer = Get-ITPropertyValue $Item 'producedBy'
    if ($null -ne $producer) {
        $made = $null
        if (-not $Run.Outcomes.TryGetValue([int]$producer, [ref] $made) -or $made.outcome -ne 'Collected') {
            $state = $(if ($made) { $made.outcome } else { 'not run' })
            return [pscustomobject]@{ Reason = "Not copied: item $producer, which writes this file, was not collected ($state)."; HResult = $cancelled }
        }
    }
}

function Test-ITLocalRegistryKey {
    <#
    .SYNOPSIS
        Whether a key exists under HKLM (64-bit view), read in-process. A key this account may not read counts as
        existing, so reg.exe is still run and its own error is recorded.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string] $SubKey)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey($SubKey)
        if ($null -eq $key) { return $false }
        $key.Dispose()
        $true
    }
    catch [System.Security.SecurityException] { $true }
    catch [System.UnauthorizedAccessException] { $true }
    finally { $base.Dispose() }
}

function Get-ITLocalConsoleText {
    <#
    .SYNOPSIS
        The first lines of a command's console output, decoded with the console code page and cut short, for a reason.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Path)
    try {
        if (-not [System.IO.File]::Exists($Path)) { return '' }
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -eq 0) { return '' }
        $encoding = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
        $text = (($encoding.GetString($bytes, 0, [Math]::Min($bytes.Length, 4096)) -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) | Select-Object -First 3) -join ' '
        if ($text.Length -gt 300) { $text = $text.Substring(0, 300) + '...' }
        $text
    }
    catch { "(its output could not be read: $($_.Exception.Message))" }
}

function Move-ITLocalExport {
    <#
    .SYNOPSIS
        Moves a file reg.exe or wevtutil.exe exported to a short name in the work folder to its place in the package.
    .DESCRIPTION
        Only after the program ended with exit code 0 and wrote the file: a failed or stopped export stays in the work
        folder, which is removed with the private folder. A file already at the target is never replaced: the move then
        fails, and the item with it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Moves a file within the run''s private folder; New-IntuneDiagnosticPackage asks ShouldProcess.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Result, [Parameter(Mandatory)][string] $From, [Parameter(Mandatory)][string] $To)
    if ($Result.TimedOut -or $Result.ExitCode -ne 0 -or -not [System.IO.File]::Exists($From)) { return }
    [System.IO.File]::Move($From, $To)
}

function New-ITLocalCabinet {
    <#
    .SYNOPSIS
        Packs files a command wrote into a cabinet with makecab.exe, under the names Intune's cabinet gives them, so the
        package holds the cab Intune's item holds (packCab in Data/LocalCollection.json).
    .DESCRIPTION
        For item 33: MdmDiagnosticsTool -out writes MDMDiagReport.xml and three event logs to a new folder in the run's
        private temporary folder; this packs them into mdmlogs-<stamp>.cab, which is then moved beside that folder,
        where item 74 copies it as it copies Intune's.

        makecab.exe runs from that folder with a directive file in the work folder. The directive file holds only the
        file names (plain names from the module's list, checked by Get-ITLocalItemList) and settings: MSZIP compression,
        no disk or cabinet size limit (so the result is one cabinet, not a set), the cabinet written to the current
        folder, and no setup.inf or setup.rpt (both NUL). No path is written into it, so no folder name can change what
        it means. Its console output goes to the work folder.

        A file marked required must be there as a regular file (not a link) with content, or nothing is packed. Any
        other file that is not there, or is a link or empty, is left out and named in Missing. The cabinet must not
        exist yet. It is checked afterwards with Get-ITCabinetEntry: exactly the files packed, by their names in the
        cabinet, each marked safe. A cabinet that fails a check is removed.
    .OUTPUTS
        An object with Ran (the makecab.exe command line, for the record, or null when it was not started), Problem (a
        sentence, or null when the cabinet was made), Packed (the names in the cabinet) and Missing (the names of
        files left out, with why).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes within the run''s private folder; New-IntuneDiagnosticPackage asks ShouldProcess.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Folder,
        # Objects with name (the file the program writes), as (its name in the cabinet, when it differs) and required.
        [Parameter(Mandatory)][object[]] $Files,
        [Parameter(Mandatory)][string] $Cabinet,
        [Parameter(Mandatory)][int] $Number,
        [Parameter(Mandatory)] $Run
    )
    $result = [pscustomobject]@{ Ran = $null; Problem = $null; Packed = @(); Missing = @() }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $packed = New-Object 'System.Collections.Generic.List[string]'
    $missing = New-Object 'System.Collections.Generic.List[string]'
    foreach ($file in $Files) {
        $name = [string](Get-ITPropertyValue $file 'name')
        $inCab = [string](Get-ITPropertyValue $file 'as')
        if (-not $inCab) { $inCab = $name }
        $info = New-Object System.IO.FileInfo((Join-Path $Folder $name))
        $why = $(if (-not $info.Exists) { 'not written' } elseif ($info.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { 'a link (reparse point), which is not read' } elseif ($info.Length -eq 0) { 'empty' })
        if ($why) {
            if ((Get-ITPropertyValue $file 'required') -eq $true) {
                $result.Problem = $(if (-not $info.Exists) { "The program wrote no $name." } else { "The $name the program wrote is $why." })
                return $result
            }
            $missing.Add("$name ($why)")
            continue
        }
        $lines.Add($(if ($inCab -ceq $name) { "`"$name`"" } else { "`"$name`" `"$inCab`"" }))
        $packed.Add($inCab)
    }
    $result.Missing = $missing.ToArray()
    if ($packed.Count -eq 0) { $result.Problem = 'The program wrote none of the files to pack.'; return $result }
    if ([System.IO.File]::Exists($Cabinet) -or [System.IO.Directory]::Exists($Cabinet)) { $result.Problem = "Nothing was packed: '$Cabinet' already exists, and is never replaced."; return $result }
    $leaf = [System.IO.Path]::GetFileName($Cabinet)
    $made = Join-Path $Folder $leaf
    $directive = Join-Path $Run.WorkPath "item-$Number.ddf"
    $console = Join-Path $Run.WorkPath "item-$Number-makecab.txt"
    $settings = @(
        '.OPTION EXPLICIT', ".Set CabinetNameTemplate=$leaf", '.Set DiskDirectoryTemplate=.', '.Set Cabinet=on', '.Set Compress=on',
        '.Set CompressionType=MSZIP', '.Set MaxDiskSize=0', '.Set MaxCabinetSize=0', '.Set CabinetFileCountThreshold=0',
        '.Set FolderFileCountThreshold=0', '.Set FolderSizeThreshold=0', '.Set UniqueFiles=on', '.Set InfFileName=NUL', '.Set RptFileName=NUL'
    )
    $timeout = 300
    $started = $false
    try {
        if ([System.IO.File]::Exists($made)) { throw "'$made' already exists" }
        $stream = New-Object System.IO.FileStream($directive, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
        try {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes((@($settings) + $lines.ToArray() -join "`r`n") + "`r`n")
            $stream.Write($bytes, 0, $bytes.Length)
        }
        finally { $stream.Dispose() }
        $display = "%windir%\System32\makecab.exe /F `"<work folder>\item-$Number.ddf`" (packs $($packed -join ', ') into $leaf)"
        $started = $true
        $process = Invoke-ITLocalProcess -RelativePath 'System32\makecab.exe' -ArgumentList @('/F', $directive) -OutputPath $console -WorkingDirectory $Folder -TempPath $Run.TempPath -TimeoutSeconds $timeout -DisplayText $display
        $result.Ran = $process.Ran
        if ($process.TimedOut) { throw "makecab.exe was stopped after its time limit of $timeout seconds$(if ($process.Problems) { "; $($process.Problems)" })" }
        if ($process.ExitCode -ne 0) {
            $text = "$(Get-ITLocalConsoleText -Path $console)".TrimEnd('.')
            throw "makecab.exe ended with exit code $($process.ExitCode)$(if ($text) { ": $text" })"
        }
        if (-not [System.IO.File]::Exists($made)) { throw 'makecab.exe ended without writing the cab' }
        $entries = @(Get-ITCabinetEntry -Path $made -MaxEntries ($packed.Count + 10))
        $names = [string[]]@($entries | ForEach-Object { [string]$_.Name })
        $unsafe = @($entries | Where-Object { -not $_.Safe }).Count
        if ($entries.Count -ne $packed.Count -or $unsafe -or @(Compare-Object -ReferenceObject $packed.ToArray() -DifferenceObject $names -CaseSensitive).Count) {
            throw "the cab makecab.exe wrote does not hold exactly the files packed (it holds $($names -join ', '))"
        }
        [System.IO.File]::Move($made, $Cabinet)
        $result.Packed = $packed.ToArray()
    }
    catch {
        $result.Problem = "The files could not be packed into the cab: $($_.Exception.GetBaseException().Message.TrimEnd('.'))."
        # Only what makecab.exe may have written: a file that was there before it started is not this run's to remove.
        if ($started) {
            try { if ([System.IO.File]::Exists($made)) { [System.IO.File]::Delete($made) } }
            catch { $result.Problem += " The cab written at '$made' could not be removed: $($_.Exception.GetBaseException().Message)" }
        }
    }
    $result
}

function Test-ITLocalCabinet {
    <#
    .SYNOPSIS
        Checks the cab a program wrote itself (the cab of an item's optInRun): that it is there, is a cabinet the module
        can list, and holds the files required.
    .DESCRIPTION
        For item 33 with -IncludeAutopilot: MdmDiagnosticsTool writes the cab with -cab, so the module did not choose
        its files. The cab must be a regular file (not a link) with content, Get-ITCabinetEntry must list it, and every
        name in Require must be in it (ignoring case, as Windows file names do). Any of those failing is the Problem, and
        the item is Failed. Entries whose names the module does not extract (a folder part, a name that is not safe, or
        a name twice) are not a problem: they are named in Unread, cut to ten, because the reader leaves them out.
    .OUTPUTS
        An object with Problem (a sentence, or null when the cab passes), Names (the names in the cab), Bytes (its size)
        and Unread (names the reader does not extract).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path, [AllowEmptyCollection()][string[]] $Require = @())
    $result = [pscustomobject]@{ Problem = $null; Names = @(); Bytes = [long]0; Unread = @() }
    $leaf = [System.IO.Path]::GetFileName($Path)
    $info = New-Object System.IO.FileInfo($Path)
    if (-not $info.Exists) { $result.Problem = "The program wrote no $leaf."; return $result }
    if ($info.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { $result.Problem = "The $leaf the program wrote is a link (reparse point), which is not read."; return $result }
    if ($info.Length -eq 0) { $result.Problem = "The $leaf the program wrote is empty."; return $result }
    $result.Bytes = $info.Length
    try { $entries = @(Get-ITCabinetEntry -Path $Path -MaxEntries $script:ITSettings.MaxCabinetEntries -MaxBytes $script:ITSettings.MaxCabinetBytes) }
    catch {
        $result.Problem = "The $leaf the program wrote could not be read as a cab: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
        return $result
    }
    $result.Names = [string[]]@($entries | ForEach-Object { [string]$_.Name })
    $result.Unread = [string[]]@($entries | Where-Object { -not $_.Safe } | Select-Object -First 10 | ForEach-Object { Format-ITFoundValue ([string]$_.Name) 100 })
    $missing = @($Require | Where-Object { $result.Names -notcontains $_ })
    if ($missing.Count) { $result.Problem = "The $leaf the program wrote does not hold $($missing -join ', ')." }
    $result
}

function Invoke-ITLocalItem {
    <#
    .SYNOPSIS
        Collects one item into the package folder, named as Intune names it, and returns what happened.
    .DESCRIPTION
        RegistryKey: reg.exe export of the key (a .reg file in UTF-16, as Intune's). Events: wevtutil.exe epl of the
        channel (an .evtx file). Command: the program from the list, its console output kept as output.log; with packCab
        (item 33) the file it writes to a new folder is packed into a cab by New-ITLocalCabinet, and the item is Failed
        when there is no cab. With an optInRun whose switches were given (item 33 with -IncludeAutopilot, and with
        -IncludeTpm) the program runs with that run's arguments instead and writes its cab itself, nothing is packed, and
        that run has failed when it passes its time limit, or
        Test-ITLocalCabinet finds no cab, a cab it cannot list, or one without the files required. The item then runs once
        more as it does without those switches (owner decision, 29 December 2026), so the package still has the MDM report;
        retriedAfter says why. FoldersFiles:
        Copy-ITLocalFileSet into a folder. An item that is not collected becomes an empty file named
        '(n) No Results - Error [0x........] <type> <name>', as in Intune's packages, so existing readers see it as not
        collected.

        Each item is isolated: whatever fails is recorded on the item with its reason, and the next item runs.
    .OUTPUTS
        An ordered dictionary: number, type, request, source, outcome (Collected, NotFound, Failed, Skipped, TimedOut),
        reason, needsElevation, ran, exitCode, hresult ('0x' and 8 hex digits), durationMs, files, and, only when the run
        of an optInRun failed and the item ran again without it, retriedAfter (why that first run failed). The outcome,
        exitCode and hresult are then those of the second run, and ran and durationMs cover both.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-IntuneDiagnosticPackage asks ShouldProcess before any item runs.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Item, [Parameter(Mandatory)] $Run)

    $number = [int]$Item.number
    $type = [string]$Item.type
    $request = Resolve-ITLocalText -Text ([string]$Item.request) -Folder $Run.Folder
    $flat = ConvertTo-ITFlatName -Request $request
    $base = "($number) $type $flat"
    $outcome = [ordered]@{
        number         = $number
        type           = $type
        request        = $request
        source         = [string]$Item.source
        outcome        = $null
        reason         = $null
        needsElevation = ((Get-ITPropertyValue $Item 'needsElevation') -eq $true)
        ran            = $null
        exitCode       = $null
        hresult        = $null
        durationMs     = [long]0
        files          = $null
    }
    $hresult = 0
    $target = $null
    $failedRun = $null
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $timeout = $(if ($Item.PSObject.Properties['timeoutSeconds']) { [int]$Item.timeoutSeconds } else { 300 })
    $setRun = {
        param($Result, [string] $ConsolePath, [string] $NotFoundText, [long] $NotFoundCode)
        $outcome.ran = $Result.Ran
        $outcome.exitCode = $Result.ExitCode
        if ($Result.TimedOut) {
            $outcome.outcome = 'TimedOut'
            $outcome.reason = "Stopped after its time limit of $timeout seconds$(if ($Result.Problems) { "; $($Result.Problems)" })."
            return -2147023436   # ERROR_TIMEOUT, 0x800705b4
        }
        if ($Result.ExitCode -eq 0 -and $target -and [System.IO.File]::Exists($target) -and (Get-Item -LiteralPath $target -ErrorAction Stop).Length -gt 0) {
            $outcome.outcome = 'Collected'
            if ($Result.Problems) { $outcome.reason = $Result.Problems }
            return 0
        }
        # Without its own full stop, which the reason adds.
        $console = $(if ($ConsolePath) { "$(Get-ITLocalConsoleText -Path $ConsolePath)".TrimEnd('.') })
        if ($NotFoundCode -and $Result.ExitCode -eq $NotFoundCode) { $outcome.outcome = 'NotFound'; $outcome.reason = $NotFoundText }
        else {
            $outcome.outcome = 'Failed'
            $outcome.reason = "Ended with exit code $($Result.ExitCode)$(if ($console) { ": $console" } else { ' and no output' })$(if ($Result.Problems) { "; $($Result.Problems)" })."
        }
        ConvertTo-ITWin32HResult -Code ([long]$Result.ExitCode)
    }

    try {
        $skip = Get-ITLocalSkipReason -Item $Item -Run $Run
        if ($skip) {
            $outcome.outcome = 'Skipped'
            $outcome.reason = $skip.Reason
            $hresult = $skip.HResult
        }
        else {
            $console = Join-Path $Run.WorkPath "item-$number.txt"
            switch ($type) {
                'RegistryKey' {
                    $key = $request.Trim('"')
                    if ($key -notmatch '^HKLM\\(.+)$') { throw "'$key' is not a key under HKLM." }
                    if (-not (Test-ITLocalRegistryKey -SubKey $Matches[1])) {
                        $outcome.outcome = 'NotFound'
                        $outcome.reason = 'The key does not exist.'
                        $hresult = -2147024894   # 0x80070002
                        break
                    }
                    $target = Join-Path $Run.PackagePath "$base export.reg"
                    # reg.exe cannot write a path of 260 characters or more (ERROR: Unable to write to the file), and
                    # item names are long, so it writes to a short name in the work folder and the file is moved after.
                    $export = Join-Path $Run.WorkPath "item-$number.reg"
                    $result = Invoke-ITLocalProcess -RelativePath 'System32\reg.exe' -ArgumentList @('export', $key, $export, '/y') -OutputPath $console -WorkingDirectory $Run.WorkPath -TempPath $Run.TempPath -TimeoutSeconds 300 -DisplayText "%windir%\System32\reg.exe export `"$key`" `"<item file>`" /y"
                    Move-ITLocalExport -Result $result -From $export -To $target
                    $hresult = & $setRun $result $console $null 0
                }
                'Events' {
                    $target = Join-Path $Run.PackagePath "$base Events.evtx"
                    # As for reg.exe: wevtutil.exe fails on a path of 260 characters or more (exit code 3).
                    $export = Join-Path $Run.WorkPath "item-$number.evtx"
                    $result = Invoke-ITLocalProcess -RelativePath 'System32\wevtutil.exe' -ArgumentList @('epl', $request, $export) -OutputPath $console -WorkingDirectory $Run.WorkPath -TempPath $Run.TempPath -TimeoutSeconds 600 -DisplayText "%windir%\System32\wevtutil.exe epl `"$request`" `"<item file>`""
                    Move-ITLocalExport -Result $result -From $export -To $target
                    # 15007 is ERROR_EVT_CHANNEL_NOT_FOUND.
                    $hresult = & $setRun $result $console 'The event log does not exist on this device.' 15007
                }
                'Command' {
                    # optInRun (item 33 with -IncludeAutopilot, and -IncludeTpm): with the switches of one of its runs
                    # the item runs with that run's arguments and time limit, the program writes the cab itself, and
                    # nothing is packed.
                    # Assigned first: Get-ITPropertyValue returns an array as one object.
                    $included = Get-ITPropertyValue $Run 'OptIn'
                    if ($null -eq $included) { $included = @() }
                    $other = Get-ITLocalOptInRun -Item $Item -OptIn $included
                    $argumentList = $(if ($null -ne $other) { Get-ITPropertyValue $other 'args' } else { $Item.args })
                    $arguments = @(foreach ($argument in @($argumentList)) { Resolve-ITLocalText -Text ([string]$argument) -Folder $Run.Folder })
                    $display = @(foreach ($argument in @($argumentList)) { ([string]$argument).Replace('{OwnTemp}', '%temp%').Replace('{Work}', '<work folder>').Replace('{Stamp}', [string]$Run.Folder['Stamp']) })
                    $target = Join-Path $Run.PackagePath "$base output.log"
                    $otherCab = $null
                    if ($null -ne $other) {
                        $otherTimeout = Get-ITPropertyValue $other 'timeoutSeconds'
                        if ($null -ne $otherTimeout) { $timeout = [int]$otherTimeout }
                        # As for packCab's folder: a cab already there could not be told from the one this run writes.
                        $otherCab = Resolve-ITLocalText -Text ([string](Get-ITPropertyValue $other 'cab')) -Folder $Run.Folder
                        if ([System.IO.File]::Exists($otherCab) -or [System.IO.Directory]::Exists($otherCab)) { throw "'$otherCab' already exists, so the cab the program writes could not be told from what was there before." }
                        # The folder is in the private temporary folder (Get-ITLocalItemList checks the path).
                        $null = [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($otherCab))
                    }
                    # packCab (item 33): the program writes into a folder of its own, made new here so nothing in it
                    # is from before this run; the one file named is then packed into the cab Intune's item writes.
                    $pack = $(if ($null -eq $other) { Get-ITPropertyValue $Item 'packCab' })
                    if ($null -ne $pack) {
                        $packFrom = Resolve-ITLocalText -Text ([string](Get-ITPropertyValue $pack 'from')) -Folder $Run.Folder
                        if ([System.IO.Directory]::Exists($packFrom) -or [System.IO.File]::Exists($packFrom)) { throw "'$packFrom' already exists, so what the program writes there could not be told from what was there before." }
                        $null = [System.IO.Directory]::CreateDirectory($packFrom)
                    }
                    $result = Invoke-ITLocalProcess -RelativePath ([string]$Item.exe) -ArgumentList $arguments -OutputPath $target -WorkingDirectory $Run.WorkPath -TempPath $Run.TempPath -TimeoutSeconds $timeout -DisplayText ("%windir%\$($Item.exe) $(ConvertTo-ITArgumentText -Argument $display)")
                    $outcome.ran = $result.Ran
                    $outcome.exitCode = $result.ExitCode
                    if ($result.TimedOut) {
                        $outcome.outcome = 'TimedOut'
                        $outcome.reason = "Stopped after its time limit of $timeout seconds$(if ($result.Problems) { "; $($result.Problems)" })."
                        $hresult = -2147023436
                    }
                    else {
                        # As in Intune's packages: the output is kept whatever the exit code, which is recorded.
                        $outcome.outcome = 'Collected'
                        $hresult = ConvertTo-ITWin32HResult -Code ([long]$result.ExitCode)
                        $notes = @()
                        if ($result.ExitCode -ne 0) { $notes += "The command ended with exit code $($result.ExitCode)." }
                        if ($result.Problems) { $notes += "$($result.Problems)." }
                        if ($null -ne $other) {
                            # The program chose the cab's files: without a cab that the module can list and that holds
                            # the files required, the item is Failed, and its copy (producedBy) is skipped.
                            $requires = Get-ITPropertyValue $other 'requires'
                            $checked = Test-ITLocalCabinet -Path $otherCab -Require ([string[]]@($requires | Where-Object { $null -ne $_ }))
                            if ($checked.Problem) {
                                $outcome.outcome = 'Failed'
                                $notes += $checked.Problem
                                if ($hresult -eq 0) { $hresult = -2147467259 }   # E_FAIL, 0x80004005
                            }
                            else {
                                $notes += [string](Get-ITPropertyValue $other 'note')
                                $notes += [string]::Format([cultureinfo]::InvariantCulture, 'The cab holds {0} file(s), {1:N1} MB.', @($checked.Names).Count, ($checked.Bytes / 1MB))
                                if (@($checked.Unread).Count) { $notes += "Not read from the cab, because their names are not safe to extract: $(@($checked.Unread) -join ', ')." }
                            }
                        }
                        if ($null -ne $pack) {
                            # Without the cab the item has not given what Intune's gives, so it is Failed, and the copy
                            # of the cab (producedBy) is skipped with that reason.
                            # Assigned first: Get-ITPropertyValue returns an array as one object.
                            $packFiles = Get-ITPropertyValue $pack 'files'
                            $packed = New-ITLocalCabinet -Folder $packFrom -Files @($packFiles) -Cabinet (Resolve-ITLocalText -Text ([string](Get-ITPropertyValue $pack 'cab')) -Folder $Run.Folder) -Number $number -Run $Run
                            if ($packed.Ran) { $outcome.ran = "$($outcome.ran); then $($packed.Ran)" }
                            if ($packed.Problem) {
                                $outcome.outcome = 'Failed'
                                $notes += $packed.Problem
                                if ($hresult -eq 0) { $hresult = -2147467259 }   # E_FAIL, 0x80004005
                            }
                            else {
                                $note = [string](Get-ITPropertyValue $pack 'note')
                                if ($note) { $notes += $note }
                                if (@($packed.Missing).Count) { $notes += "Not in the cab: $(@($packed.Missing) -join ', ')." }
                            }
                        }
                        if ($notes) { $outcome.reason = $notes -join ' ' }
                    }
                    if ($null -ne $other -and $outcome.outcome -ne 'Collected') { $failedRun = [pscustomobject]@{ Switch = [string[]]@(Get-ITPropertyValue $other 'switch' | ForEach-Object { $_ }); Cab = $otherCab } }
                }
                'FoldersFiles' {
                    $pattern = Resolve-ITLocalText -Text ([string]$Item.path) -Folder $Run.Folder
                    # The known folder the path starts in (Get-ITLocalItemList checks that it starts with one): it and
                    # every folder below it are checked for links.
                    if ([string]$Item.path -cmatch '^\{(Windows|ProgramData|ProgramFiles|SystemTemp|OwnTemp)\}\\') { $root = [string]$Run.Folder[$Matches[1]] }
                    else { throw "'$($Item.path)' does not start with a known folder." }
                    $folder = Join-Path $Run.PackagePath $base
                    $outcome.ran = "copy $(([string]$Item.path).Replace('{OwnTemp}', '%temp%').Replace('{Stamp}', [string]$Run.Folder['Stamp']).Replace('{SystemTemp}', '%windir%\Temp').Replace('{ComputerName}', '%computername%').Replace('{Windows}', '%windir%').Replace('{ProgramData}', '%ProgramData%').Replace('{ProgramFiles}', '%ProgramFiles%'))"
                    $copy = Copy-ITLocalFileSet -Pattern $pattern -Destination $folder -Root $root -TimeoutSeconds $timeout -MaxBytes $Run.MaxItemBytes
                    $outcome.files = $copy.Copied
                    if ($copy.Copied -gt 0) {
                        $outcome.outcome = 'Collected'
                        if ($copy.Problems) { $outcome.reason = "$($copy.Copied) of $($copy.Found) file(s) copied. $($copy.Problems)" }
                    }
                    else {
                        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction Stop }
                        $hresult = $copy.HResult
                        $outcome.outcome = $(if ($hresult -eq -2147024893 -or $hresult -eq -2147024894) { 'NotFound' } else { 'Failed' })
                        $outcome.reason = $copy.Problems
                        if ($hresult -eq -2147024891 -and -not $Run.Elevated) { $outcome.reason = "$($copy.Problems) An elevated session (Run as administrator) may be able to read it." }
                    }
                }
            }
        }
    }
    catch {
        $base_ = $_.Exception.GetBaseException()
        $outcome.outcome = 'Failed'
        $outcome.reason = "Could not be collected: $($base_.Message)"
        $hresult = $(if ($base_.HResult -lt 0) { $base_.HResult } else { -2147467259 })
    }
    finally {
        $outcome.durationMs = $watch.ElapsedMilliseconds
    }
    if ($null -ne $failedRun) {
        # The program ran with the optInRun's arguments and gave no usable cab. Run again without that run's switches, so
        # no optInRun is chosen (the switches of an item's runs nest) and there is one retry at most.
        try {
            $why = $outcome.reason
            $said = "$(Get-ITLocalConsoleText -Path $target)".TrimEnd('.')
            if ($said) { $why = "$why Its output starts with: $said." }
            # Both are what the first run wrote: its console output, whose name the second run needs, and its unusable cab.
            if ([System.IO.File]::Exists($target)) { [System.IO.File]::Move($target, (Join-Path $Run.WorkPath "item-$number-first.log")) }
            if ([System.IO.File]::Exists($failedRun.Cab)) { [System.IO.File]::Delete($failedRun.Cab) }
            $plain = $Run | Select-Object -Property *
            $plain.OptIn = [string[]]@($Run.OptIn | Where-Object { $failedRun.Switch -cnotcontains $_ })
            $again = Invoke-ITLocalItem -Item $Item -Run $plain
            $again.reason = "The run with $(@($failedRun.Switch | ForEach-Object { "-$_" }) -join ' ') failed, so the item ran again without: $why The second run: $($again.outcome)$(if ($again.reason) { ". $($again.reason)" } else { '.' })"
            if ($again.ran) { $again.ran = "$($outcome.ran); then $($again.ran)" } else { $again.ran = $outcome.ran }
            $again.durationMs = [long]$again.durationMs + [long]$outcome.durationMs
            $again.retriedAfter = $why
            return $again
        }
        catch { $outcome.reason = "$($outcome.reason) It could not be run again without those switches: $($_.Exception.GetBaseException().Message)" }
    }
    if ($null -eq $hresult) { $hresult = -2147467259 }
    $outcome.hresult = '0x{0:x8}' -f [int]$hresult
    if ($outcome.outcome -ne 'Collected') {
        # Nothing half-written stays under the item's real name; an empty 'No Results' file takes its place.
        try {
            if ($target -and [System.IO.File]::Exists($target)) { [System.IO.File]::Delete($target) }
            $empty = Join-Path $Run.PackagePath ('({0}) No Results - Error [{1}] {2} {3}' -f $number, $outcome.hresult, $type, $flat)
            (New-Object System.IO.FileStream($empty, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)).Dispose()
        }
        catch { $outcome.reason = "$($outcome.reason) The item's place in the package could not be written: $($_.Exception.GetBaseException().Message)".Trim() }
    }
    $outcome
}
