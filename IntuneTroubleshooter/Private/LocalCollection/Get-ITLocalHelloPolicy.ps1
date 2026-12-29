function Get-ITLocalHelloPolicy {
    <#
    .SYNOPSIS
        Reads the Windows Hello for Business policy keys, for IntuneTroubleshooter-LocalCollection/hello.json.
    .DESCRIPTION
        Windows Hello for Business can be configured by Group Policy or by MDM, and Microsoft documents that the two must
        not be mixed: when both are set, the MDM settings in conflict are not applied until the Group Policy settings are
        cleared. Neither key is in Intune's list, so this reads both, with their subkeys (read only, in-process):

        - groupPolicy: HKLM\SOFTWARE\Policies\Microsoft\PassportForWork, written by Group Policy.
        - mdm: HKLM\SOFTWARE\Microsoft\Policies\PassportForWork, written by the PassportForWork CSP. Its subkeys are the
          tenant ID, then 'Device' or a user's SID, then 'Policies'.

        The values are policy settings: numbers and short text. The key names hold the tenant ID and the SIDs of users
        with a user policy (ADR-0013). Never a PIN, a key or a credential; neither key holds one.

        Reference: https://learn.microsoft.com/windows/security/identity-protection/hello-for-business/configure
    .OUTPUTS
        An object with Document (the ordered dictionary to write as hello.json), Errors (part, message) and Summary.
    #>
    [CmdletBinding()]
    param()
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $culture = [cultureinfo]::InvariantCulture
    $captured = [datetime]::UtcNow
    $errors = New-Object 'System.Collections.Generic.List[object]'
    $policy = [ordered]@{
        groupPolicy = Get-ITLocalRegistryPart -SubKey 'SOFTWARE\Policies\Microsoft\PassportForWork' -Depth 4 -Errors $errors
        mdm         = Get-ITLocalRegistryPart -SubKey 'SOFTWARE\Microsoft\Policies\PassportForWork' -Depth 6 -Errors $errors
    }
    $document = [ordered]@{
        schemaVersion = 1
        capturedUtc   = $captured.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $culture)
        trigger       = 'Local'
        durationMs    = $watch.ElapsedMilliseconds
        policy        = $policy
    }
    $say = {
        param($Part, [string] $Name)
        if ($null -ne $Part.error) { "$Name not read" }
        elseif (-not $Part.present) { "$Name not set" }
        else { "$Name $(@($Part.values).Count) value$(if (@($Part.values).Count -ne 1) { 's' })" }
    }
    $summary = "Windows Hello for Business policy: $(& $say $policy.groupPolicy 'Group Policy'), $(& $say $policy.mdm 'MDM')."
    if ($errors.Count) { $summary += ' Not read: ' + (@($errors | ForEach-Object { "$($_.part) ($($_.message))" }) -join '; ') + '.' }
    [pscustomobject]@{ Document = $document; Errors = $errors.ToArray(); Summary = $summary }
}
