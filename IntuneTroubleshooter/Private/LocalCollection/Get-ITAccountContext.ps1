function Get-ITAccountContext {
    <#
    .SYNOPSIS
        Which kind of account runs this session, and whether it is elevated. No user name or SID is returned.
    .DESCRIPTION
        Account is System (LocalSystem, as Intune's own collection runs), Administrator (a member of the local
        Administrators group: elevated, or not elevated, when the group is in the token only as a deny-only group),
        Service (LocalService or NetworkService), or StandardUser. Elevated is true when the token holds the
        Administrators group enabled, as an elevated session does. See Get-ITAccountKind.
    #>
    [CmdletBinding()]
    param()
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        $elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        $kind = Get-ITAccountKind -IsSystem $identity.IsSystem -Sid $identity.User.Value -Elevated $elevated -Claim @($identity.Claims)
        [pscustomobject]@{ Account = $kind; Elevated = [bool]$elevated }
    }
    finally { $identity.Dispose() }
}

function Get-ITAccountKind {
    <#
    .SYNOPSIS
        The kind of account from a token's facts: System, Service, Administrator or StandardUser.
    .DESCRIPTION
        A member of Administrators that is not elevated has the group in its token only for deny (UAC's filtered token,
        and runas /trustlevel). .NET lists such a group as a claim of type ClaimTypes.DenyOnlySid, whose value is
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/denyonlysid' (the 2005 namespace, not the 2008 one of
        GroupSid): the constant is used, so the check does not depend on spelling it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [bool] $IsSystem,
        [AllowNull()][string] $Sid,
        [bool] $Elevated,
        [AllowEmptyCollection()][object[]] $Claim = @()
    )
    if ($IsSystem) { return 'System' }
    if ($Sid -eq 'S-1-5-19' -or $Sid -eq 'S-1-5-20') { return 'Service' }
    if ($Elevated) { return 'Administrator' }
    $denyOnly = [System.Security.Claims.ClaimTypes]::DenyOnlySid
    foreach ($item in $Claim) {
        if ($null -ne $item -and $item.Type -eq $denyOnly -and $item.Value -eq 'S-1-5-32-544') { return 'Administrator' }
    }
    'StandardUser'
}
