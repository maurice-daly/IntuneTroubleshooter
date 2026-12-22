function New-ITFindingProblem {
    <#
    .SYNOPSIS
        What went wrong in a few words, without the name of what it happened to: One, a sentence for one finding, and Many,
        the words that follow a count ('6 ' + 'Win32 app deployments failed'). Nothing without One.
    .DESCRIPTION
        The report shows it next to the finding's name and error code, and counts the findings that share it as one
        problem. A finding whose problem has no Many is not counted together with others.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Position = 0)][AllowNull()][AllowEmptyString()][string] $One, [Parameter(Position = 1)][AllowNull()][AllowEmptyString()][string] $Many)
    if (-not $One) { return $null }
    [pscustomobject]@{ One = $One; Many = $(if ($Many) { $Many }) }
}

function New-ITFindingCode {
    <#
    .SYNOPSIS
        The error code of a finding, apart from its title: Code as it was found, Hex, Name, Meaning, and Short, the meaning
        in a few words when the data has one. Name, Meaning and Short are empty for a code the module's data does not
        explain; they are never guessed. Nothing without a code, or for one that means success.
    .PARAMETER Info
        What Get-ITCodeInfo found for the code.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding(DefaultParameterSetName = 'Parts')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Info')][AllowNull()] $Info,
        [Parameter(ParameterSetName = 'Parts')][AllowNull()][AllowEmptyString()][string] $Code,
        [Parameter(ParameterSetName = 'Parts')][AllowNull()][AllowEmptyString()][string] $Name,
        [Parameter(ParameterSetName = 'Parts')][AllowNull()][AllowEmptyString()][string] $Meaning,
        [Parameter(ParameterSetName = 'Parts')][AllowNull()][AllowEmptyString()][string] $Short
    )
    $hex = $null
    if ($PSCmdlet.ParameterSetName -eq 'Info') {
        if ($null -eq $Info -or $Info.Success -eq $true) { return $null }
        $Code = [string]$Info.Code
        $hex = [string]$Info.Hex
        $Name = [string]$Info.Name
        $Meaning = [string]$Info.Meaning
        $Short = [string]$Info.Short
    }
    elseif ($Code -match '^0x[0-9A-Fa-f]+$') { $hex = $Code.ToLowerInvariant() }
    if (-not $Code) { return $null }
    [pscustomobject]@{
        Code    = $Code
        Hex     = $(if ($hex) { $hex })
        Name    = $(if ($Name) { $Name })
        Meaning = $(if ($Meaning) { $Meaning })
        Short   = $(if ($Short) { $Short })
    }
}
