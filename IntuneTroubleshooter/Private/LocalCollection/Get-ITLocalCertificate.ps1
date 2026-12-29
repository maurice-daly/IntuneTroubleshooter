function Get-ITCertificateStoreEntry {
    <#
    .SYNOPSIS
        The certificates of one of the computer's certificate stores, read in-process. Kept apart so tests replace it:
        tests never read the real stores.
    .DESCRIPTION
        Opens the store read-only and only when it exists (never creates one), and closes it. No private key is opened.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)][ValidateSet('My', 'Root', 'TrustedPublisher', 'TrustedPeople')][string] $Store)
    $opened = New-Object System.Security.Cryptography.X509Certificates.X509Store($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    try {
        $opened.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        , [object[]]@($opened.Certificates)
    }
    finally { $opened.Close() }
}

function Get-ITLocalCertificate {
    <#
    .SYNOPSIS
        Reads the computer's certificates, reduced, for IntuneTroubleshooter-LocalCollection/certificates.json.
    .DESCRIPTION
        Intune's list runs 'certutil -store' with no store name (item 27), and certutil then lists the intermediate CA
        store, so the computer's own certificates are in no package from the list. This reads four stores of the computer:
        My (its own certificates, where the Intune MDM device certificate and the certificates of SCEP and PKCS profiles
        are), Root (the trusted root authorities), TrustedPublisher (the publishers whose signed scripts and packages
        are trusted) and TrustedPeople (certificates trusted directly, which Windows also checks for app packages).
        Read only, in-process, no program is started and nothing is sent.

        Of each certificate: the thumbprint, the issuer, the two dates, whether it has a private key (the key itself is
        never opened), whether it is self-issued, and the object identifiers of its enhanced key usages. The subject is
        kept for Root, TrustedPublisher and TrustedPeople, where it names an authority or a publisher, and never for My, where it can
        name a user or the device (ADR-0013). No certificate, public key or serial number is kept.

        A store that cannot be read has its message in error, and the others are still read. At most -Limit certificates
        of a store are kept, the ones that expire first, and truncated says when there were more.
    .OUTPUTS
        An object with Document (the ordered dictionary to write as certificates.json), Errors (one object with part and
        message per failure) and Summary (one line for collection.json).
    #>
    [CmdletBinding()]
    param([ValidateRange(1, 5000)][int] $Limit = 500)
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $culture = [cultureinfo]::InvariantCulture
    $captured = [datetime]::UtcNow
    $errors = New-Object 'System.Collections.Generic.List[object]'
    $stores = [ordered]@{}
    # 'else { $null }': without it Windows PowerShell 5.1 writes a value that is not there as {} and not as null.
    $utc = { param($Value) if ($Value -is [datetime]) { $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $culture) } else { $null } }
    foreach ($name in 'My', 'Root', 'TrustedPublisher', 'TrustedPeople') {
        $part = [ordered]@{ error = $null; count = 0; truncated = $false; items = @() }
        try {
            # Assigned first: the function returns its array as one object.
            $found = Get-ITCertificateStoreEntry -Store $name
            $rows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($certificate in $found) {
                if ($null -eq $certificate) { continue }
                $subject = [string](Get-ITPropertyValue $certificate 'Subject')
                $issuer = [string](Get-ITPropertyValue $certificate 'Issuer')
                $usages = New-Object 'System.Collections.Generic.List[string]'
                foreach ($extension in @(Get-ITPropertyValue $certificate 'Extensions')) {
                    if ($extension -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
                        foreach ($usage in $extension.EnhancedKeyUsages) { if ($usage.Value -match '^[0-9.]{3,100}$') { $usages.Add($usage.Value) } }
                    }
                }
                $row = [ordered]@{
                    thumbprint    = ([string](Get-ITPropertyValue $certificate 'Thumbprint')).ToUpperInvariant()
                    issuer        = Format-ITFoundValue $issuer 300
                    notBeforeUtc  = & $utc (Get-ITPropertyValue $certificate 'NotBefore')
                    notAfterUtc   = & $utc (Get-ITPropertyValue $certificate 'NotAfter')
                    hasPrivateKey = [bool](Get-ITPropertyValue $certificate 'HasPrivateKey')
                    selfIssued    = ($subject -ne '' -and $subject -ceq $issuer)
                    usages        = [string[]]$usages.ToArray()
                }
                if ($name -ne 'My') { $row.subject = Format-ITFoundValue $subject 300 }
                $rows.Add([pscustomobject]$row)
            }
            $part.count = $rows.Count
            $sorted = @($rows | Sort-Object -Property notAfterUtc, thumbprint)
            if ($sorted.Count -gt $Limit) { $part.truncated = $true; $sorted = @($sorted | Select-Object -First $Limit) }
            $part.items = $sorted
        }
        catch {
            $part.error = Format-ITFoundValue $_.Exception.GetBaseException().Message 500
            $part.items = @()
            $errors.Add([pscustomobject]@{ part = $name; message = $part.error })
        }
        $stores[$name] = $part
    }
    $document = [ordered]@{
        schemaVersion = 1
        capturedUtc   = $captured.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $culture)
        trigger       = 'Local'
        durationMs    = $watch.ElapsedMilliseconds
        stores        = $stores
    }
    $summary = [string]::Format($culture, 'Computer certificates: {0} own, {1} trusted roots, {2} trusted publishers, {3} trusted people, read in {4:N1} s.', $stores['My'].count, $stores['Root'].count, $stores['TrustedPublisher'].count, $stores['TrustedPeople'].count, $watch.Elapsed.TotalSeconds)
    if ($errors.Count) { $summary += ' Not read: ' + (@($errors | ForEach-Object { "$($_.part) ($($_.message))" }) -join '; ') + '.' }
    [pscustomobject]@{ Document = $document; Errors = $errors.ToArray(); Summary = $summary }
}
