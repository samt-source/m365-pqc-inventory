# Reads the public key algorithm, size and curve from a certificate, and its intended use.

function Get-PqcCertificateKeyInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $oid = $Certificate.PublicKey.Oid.Value
    $algorithm = 'Unknown'; $keySize = $null; $curve = $null

    switch ($oid) {
        '1.2.840.113549.1.1.1' {
            $algorithm = 'RSA'
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
            # Read the modulus length: KeySize can surface as write-only through some RSA implementations.
            if ($rsa) { $keySize = $rsa.ExportParameters($false).Modulus.Length * 8 }
        }
        '1.2.840.10045.2.1' {
            $algorithm = 'ECDSA'
            try {
                $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
                if ($ec) {
                    $keySize = $ec.KeySize
                    $p = $ec.ExportParameters($false)
                    $curve = if ($p.Curve.Oid.FriendlyName) { $p.Curve.Oid.FriendlyName } else { $p.Curve.Oid.Value }
                }
            }
            catch {
                # Curves the platform cannot load (for example secp256k1 on some systems): read the OID from the parameters.
                $curve = Get-PqcCurveOidFromParameters $Certificate
            }
            if (-not $curve) { $curve = Get-PqcCurveOidFromParameters $Certificate }
        }
        '1.2.840.10040.4.1' {
            $algorithm = 'DSA'
            try { $keySize = [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Certificate).KeySize } catch { }
        }
        '1.3.101.112' { $algorithm = 'EdDSA'; $curve = 'Ed25519'; $keySize = 256 }
        '1.3.101.113' { $algorithm = 'EdDSA'; $curve = 'Ed448'; $keySize = 456 }
        default {
            $name = $Certificate.PublicKey.Oid.FriendlyName
            if ($name -match 'ML-DSA|SLH-DSA|ML-KEM') { $algorithm = $Matches[0] } else { $algorithm = "Unknown ($oid)" }
        }
    }

    $isCa = $false
    $keyUsage = $null
    foreach ($ext in $Certificate.Extensions) {
        if ($ext.Oid.Value -eq '2.5.29.19') {
            $bc = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$ext
            $isCa = $bc.CertificateAuthority
        }
        elseif ($ext.Oid.Value -eq '2.5.29.15') {
            $keyUsage = ([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]$ext).KeyUsages
        }
    }

    [pscustomobject]@{
        Algorithm              = $algorithm
        KeySize                = $keySize
        Curve                  = $curve
        IsCertificateAuthority = $isCa
        KeyUsage               = if ($keyUsage) { $keyUsage.ToString() } else { $null }
        SignatureAlgorithm     = $Certificate.SignatureAlgorithm.FriendlyName
        DisplayName            = Get-PqcCertificateDisplayName $Certificate
        Thumbprint             = $Certificate.Thumbprint
        Subject                = $Certificate.Subject
        Issuer                 = $Certificate.Issuer
        NotAfter               = $Certificate.NotAfter
        HasPrivateKey          = $Certificate.HasPrivateKey
    }
}

function Get-PqcCertificateDisplayName {
    # Common name if there is one, else organization, else organizational unit, else the full subject.
    param($Certificate)
    $dn = $Certificate.SubjectName
    foreach ($attr in 'CN', 'O', 'OU', 'E') {
        $m = [regex]::Match($dn.Name, "(?:^|,\s*)$attr=(""[^""]*""|[^,]*)")
        if ($m.Success -and $m.Groups[1].Value.Trim('"').Trim()) { return $m.Groups[1].Value.Trim('"').Trim() }
    }
    return $dn.Name
}

function Get-PqcCurveOidFromParameters {
    param($Certificate)
    try {
        $raw = $Certificate.PublicKey.EncodedParameters.RawData
        # DER OBJECT IDENTIFIER: 0x06, length, value
        if ($raw.Length -gt 2 -and $raw[0] -eq 0x06) {
            $reader = [System.Formats.Asn1.AsnReader]::new($raw, [System.Formats.Asn1.AsnEncodingRules]::DER)
            return $reader.ReadObjectIdentifier()
        }
    }
    catch { }
    return $null
}

function Resolve-PqcCertificateUse {
    <#
    .SYNOPSIS
    Maps certificate facts to a use for the classifier. Sign if the private key signs,
    KeyEstablishment if it only encrypts keys, Verify for trust anchors without a private key.
    #>
    param($KeyInfo, [string]$Hint, [bool]$TrustStore = $false)
    if ($Hint) { return $Hint }
    $ku = "$($KeyInfo.KeyUsage)"
    # Trust anchors are only used to verify. A CA certificate without its private key is one.
    # Anything in a trust store (Root, AuthRoot, CA...) without a private key is one too: old version 1
    # roots carry no basic constraints or key usage, so the store is the only reliable signal for them.
    if (-not $KeyInfo.HasPrivateKey -and ($KeyInfo.IsCertificateAuthority -or $TrustStore)) { return 'Verify' }
    if ($ku -match 'DigitalSignature|KeyCertSign|CrlSign|NonRepudiation') { return 'Sign' }
    if ($ku -match 'KeyEncipherment|KeyAgreement|DataEncipherment') { return 'KeyEstablishment' }
    return 'Unknown'
}

function New-PqcFinding {
    param(
        [string]$Source, [string]$Location, [string]$Name, [string]$Identifier,
        [string]$Algorithm, $KeySize, [string]$Curve, [string]$Use, $ExpiresOn,
        [bool]$IsCertificateAuthority = $false, [string]$Detail, [datetime]$AsOf = (Get-Date)
    )
    $a = Get-PqcAssessment -Algorithm $Algorithm -KeySize ([int]$KeySize) -Curve $Curve -Use $Use `
        -ExpiresOn $ExpiresOn -IsCertificateAuthority $IsCertificateAuthority -AsOf $AsOf
    [pscustomobject]@{
        Source     = $Source
        Location   = $Location
        Name       = $Name
        Identifier = $Identifier
        Algorithm  = $Algorithm
        KeySize    = $KeySize
        Curve      = $a.NormalizedCurve
        Use        = $Use
        ExpiresOn  = if ($ExpiresOn) { ([datetime]$ExpiresOn).ToString('yyyy-MM-dd') } else { $null }
        StatusNow  = $a.StatusNow
        Status2028 = $a.Status2028
        Status2029 = $a.Status2029
        Priority   = $a.Priority
        Action     = $a.Action
        Notes      = (@($a.Notes, $Detail) | Where-Object { $_ }) -join ' '
    }
}
