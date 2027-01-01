# NIST transition classifier.
# Source: NIST crypto transitions timelines (https://csrc.nist.gov/projects/crypto-transitions/timelines)
# and NIST news "Accelerating the cryptographic algorithm transition" (December 2026).
# Statuses: Acceptable, Deprecated, Disallowed, LegacyUse, NotApproved, Unknown.

$script:CurvesSmall = @('P-224', 'P-256', 'K-233', 'B-233', 'K-283', 'B-283', 'Ed25519')
$script:CurvesLargeP = @('P-384', 'P-521', 'Ed448')
$script:CurvesLargeKB = @('K-409', 'B-409', 'K-571', 'B-571')
$script:CurvesTooSmall = @('P-192', 'K-163', 'B-163')
$script:PqcAlgorithms = @('ML-DSA', 'SLH-DSA', 'ML-KEM', 'LMS', 'HSS', 'XMSS', 'XMSS-MT')

function ConvertTo-PqcCurveName {
    param([string]$Curve)
    if (-not $Curve) { return $null }
    $c = $Curve.Trim()
    switch -Regex ($c) {
        '^(P-?256|nistP256|ECDSA_P256|ECDH_P256|secp256r1|prime256v1|1\.2\.840\.10045\.3\.1\.7)$' { return 'P-256' }
        '^(P-?384|nistP384|ECDSA_P384|ECDH_P384|secp384r1|1\.3\.132\.0\.34)$' { return 'P-384' }
        '^(P-?521|nistP521|ECDSA_P521|ECDH_P521|secp521r1|1\.3\.132\.0\.35)$' { return 'P-521' }
        '^(P-?224|nistP224|secp224r1|1\.3\.132\.0\.33)$' { return 'P-224' }
        '^(P-?192|nistP192|secp192r1|prime192v1)$' { return 'P-192' }
        '^(P-?256K|SECP256K1|1\.3\.132\.0\.10)$' { return 'secp256k1' }
        '^(Ed25519|1\.3\.101\.112)$' { return 'Ed25519' }
        '^(Ed448|1\.3\.101\.113)$' { return 'Ed448' }
        default { return $c }
    }
}

function Get-PqcPhase {
    # Returns the phase for a date: 'Through2027', 'Year2028', '2029to2032', '2033Plus'
    param([datetime]$AsOf)
    if ($AsOf -lt [datetime]'2028-01-01') { return 'Through2027' }
    if ($AsOf -lt [datetime]'2029-01-01') { return 'Year2028' }
    if ($AsOf -lt [datetime]'2033-01-01') { return '2029to2032' }
    return '2033Plus'
}

function Get-PqcStatus {
    <#
    .SYNOPSIS
    Returns the NIST status of a public key algorithm for a given use and date.
    .PARAMETER Algorithm
    RSA, ECDSA, ECDH, EC, EdDSA, DSA, DH, ML-DSA, SLH-DSA, ML-KEM, LMS, XMSS.
    .PARAMETER Use
    Sign (new signatures), Verify (verify existing signatures), KeyEstablishment (new keys),
    Recompute (recompute keys for data already protected), Unknown (treated as Sign, the strictest).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Algorithm,
        [int]$KeySize,
        [string]$Curve,
        [ValidateSet('Sign', 'Verify', 'KeyEstablishment', 'Recompute', 'Unknown')][string]$Use = 'Unknown',
        [datetime]$AsOf = (Get-Date)
    )

    $alg = $Algorithm.ToUpperInvariant()
    $curveName = ConvertTo-PqcCurveName $Curve
    $active = $Use -in @('Sign', 'KeyEstablishment', 'Unknown')   # creates new signatures or keys
    $phase = Get-PqcPhase $AsOf

    if ($script:PqcAlgorithms -contains $alg) { return 'Acceptable' }

    # Group A: RSA >= 2048, P-384/P-521/Ed448, safe-prime FFDH >= 2048
    $groupA = {
        switch ($phase) {
            'Through2027' { 'Acceptable' }
            'Year2028' { 'Acceptable' }
            '2029to2032' { 'Deprecated' }
            default { if ($active) { 'Disallowed' } else { 'LegacyUse' } }
        }
    }
    # Group B: P-224/P-256/Ed25519/K-B 233/283
    $groupB = {
        if ($phase -eq 'Through2027') { 'Deprecated' }
        elseif ($active) { 'Disallowed' } else { 'LegacyUse' }
    }
    # Group C: K-B 409/571 (deprecated now, disallowed 2033)
    $groupC = {
        if ($phase -eq '2033Plus') { if ($active) { 'Disallowed' } else { 'LegacyUse' } } else { 'Deprecated' }
    }

    switch -Regex ($alg) {
        '^RSA' {
            if (-not $KeySize) { return 'Unknown' }
            if ($KeySize -lt 2048) {
                if ($active) { return 'Disallowed' }
                if ($KeySize -ge 1024) { return 'LegacyUse' } else { return 'Disallowed' }
            }
            return (& $groupA)
        }
        '^(ECDSA|ECDH|ECMQV|EC|EDDSA)$' {
            if (-not $curveName) { return 'Unknown' }
            if ($curveName -eq 'secp256k1') { return 'NotApproved' }
            if ($script:CurvesTooSmall -contains $curveName) { if ($active) { return 'Disallowed' } else { return 'LegacyUse' } }
            if ($script:CurvesSmall -contains $curveName) { return (& $groupB) }
            if ($script:CurvesLargeP -contains $curveName) { return (& $groupA) }
            if ($script:CurvesLargeKB -contains $curveName) { return (& $groupC) }
            return 'Unknown'
        }
        '^DSA$' { if ($active) { return 'Disallowed' } else { return 'LegacyUse' } }
        '^(DH|FFDH)$' {
            # Safe-prime groups >= 2048 follow group A. FIPS 186-type parameters are disallowed.
            if ($KeySize -ge 2048) { return (& $groupA) }
            return 'Disallowed'
        }
        default { return 'Unknown' }
    }
}

function Get-PqcAssessment {
    <#
    .SYNOPSIS
    Status now, at 2028-01-01 and at 2029-01-01, with a priority and a plain-language action.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Algorithm,
        [int]$KeySize,
        [string]$Curve,
        [string]$Use = 'Unknown',
        [Nullable[datetime]]$ExpiresOn,
        [bool]$IsCertificateAuthority = $false,
        [datetime]$AsOf = (Get-Date)
    )
    $curveName = ConvertTo-PqcCurveName $Curve
    $now = Get-PqcStatus -Algorithm $Algorithm -KeySize $KeySize -Curve $curveName -Use $Use -AsOf $AsOf
    $y2028 = Get-PqcStatus -Algorithm $Algorithm -KeySize $KeySize -Curve $curveName -Use $Use -AsOf ([datetime]'2028-01-01')
    $y2029 = Get-PqcStatus -Algorithm $Algorithm -KeySize $KeySize -Curve $curveName -Use $Use -AsOf ([datetime]'2029-01-01')

    $expired = $ExpiresOn -and $ExpiresOn -lt $AsOf
    $expiresBefore2028 = $ExpiresOn -and $ExpiresOn -lt [datetime]'2028-01-01'
    $alg = $Algorithm.ToUpperInvariant()
    $notes = New-Object System.Collections.Generic.List[string]

    if ($alg -eq 'DSA') { $notes.Add('DSA is in the NSA, CISA and NIST "mitigate immediately" group.') }
    if ($IsCertificateAuthority -and $curveName -eq 'P-256') {
        $notes.Add('CA key on P-256: Chrome has announced distrust of ECDSA P-256 CA keys from 2027-03-15.')
    }

    if ($expired) {
        $priority = 'Info'; $action = 'Expired. Remove it if it is no longer used.'
    }
    elseif ($alg -eq 'DSA' -and $now -eq 'LegacyUse') {
        $priority = 'High'; $action = 'DSA verify only. Legacy use, but in the mitigate immediately group: reissue signed content or trust anchors with an approved algorithm.'
    }
    elseif ($now -in @('Disallowed', 'NotApproved')) {
        $priority = 'Critical'; $action = 'Not allowed for this use today. Replace with ML-DSA/ML-KEM, or P-384/RSA 3072 as an interim step.'
    }
    elseif ($now -eq 'Unknown') {
        $priority = 'Review'; $action = 'Algorithm or size could not be read. Check it by hand.'
    }
    elseif ($y2028 -eq 'Disallowed') {
        if ($expiresBefore2028) {
            $priority = 'Medium'; $action = 'Expires before 2028. Renew it with P-384, RSA 3072 or a PQC algorithm, not the same key type.'
        }
        else {
            $priority = 'High'; $action = 'Disallowed for new signatures or keys after 2027-12-31. Replace before then.'
        }
    }
    elseif ($y2028 -eq 'LegacyUse') {
        $priority = 'Low'; $action = 'Verify only. Allowed as legacy use after 2027; stop issuing new signatures with this key type.'
    }
    elseif ($y2029 -eq 'Deprecated') {
        $priority = 'Medium'; $action = 'Deprecated after 2028-12-31, disallowed after 2032. Plan migration to ML-DSA or ML-KEM.'
    }
    else {
        $priority = 'Info'; $action = 'No change required under the current schedule.'
    }

    # A P-256 CA key affects every certificate it issues, and the Chrome date comes before the NIST cutoff.
    if ($IsCertificateAuthority -and $curveName -eq 'P-256' -and -not $expired -and $priority -in @('Low', 'Medium')) {
        $priority = 'High'
        $action = 'CA key on P-256. Plan a new CA hierarchy on P-384, RSA 3072 or ML-DSA before 2027-03-15 for browser-facing chains, and before 2027-12-31 for everything else.'
    }

    [pscustomobject]@{
        StatusNow       = $now
        Status2028      = $y2028
        Status2029      = $y2029
        Priority        = $priority
        Action          = $action
        Notes           = ($notes -join ' ')
        NormalizedCurve = $curveName
    }
}
