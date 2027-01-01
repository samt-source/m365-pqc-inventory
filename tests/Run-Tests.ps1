# Self-contained tests. No Pester needed: pwsh ./tests/Run-Tests.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'src/M365PqcInventory/M365PqcInventory.psd1') -Force

$script:pass = 0; $script:fail = 0
function Assert-Equal($Actual, $Expected, $Label) {
    if ("$Actual" -eq "$Expected") { $script:pass++; Write-Host "PASS  $Label" -ForegroundColor Green }
    else { $script:fail++; Write-Host "FAIL  $Label  expected [$Expected] got [$Actual]" -ForegroundColor Red }
}

$d2026 = [datetime]'2026-12-31'; $d2028 = [datetime]'2028-06-01'; $d2030 = [datetime]'2030-01-01'; $d2033 = [datetime]'2033-06-01'

Write-Host "`n== Classifier: NIST timeline rows ==" -ForegroundColor Cyan
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve P-256 -Use Sign -AsOf $d2026) 'Deprecated' 'ECDSA P-256 sign, 2026'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve P-256 -Use Sign -AsOf $d2028) 'Disallowed' 'ECDSA P-256 sign, 2028'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve P-256 -Use Verify -AsOf $d2028) 'LegacyUse' 'ECDSA P-256 verify, 2028'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve nistP256 -Use Sign -AsOf $d2026) 'Deprecated' 'Curve alias nistP256'
Assert-Equal (Get-PqcStatus -Algorithm EdDSA -Curve Ed25519 -Use Sign -AsOf $d2028) 'Disallowed' 'Ed25519 sign, 2028'
Assert-Equal (Get-PqcStatus -Algorithm EdDSA -Curve Ed448 -Use Sign -AsOf $d2026) 'Acceptable' 'Ed448 sign, 2026'
Assert-Equal (Get-PqcStatus -Algorithm ECDH -Curve P-256 -Use KeyEstablishment -AsOf $d2028) 'Disallowed' 'ECDH P-256 new keys, 2028'
Assert-Equal (Get-PqcStatus -Algorithm ECDH -Curve P-256 -Use Recompute -AsOf $d2028) 'LegacyUse' 'ECDH P-256 recompute, 2028'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve P-384 -Use Sign -AsOf $d2028) 'Acceptable' 'P-384 sign, 2028'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve P-384 -Use Sign -AsOf $d2030) 'Deprecated' 'P-384 sign, 2030'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve P-384 -Use Sign -AsOf $d2033) 'Disallowed' 'P-384 sign, 2033'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve P-384 -Use Verify -AsOf $d2033) 'LegacyUse' 'P-384 verify, 2033'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve K-409 -Use Sign -AsOf $d2026) 'Deprecated' 'K-409 sign, 2026'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve K-409 -Use Sign -AsOf $d2030) 'Deprecated' 'K-409 sign, 2030'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve P-192 -Use Sign -AsOf $d2026) 'Disallowed' 'P-192 sign'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Curve secp256k1 -Use Sign -AsOf $d2026) 'NotApproved' 'secp256k1 is not a NIST curve'
Assert-Equal (Get-PqcStatus -Algorithm RSA -KeySize 2048 -Use Sign -AsOf $d2026) 'Acceptable' 'RSA 2048 sign, 2026'
Assert-Equal (Get-PqcStatus -Algorithm RSA -KeySize 3072 -Use Sign -AsOf $d2030) 'Deprecated' 'RSA 3072 sign, 2030'
Assert-Equal (Get-PqcStatus -Algorithm RSA -KeySize 4096 -Use Sign -AsOf $d2033) 'Disallowed' 'RSA 4096 sign, 2033'
Assert-Equal (Get-PqcStatus -Algorithm RSA -KeySize 1024 -Use Sign -AsOf $d2026) 'Disallowed' 'RSA 1024 sign'
Assert-Equal (Get-PqcStatus -Algorithm RSA -KeySize 1024 -Use Verify -AsOf $d2026) 'LegacyUse' 'RSA 1024 verify'
Assert-Equal (Get-PqcStatus -Algorithm DSA -KeySize 2048 -Use Sign -AsOf $d2026) 'Disallowed' 'DSA sign'
Assert-Equal (Get-PqcStatus -Algorithm DH -KeySize 1024 -Use KeyEstablishment -AsOf $d2026) 'Disallowed' 'FFDH small group'
Assert-Equal (Get-PqcStatus -Algorithm ML-DSA -Use Sign -AsOf $d2033) 'Acceptable' 'ML-DSA'
Assert-Equal (Get-PqcStatus -Algorithm ECDSA -Use Sign -AsOf $d2026) 'Unknown' 'EC without curve'

Write-Host "`n== Assessment priorities ==" -ForegroundColor Cyan
Assert-Equal (Get-PqcAssessment -Algorithm ECDSA -Curve P-256 -Use Sign -ExpiresOn ([datetime]'2029-01-01') -AsOf $d2026).Priority 'High' 'P-256 signing key valid past 2027'
Assert-Equal (Get-PqcAssessment -Algorithm ECDSA -Curve P-256 -Use Sign -ExpiresOn ([datetime]'2027-06-01') -AsOf $d2026).Priority 'Medium' 'P-256 key that expires in 2027'
Assert-Equal (Get-PqcAssessment -Algorithm ECDSA -Curve P-256 -Use Verify -AsOf $d2026).Priority 'Low' 'P-256 verify only'
Assert-Equal (Get-PqcAssessment -Algorithm RSA -KeySize 2048 -Use Sign -AsOf $d2026).Priority 'Medium' 'RSA 2048'
Assert-Equal (Get-PqcAssessment -Algorithm DSA -Use Sign -AsOf $d2026).Priority 'Critical' 'DSA signing'
Assert-Equal (Get-PqcAssessment -Algorithm DSA -Use Verify -AsOf $d2026).Priority 'High' 'DSA verify only'
Assert-Equal (Get-PqcAssessment -Algorithm RSA -KeySize 2048 -Use Sign -ExpiresOn ([datetime]'2025-01-01') -AsOf $d2026).Priority 'Info' 'Expired'
Assert-Equal ((Get-PqcAssessment -Algorithm ECDSA -Curve P-256 -Use Sign -IsCertificateAuthority $true -AsOf $d2026).Notes -match 'Chrome') 'True' 'P-256 CA note'

Write-Host "`n== Certificate parsing ==" -ForegroundColor Cyan
$fx = Join-Path $PSScriptRoot 'fixtures'
$tmp = Join-Path ([IO.Path]::GetTempPath()) "pqc-tests-$PID"; $null = New-Item -ItemType Directory $tmp -Force
$X = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]
function New-TestCert([string]$Name, $Key, [bool]$Ca, $Usage, [int]$Days) {
    $dn = "CN=$Name"
    $req = if ($Key -is [System.Security.Cryptography.RSA]) {
        [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($dn, $Key, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } else { [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($dn, $Key, 'SHA256') }
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($Ca, $false, 0, $true))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($Usage, $true))
    $c = $req.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays($Days))
    [IO.File]::WriteAllText((Join-Path $tmp "$Name.pem"), $c.ExportCertificatePem())
    $c
}
$null = New-TestCert 'rsa2048-leaf' ([System.Security.Cryptography.RSA]::Create(2048)) $false $X::DigitalSignature 800
$null = New-TestCert 'rsa1024-leaf' ([System.Security.Cryptography.RSA]::Create(1024)) $false $X::DigitalSignature 800
$null = New-TestCert 'p256-ca' ([System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)) $true ($X::KeyCertSign -bor $X::CrlSign) 3650
$p256leaf = New-TestCert 'p256-leaf' ([System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)) $false $X::DigitalSignature 800
$null = New-TestCert 'p384-leaf' ([System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP384)) $false $X::DigitalSignature 800
$null = New-TestCert 'rsa3072-kex' ([System.Security.Cryptography.RSA]::Create(3072)) $false $X::KeyEncipherment 800
Copy-Item (Join-Path $fx '*.pem') $tmp

$res = Get-PqcCertificateInventory -Path $tmp -AsOf $d2026
$by = @{}; foreach ($r in $res) { $by[$r.Name] = $r }
Assert-Equal $res.Count 10 'Ten certificates read'
Assert-Equal ($by.ContainsKey('Legacy Corp')) 'True' 'Name falls back to O when there is no CN'
$legacy = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem((Get-Content (Join-Path $fx 'legacy-v1-root.pem') -Raw))
$mod = Get-Module M365PqcInventory
$useFile = & $mod { param($c) Resolve-PqcCertificateUse -KeyInfo (Get-PqcCertificateKeyInfo -Certificate $c) } $legacy
$useStore = & $mod { param($c) Resolve-PqcCertificateUse -KeyInfo (Get-PqcCertificateKeyInfo -Certificate $c) -TrustStore $true } $legacy
Assert-Equal $useFile 'Unknown' 'Version 1 root in a file stays Unknown (treated as Sign)'
Assert-Equal $useStore 'Verify' 'Version 1 root in a trust store is Verify'
Assert-Equal (& $mod { param($c) (Get-PqcCertificateKeyInfo -Certificate $c).IsCertificateAuthority } $legacy) 'False' 'Version 1 root has no basic constraints'
Assert-Equal "$($by['rsa2048-leaf'].Algorithm) $($by['rsa2048-leaf'].KeySize)" 'RSA 2048' 'RSA 2048 parsed'
Assert-Equal $by['rsa1024-leaf'].Priority 'Critical' 'RSA 1024 signing is Critical'
Assert-Equal $by['p256-leaf'].Curve 'P-256' 'P-256 curve parsed'
Assert-Equal $by['p256-leaf'].Priority 'High' 'P-256 leaf valid past 2027 is High'
Assert-Equal ($by['p256-ca'].Notes -match 'Chrome') 'True' 'P-256 CA flagged for Chrome distrust'
Assert-Equal $by['p256-ca'].Priority 'High' 'P-256 CA raised to High'
Assert-Equal $by['p384-leaf'].Curve 'P-384' 'P-384 curve parsed'
Assert-Equal $by['p384-leaf'].Priority 'Medium' 'P-384 is Medium'
Assert-Equal $by['rsa3072-kex'].Use 'KeyEstablishment' 'Key encipherment maps to key establishment'
Assert-Equal "$($by['ed25519-test'].Algorithm) $($by['ed25519-test'].Curve)" 'EdDSA Ed25519' 'Ed25519 parsed'
Assert-Equal $by['dsa-test'].Priority 'Critical' 'DSA is Critical'
Assert-Equal $by['secp256k1-test'].StatusNow 'NotApproved' 'secp256k1 flagged'

Write-Host "`n== Entra collector with a mocked Graph ==" -ForegroundColor Cyan
$b64 = [Convert]::ToBase64String($p256leaf.RawData)
$thumb = $p256leaf.Thumbprint
function global:Get-MgContext { [pscustomobject]@{ Account = 'test' } }
function global:Invoke-MgGraphRequest {
    param($Method, $Uri, $OutputType)
    if ($Uri -match '/applications\?') {
        return [pscustomobject]@{ value = @(
            [pscustomobject]@{ id = 'a1'; appId = '1111'; displayName = 'Payroll connector'; keyCredentials = @([pscustomobject]@{ keyId = 'k1' }) },
            [pscustomobject]@{ id = 'a2'; appId = '2222'; displayName = 'No certs'; keyCredentials = @() }) }
    }
    if ($Uri -match '/applications/a1\?') {
        return [pscustomobject]@{ keyCredentials = @([pscustomobject]@{
            customKeyIdentifier = $thumb; displayName = 'CN=p256-leaf'; endDateTime = '2029-03-01T00:00:00Z'
            type = 'AsymmetricX509Cert'; usage = 'Verify'; key = $b64 }) }
    }
    if ($Uri -match '/servicePrincipals\?') {
        return [pscustomobject]@{ value = @([pscustomobject]@{ id = 's1'; appId = '3333'; displayName = 'SAML app'; keyCredentials = @([pscustomobject]@{ keyId = 'k2' }); preferredTokenSigningKeyThumbprint = 'ABC' }) }
    }
    if ($Uri -match '/servicePrincipals/s1\?') {
        return [pscustomobject]@{ keyCredentials = @(
            [pscustomobject]@{ customKeyIdentifier = 'ABC'; displayName = 'CN=SAML'; endDateTime = '2029-01-01T00:00:00Z'; type = 'AsymmetricX509Cert'; usage = 'Sign'; key = $null },
            [pscustomobject]@{ customKeyIdentifier = 'ABC'; displayName = 'CN=SAML'; endDateTime = '2029-01-01T00:00:00Z'; type = 'AsymmetricX509Cert'; usage = 'Verify'; key = $null }) }
    }
    throw "Unexpected URI $Uri"
}
$e = @(Get-PqcEntraInventory -IncludeServicePrincipals -AsOf $d2026)
Assert-Equal $e.Count 2 'One app cert and one deduplicated SAML cert'
Assert-Equal "$($e[0].Algorithm) $($e[0].Curve) $($e[0].Priority)" 'ECDSA P-256 High' 'App certificate assessed'
Assert-Equal $e[1].Priority 'Review' 'Missing key bytes go to Review'
Assert-Equal ($e[1].Notes -match 'Active SAML token signing') 'True' 'Active SAML signing cert noted'

Write-Host "`n== Report ==" -ForegroundColor Cyan
$out = Join-Path $tmp 'report'
$null = Invoke-PqcInventory -CertificatePath $tmp -OutputPath $out -AsOf $d2026 6>$null
Assert-Equal (Test-Path (Join-Path $out 'pqc-inventory.csv')) 'True' 'CSV written'
Assert-Equal (Test-Path (Join-Path $out 'pqc-inventory.html')) 'True' 'HTML written'
Assert-Equal ((Get-Content (Join-Path $out 'pqc-inventory.json') -Raw | ConvertFrom-Json).Findings.Count) 10 'JSON has all findings'

Remove-Item function:global:Invoke-MgGraphRequest, function:global:Get-MgContext
Write-Host "`n$($script:pass) passed, $($script:fail) failed"
if ($env:PQC_KEEP_REPORT) { Write-Host "Report kept at $out" } else { Remove-Item $tmp -Recurse -Force }
if ($script:fail -gt 0) { exit 1 }
