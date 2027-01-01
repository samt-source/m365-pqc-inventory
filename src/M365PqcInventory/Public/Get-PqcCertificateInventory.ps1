function Get-PqcCertificateInventory {
    <#
    .SYNOPSIS
    Inventories certificate files and, on Windows, certificate stores.
    .PARAMETER Path
    Files or folders. Reads .cer, .crt, .der, .pem. Folders are searched recursively.
    .PARAMETER Store
    Windows certificate store paths, for example Cert:\LocalMachine\My or Cert:\CurrentUser\My.
    Certificates in trust stores (Root, AuthRoot, CA, TrustedPublisher, TrustedPeople, Disallowed)
    without a private key are assessed as Verify.
    #>
    [CmdletBinding()]
    param(
        [string[]]$Path,
        [string[]]$Store,
        [datetime]$AsOf = (Get-Date)
    )

    $X509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]
    $found = New-Object System.Collections.Generic.List[object]

    foreach ($p in $Path) {
        $files = if (Test-Path $p -PathType Container) {
            Get-ChildItem -Path $p -Recurse -File -Include *.cer, *.crt, *.der, *.pem -ErrorAction SilentlyContinue
        }
        else { Get-Item -Path $p -ErrorAction SilentlyContinue }

        foreach ($f in $files) {
            try {
                $text = $null
                try { $text = [IO.File]::ReadAllText($f.FullName) } catch { }
                if ($text -and $text -match '-----BEGIN CERTIFICATE-----') {
                    $col = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
                    $col.ImportFromPem($text)
                    foreach ($c in $col) { $found.Add(@{ Cert = $c; Location = "File: $($f.FullName)" }) }
                }
                else {
                    $found.Add(@{ Cert = $X509::new([IO.File]::ReadAllBytes($f.FullName)); Location = "File: $($f.FullName)" })
                }
            }
            catch { Write-Warning "Skipped $($f.FullName): $($_.Exception.Message)" }
        }
    }

    foreach ($s in $Store) {
        if (-not $IsWindows) { Write-Warning "Certificate stores are only available on Windows. Skipped $s."; continue }
        Get-ChildItem -Path $s -ErrorAction SilentlyContinue | Where-Object { $_ -is $X509 } | ForEach-Object {
            $found.Add(@{ Cert = $_; Location = "Store: $s"; TrustStore = ($s -match '\\(Root|AuthRoot|CA|TrustedPublisher|TrustedPeople|Disallowed)\\?$') })
        }
    }

    foreach ($entry in $found) {
        $ki = Get-PqcCertificateKeyInfo -Certificate $entry.Cert
        $use = Resolve-PqcCertificateUse -KeyInfo $ki -TrustStore ([bool]$entry.TrustStore)
        $name = $ki.DisplayName
        New-PqcFinding -Source 'Certificate' -Location $entry.Location -Name $name -Identifier $ki.Thumbprint `
            -Algorithm $ki.Algorithm -KeySize $ki.KeySize -Curve $ki.Curve -Use $use -ExpiresOn $ki.NotAfter `
            -IsCertificateAuthority $ki.IsCertificateAuthority `
            -Detail "Subject $($ki.Subject). Signed with $($ki.SignatureAlgorithm). Private key present: $($ki.HasPrivateKey)." -AsOf $AsOf
    }
}
