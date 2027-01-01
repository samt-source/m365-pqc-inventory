function Get-PqcKeyVaultInventory {
    <#
    .SYNOPSIS
    Inventories keys and certificates in Azure Key Vault.
    .DESCRIPTION
    Read only. Needs Az.Accounts and Az.KeyVault, a signed-in context (Connect-AzAccount),
    Reader on the vaults and data plane list/get permission on keys and certificates
    (for example the Key Vault Reader role with Azure RBAC).
    .PARAMETER VaultName
    Vaults to scan. If omitted, every vault in the current subscription is scanned.
    .PARAMETER AllSubscriptions
    Scan every subscription the signed-in account can see.
    #>
    [CmdletBinding()]
    param(
        [string[]]$VaultName,
        [switch]$AllSubscriptions,
        [datetime]$AsOf = (Get-Date)
    )

    foreach ($m in 'Az.Accounts', 'Az.KeyVault') {
        if (-not (Get-Module -ListAvailable $m)) { throw "$m is not installed. Run: Install-Module $m" }
    }
    if (-not (Get-AzContext)) { throw 'Not signed in. Run: Connect-AzAccount' }

    $subs = if ($AllSubscriptions) { Get-AzSubscription | Where-Object State -eq 'Enabled' } else { @((Get-AzContext).Subscription) }

    foreach ($sub in $subs) {
        if ($AllSubscriptions) { $null = Set-AzContext -SubscriptionId $sub.Id }
        $vaults = if ($VaultName) { $VaultName | ForEach-Object { Get-AzKeyVault -VaultName $_ } } else { Get-AzKeyVault }

        foreach ($v in $vaults) {
            $loc = "Key Vault: $($v.VaultName) (subscription $($sub.Name))"

            try { $keys = Get-AzKeyVaultKey -VaultName $v.VaultName -ErrorAction Stop }
            catch { Write-Warning "Cannot list keys in $($v.VaultName): $($_.Exception.Message)"; $keys = @() }
            foreach ($item in $keys) {
                if ($item.PSObject.Properties['Managed'] -and $item.Managed) { continue }   # backing key of a certificate, reported with the certificate
                $k = Get-AzKeyVaultKey -VaultName $v.VaultName -Name $item.Name
                $jwk = $k.Key
                $kty = "$($jwk.KeyType)$($jwk.Kty)"
                $alg = if ($kty -match '^EC') { 'ECDSA' } elseif ($kty -match '^RSA') { 'RSA' } else { $kty }
                $size = if ($k.PSObject.Properties['KeySize'] -and $k.KeySize) { $k.KeySize } elseif ($jwk.N) { $jwk.N.Length * 8 } else { $null }
                # Key Vault returns no key size for EC keys: take it from the curve.
                if (-not $size -and $jwk.CurveName) {
                    $size = switch -Regex ("$($jwk.CurveName)") { '256' { 256 } '384' { 384 } '521' { 521 } default { $null } }
                }
                $ops = @($jwk.KeyOps)
                $use = if ($ops -contains 'sign') { 'Sign' } elseif ($ops -match 'wrapKey|encrypt') { 'KeyEstablishment' } elseif ($ops -contains 'verify') { 'Verify' } else { 'Unknown' }
                New-PqcFinding -Source 'Azure Key Vault' -Location $loc -Name "key/$($item.Name)" -Identifier $k.Id `
                    -Algorithm $alg -KeySize $size -Curve $jwk.CurveName -Use $use -ExpiresOn $k.Expires `
                    -Detail "Key type $kty, operations: $($ops -join ', ')." -AsOf $AsOf
            }

            try { $certs = Get-AzKeyVaultCertificate -VaultName $v.VaultName -ErrorAction Stop }
            catch { Write-Warning "Cannot list certificates in $($v.VaultName): $($_.Exception.Message)"; $certs = @() }
            foreach ($item in $certs) {
                $c = Get-AzKeyVaultCertificate -VaultName $v.VaultName -Name $item.Name
                if (-not $c.Certificate) { continue }
                $ki = Get-PqcCertificateKeyInfo -Certificate $c.Certificate
                $use = Resolve-PqcCertificateUse -KeyInfo $ki -Hint $(if ($ki.KeyUsage) { $null } else { 'Sign' })
                New-PqcFinding -Source 'Azure Key Vault' -Location $loc -Name "certificate/$($item.Name)" -Identifier $ki.Thumbprint `
                    -Algorithm $ki.Algorithm -KeySize $ki.KeySize -Curve $ki.Curve -Use $use -ExpiresOn $ki.NotAfter `
                    -IsCertificateAuthority $ki.IsCertificateAuthority -Detail "Subject $($ki.Subject)." -AsOf $AsOf
            }
        }
    }
}
