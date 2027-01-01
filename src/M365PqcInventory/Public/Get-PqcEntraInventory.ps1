function Get-PqcEntraInventory {
    <#
    .SYNOPSIS
    Inventories certificate credentials on Entra ID app registrations and service principals.
    .DESCRIPTION
    Read only. Needs the Microsoft.Graph.Authentication module and a connection with
    Application.Read.All, for example: Connect-MgGraph -Scopes Application.Read.All
    App registration certificates are used by the app to sign client assertions, so they are
    assessed as Sign. Service principal certificates with usage Sign are SAML token signing keys.
    .PARAMETER IncludeServicePrincipals
    Also scan enterprise applications (service principals), including SAML signing certificates.
    #>
    [CmdletBinding()]
    param(
        [switch]$IncludeServicePrincipals,
        [datetime]$AsOf = (Get-Date)
    )

    if (-not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
        throw 'Microsoft.Graph.Authentication is not installed. Run: Install-Module Microsoft.Graph.Authentication'
    }
    if (-not (Get-MgContext)) { throw 'Not connected. Run: Connect-MgGraph -Scopes Application.Read.All' }

    $targets = @(@{ Kind = 'Application'; Path = 'applications'; Select = 'id,appId,displayName,keyCredentials' })
    if ($IncludeServicePrincipals) {
        $targets += @{ Kind = 'ServicePrincipal'; Path = 'servicePrincipals'; Select = 'id,appId,displayName,keyCredentials,preferredTokenSigningKeyThumbprint' }
    }

    foreach ($t in $targets) {
        $uri = "https://graph.microsoft.com/v1.0/$($t.Path)?`$select=$($t.Select)&`$top=999"
        while ($uri) {
            $page = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject
            foreach ($obj in $page.value) {
                if (-not $obj.keyCredentials -or $obj.keyCredentials.Count -eq 0) { continue }
                # The key bytes are only returned when one object is read with $select=keyCredentials.
                $full = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
                    -Uri "https://graph.microsoft.com/v1.0/$($t.Path)/$($obj.id)?`$select=keyCredentials"
                $seen = @{}
                foreach ($kc in $full.keyCredentials) {
                    $thumb = "$($kc.customKeyIdentifier)"
                    if ($t.Kind -eq 'ServicePrincipal') {
                        # SAML signing certs appear twice (Sign and Verify) with the same thumbprint.
                        if ($seen.ContainsKey($thumb) -and $kc.usage -ne 'Sign') { continue }
                        $seen[$thumb] = $true
                    }
                    $location = "$($t.Kind): $($obj.displayName) (appId $($obj.appId))"
                    $use = 'Sign'
                    $detail = "Credential type $($kc.type), usage $($kc.usage)."
                    if ($t.Kind -eq 'ServicePrincipal' -and $obj.preferredTokenSigningKeyThumbprint -and $thumb -eq $obj.preferredTokenSigningKeyThumbprint) {
                        $detail += ' Active SAML token signing certificate.'
                    }

                    if ($kc.key) {
                        try {
                            $bytes = [Convert]::FromBase64String($kc.key)
                            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
                            $ki = Get-PqcCertificateKeyInfo -Certificate $cert
                            New-PqcFinding -Source 'Entra ID' -Location $location -Name $kc.displayName -Identifier $ki.Thumbprint `
                                -Algorithm $ki.Algorithm -KeySize $ki.KeySize -Curve $ki.Curve -Use $use -ExpiresOn $kc.endDateTime `
                                -IsCertificateAuthority $ki.IsCertificateAuthority -Detail $detail -AsOf $AsOf
                            continue
                        }
                        catch { $detail += " Could not parse key: $($_.Exception.Message)" }
                    }
                    New-PqcFinding -Source 'Entra ID' -Location $location -Name $kc.displayName -Identifier $thumb `
                        -Algorithm 'Unknown' -Use $use -ExpiresOn $kc.endDateTime -Detail "$detail Key bytes not returned." -AsOf $AsOf
                }
            }
            $uri = $page.'@odata.nextLink'
        }
    }
}
