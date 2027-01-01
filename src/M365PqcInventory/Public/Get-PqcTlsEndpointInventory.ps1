function Get-PqcTlsEndpointInventory {
    <#
    .SYNOPSIS
    Connects to TLS endpoints and inventories the server certificate and its issuing CAs.
    .PARAMETER Endpoint
    host or host:port. Port defaults to 443.
    .NOTES
    Use it on endpoints you own or manage: SharePoint custom domains, Power Pages sites,
    on-premises data gateway hosts, ADFS, App Service and API Management endpoints.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Endpoint,
        [int]$TimeoutMs = 10000,
        [datetime]$AsOf = (Get-Date)
    )

    foreach ($ep in $Endpoint) {
        $hostName, $port = $ep -split ':', 2
        if (-not $port) { $port = 443 }
        $client = $null; $ssl = $null
        try {
            $client = [System.Net.Sockets.TcpClient]::new()
            if (-not $client.ConnectAsync($hostName, [int]$port).Wait($TimeoutMs)) { throw 'Connection timed out.' }
            $chainCerts = New-Object System.Collections.Generic.List[object]
            $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
                param($sender, $cert, $chain, $errors)
                foreach ($el in $chain.ChainElements) { $chainCerts.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($el.Certificate)) }
                return $true   # inventory only: collect the chain even if it does not validate
            }.GetNewClosure()
            $ssl = [System.Net.Security.SslStream]::new($client.GetStream(), $false, $callback)
            $ssl.AuthenticateAsClient($hostName)
            $suite = "$($ssl.SslProtocol), $($ssl.NegotiatedCipherSuite)"

            $i = 0
            foreach ($c in $chainCerts) {
                $ki = Get-PqcCertificateKeyInfo -Certificate $c
                $role = if ($i -eq 0) { 'Server certificate' } elseif ($c.Subject -eq $c.Issuer) { 'Root CA' } else { 'Intermediate CA' }
                $use = if ($role -eq 'Root CA') { 'Verify' } else { 'Sign' }
                New-PqcFinding -Source 'TLS endpoint' -Location "$($hostName):$port" -Name "$role`: $($ki.Subject)" -Identifier $ki.Thumbprint `
                    -Algorithm $ki.Algorithm -KeySize $ki.KeySize -Curve $ki.Curve -Use $use -ExpiresOn $ki.NotAfter `
                    -IsCertificateAuthority ($i -gt 0) -Detail "Negotiated $suite." -AsOf $AsOf
                $i++
            }
        }
        catch {
            Write-Warning "Could not read $($hostName):$port. $($_.Exception.Message)"
        }
        finally {
            if ($ssl) { $ssl.Dispose() }
            if ($client) { $client.Dispose() }
        }
    }
}
