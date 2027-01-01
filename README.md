# M365 PQC Inventory

A read only PowerShell module that finds quantum vulnerable keys and certificates in a Microsoft cloud tenant and tells you which ones the NIST post-quantum schedule affects first.

In December 2026 NIST brought its schedule forward. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are deprecated now and disallowed for new signatures and new key establishment after December 31, 2027. RSA and P-384 are deprecated after December 31, 2028. Quantum vulnerable public key algorithms are planned to be disallowed after December 31, 2032. The first step NIST, NSA and CISA recommend is an inventory: which systems create new signatures or keys with small curves, and which only verify old ones.

Most discovery tools look at servers and code. This module looks at the places a Microsoft 365 and Azure team actually owns:

| Scan | What it reads | Permission |
|---|---|---|
| `Get-PqcEntraInventory` | Certificate credentials on Entra ID app registrations, and with `-IncludeServicePrincipals` on enterprise apps, including SAML token signing certificates | Microsoft Graph `Application.Read.All` |
| `Get-PqcKeyVaultInventory` | Keys and certificates in Azure Key Vault, one or all subscriptions | Reader on the vault, plus list and get on keys and certificates (Key Vault Reader role or access policy) |
| `Get-PqcCertificateInventory` | Certificate files (`.cer`, `.crt`, `.der`, `.pem`) and, on Windows, certificate stores | File or store read access |
| `Get-PqcTlsEndpointInventory` | The server certificate and issuing CAs on TLS endpoints you manage, for example Power Pages sites, SharePoint custom domains, gateway hosts, ADFS, App Service | Network access to the endpoint |

Nothing is changed. Private keys are never read or exported.

## Install

Requires PowerShell 7.2 or later.

```powershell
git clone https://github.com/samt-source/m365-pqc-inventory
Import-Module ./m365-pqc-inventory/src/M365PqcInventory/M365PqcInventory.psd1

# Only for the scans you use
Install-Module Microsoft.Graph.Authentication   # Entra ID
Install-Module Az.Accounts, Az.KeyVault         # Key Vault
```

## Run

```powershell
Connect-MgGraph -Scopes Application.Read.All
Connect-AzAccount

Invoke-PqcInventory -Entra -IncludeServicePrincipals `
    -KeyVault -AllSubscriptions `
    -CertificatePath C:\certs `
    -TlsEndpoint contoso.powerappsportals.com, gateway01.contoso.com:443 `
    -OutputPath .\pqc-report
```

You get `pqc-inventory.csv`, `pqc-inventory.json` and `pqc-inventory.html`, sorted by priority. See [examples/sample-report](examples/sample-report) for a report made from the test certificates.

Each scan also runs on its own and returns objects you can pipe:

```powershell
Get-PqcEntraInventory -IncludeServicePrincipals | Where-Object Priority -in 'Critical','High'
```

Use `-AsOf` to see how the same estate looks on a later date, for example `-AsOf 2028-01-01`.

## How findings are assessed

Each key gets its NIST status today, in 2028 and in 2029 to 2032, based on its algorithm, size or curve, and use.

**Use** matters because the 2027 cutoff still allows verifying existing signatures:

- **Sign**: the key creates new signatures. App registration certificates (the app signs client assertions), SAML signing certificates, keys with the `sign` operation, certificates with the digital signature or certificate signing key usage.
- **KeyEstablishment**: the key encrypts or agrees new keys (`wrapKey`, `encrypt`, key encipherment).
- **Verify**: the key only checks old signatures, for example a trust anchor with no private key.
- **Unknown** is treated as Sign, the stricter case.

**Status rules** (from the NIST timelines page, signing and new key establishment):

| Key | Through 2027 | 2028 | 2029 to 2032 | 2033 on |
|---|---|---|---|---|
| P-224, P-256, Ed25519, K/B-233, K/B-283 | Deprecated | Disallowed | Disallowed | Disallowed |
| P-384, P-521, Ed448, RSA 2048 and up, safe prime FFDH 2048 and up | Acceptable | Acceptable | Deprecated | Disallowed |
| K/B-409, K/B-571 | Deprecated | Deprecated | Deprecated | Disallowed |
| RSA under 2048, P-192, DSA, FIPS 186 type FFDH | Disallowed | Disallowed | Disallowed | Disallowed |
| ML-DSA, SLH-DSA, ML-KEM, LMS, XMSS | Acceptable | Acceptable | Acceptable | Acceptable |

For verify only use, Disallowed becomes Legacy use. secp256k1 is reported as Not approved because it is not a NIST curve.

**Priority**:

| Priority | Meaning |
|---|---|
| Critical | Not allowed for this use today |
| High | Disallowed for new signatures or keys after 2027-12-31 and still valid then; any P-256 CA key; DSA used only for verification |
| Review | Algorithm or size could not be read |
| Medium | Deprecated after 2028, or a small curve key that expires before 2028 and only needs a different key type at renewal |
| Low | Verify only, allowed as legacy use |
| Info | Expired, or no change needed |

P-256 CA keys are raised to High because Chrome has announced distrust of ECDSA P-256 CA keys from March 15, 2027, and a CA key affects every certificate it issues.

## Limits

- This is an inventory aid, not a compliance ruling. Check findings against your own requirements.
- Version 0.1 was tested on Windows with PowerShell 7 against a live tenant: Entra ID app registrations and service principals, an Azure Key Vault with EC P-256 and RSA 2048 keys and a P-256 certificate, the CurrentUser and LocalMachine certificate stores, and TLS endpoints. Open an issue if a field comes back empty in your environment.
- Microsoft managed keys (for example Microsoft's own token signing keys) are not visible to tenants and are not reported.
- TLS scans report certificates, not key exchange groups. .NET does not expose the negotiated group.
- Power Platform specific stores (custom connector client certificates, on-premises data gateway certificates) are reached today through the file, store and TLS scans. Native collectors are on the roadmap.

## Tests

```powershell
pwsh ./tests/Run-Tests.ps1
```

The tests generate RSA, P-256, P-384 and CA certificates, use Ed25519, DSA, secp256k1 and version 1 root fixtures, and run the Entra scan against a mocked Graph. No tenant is needed.

## Roadmap

- Power Platform: custom connector certificates and on-premises data gateway hosts
- Intune certificate profiles (PKCS and SCEP)
- App Service and API Management certificates
- Key exchange group detection for TLS endpoints
- PowerShell Gallery release

## Sources

- NIST, Accelerating the cryptographic algorithm transition (December 2026): https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition
- NIST crypto transitions timelines: https://csrc.nist.gov/projects/crypto-transitions/timelines
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- NSA, CISA, NIST, ODNI and ONCD joint statement on post-quantum cryptography: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/
- Microsoft Graph keyCredential resource: https://learn.microsoft.com/graph/api/resources/keycredential

## License

MIT. See [LICENSE](LICENSE).

Author: Sam Timothy, Sysfleet Consulting LLC
