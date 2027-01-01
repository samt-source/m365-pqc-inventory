@{
    RootModule        = 'M365PqcInventory.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = '5b8f4c2e-7d1a-4e6b-9c3f-2a0d8e1b6f47'
    Author            = 'Sam Timothy'
    CompanyName       = 'Sysfleet Consulting LLC'
    Copyright         = '(c) 2026 Sam Timothy. MIT License.'
    Description       = 'Read only inventory of quantum vulnerable keys and certificates in Entra ID, Azure Key Vault, certificate files and stores, and TLS endpoints, assessed against the NIST post-quantum transition schedule.'
    PowerShellVersion = '7.2'
    FunctionsToExport = @('Invoke-PqcInventory', 'Get-PqcEntraInventory', 'Get-PqcKeyVaultInventory', 'Get-PqcCertificateInventory', 'Get-PqcTlsEndpointInventory', 'Get-PqcStatus', 'Get-PqcAssessment')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags       = @('PQC', 'PostQuantum', 'Cryptography', 'EntraID', 'KeyVault', 'Microsoft365', 'NIST', 'Inventory')
            LicenseUri = 'https://github.com/samt-source/m365-pqc-inventory/blob/main/LICENSE'
            ProjectUri = 'https://github.com/samt-source/m365-pqc-inventory'
        }
    }
}
