$ErrorActionPreference = 'Stop'
foreach ($folder in 'Private', 'Public') {
    Get-ChildItem -Path (Join-Path $PSScriptRoot $folder) -Filter *.ps1 | ForEach-Object { . $_.FullName }
}
Export-ModuleMember -Function @(
    'Invoke-PqcInventory',
    'Get-PqcEntraInventory',
    'Get-PqcKeyVaultInventory',
    'Get-PqcCertificateInventory',
    'Get-PqcTlsEndpointInventory',
    'Get-PqcStatus',
    'Get-PqcAssessment'
)
