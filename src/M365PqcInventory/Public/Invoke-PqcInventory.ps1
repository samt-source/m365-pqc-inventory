function Invoke-PqcInventory {
    <#
    .SYNOPSIS
    Runs the selected scans and writes CSV, JSON and HTML reports.
    .EXAMPLE
    Connect-MgGraph -Scopes Application.Read.All
    Connect-AzAccount
    Invoke-PqcInventory -Entra -IncludeServicePrincipals -KeyVault -TlsEndpoint contoso.sharepoint.com -OutputPath .\report
    #>
    [CmdletBinding()]
    param(
        [switch]$Entra,
        [switch]$IncludeServicePrincipals,
        [switch]$KeyVault,
        [string[]]$VaultName,
        [switch]$AllSubscriptions,
        [string[]]$CertificatePath,
        [string[]]$CertificateStore,
        [string[]]$TlsEndpoint,
        [string]$OutputPath = (Join-Path (Get-Location) "pqc-inventory-$(Get-Date -Format yyyyMMdd-HHmm)"),
        [datetime]$AsOf = (Get-Date)
    )

    $findings = New-Object System.Collections.Generic.List[object]
    if ($Entra) { Get-PqcEntraInventory -IncludeServicePrincipals:$IncludeServicePrincipals -AsOf $AsOf | ForEach-Object { $findings.Add($_) } }
    if ($KeyVault) { Get-PqcKeyVaultInventory -VaultName $VaultName -AllSubscriptions:$AllSubscriptions -AsOf $AsOf | ForEach-Object { $findings.Add($_) } }
    if ($CertificatePath -or $CertificateStore) { Get-PqcCertificateInventory -Path $CertificatePath -Store $CertificateStore -AsOf $AsOf | ForEach-Object { $findings.Add($_) } }
    if ($TlsEndpoint) { Get-PqcTlsEndpointInventory -Endpoint $TlsEndpoint -AsOf $AsOf | ForEach-Object { $findings.Add($_) } }

    if ($findings.Count -eq 0) { Write-Warning 'Nothing found. Pick at least one scan: -Entra, -KeyVault, -CertificatePath, -CertificateStore, -TlsEndpoint.' }

    $order = @{ Critical = 0; High = 1; Review = 2; Medium = 3; Low = 4; Info = 5 }
    $sorted = $findings | Sort-Object @{ Expression = { $order[$_.Priority] } }, ExpiresOn

    $null = New-Item -ItemType Directory -Path $OutputPath -Force
    $csv = Join-Path $OutputPath 'pqc-inventory.csv'
    $json = Join-Path $OutputPath 'pqc-inventory.json'
    $html = Join-Path $OutputPath 'pqc-inventory.html'
    $sorted | Export-Csv -Path $csv -NoTypeInformation -Encoding utf8
    [pscustomobject]@{
        GeneratedOn = (Get-Date).ToString('o')
        AssessedAsOf = $AsOf.ToString('yyyy-MM-dd')
        Tool = "M365PqcInventory $((Get-Module M365PqcInventory).Version)"
        Findings = @($sorted)
    } | ConvertTo-Json -Depth 5 | Set-Content -Path $json -Encoding utf8
    ConvertTo-PqcHtmlReport -Findings $sorted -AsOf $AsOf | Set-Content -Path $html -Encoding utf8

    Write-Host "Findings: $($findings.Count). Reports written to $OutputPath"
    $sorted | Group-Object Priority | Sort-Object { $order[$_.Name] } | ForEach-Object { Write-Host ("  {0,-9} {1}" -f $_.Name, $_.Count) }
    $sorted
}

function ConvertTo-PqcHtmlReport {
    param($Findings, [datetime]$AsOf)
    $enc = { param($s) [System.Net.WebUtility]::HtmlEncode("$s") }
    $counts = @{}
    foreach ($f in $Findings) { $counts[$f.Priority] = 1 + [int]$counts[$f.Priority] }
    $tiles = foreach ($p in 'Critical', 'High', 'Review', 'Medium', 'Low', 'Info') {
        "<div class='tile p-$p'><div class='n'>$([int]$counts[$p])</div><div>$p</div></div>"
    }
    $rows = foreach ($f in $Findings) {
        "<tr><td><span class='pill p-$($f.Priority)'>$($f.Priority)</span></td><td>$(& $enc $f.Source)</td><td>$(& $enc $f.Location)</td><td>$(& $enc $f.Name)</td>" +
        "<td>$(& $enc $f.Algorithm) $(& $enc $f.KeySize) $(& $enc $f.Curve)</td><td>$(& $enc $f.Use)</td><td>$(& $enc $f.ExpiresOn)</td>" +
        "<td>$(& $enc $f.StatusNow)</td><td>$(& $enc $f.Status2028)</td><td>$(& $enc $f.Status2029)</td><td>$(& $enc $f.Action) $(& $enc $f.Notes)</td></tr>"
    }
@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>PQC inventory</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1b1b}
h1{font-size:22px;margin:0 0 4px} .sub{color:#555;margin-bottom:16px}
.tiles{display:flex;gap:10px;margin:12px 0 20px;flex-wrap:wrap}
.tile{border-radius:6px;padding:10px 16px;min-width:90px;border:1px solid #ddd}.tile .n{font-size:24px;font-weight:600}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid #e5e5e5;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f4f4f4;position:sticky;top:0}
.pill{padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600}
.p-Critical{background:#fde7e9;color:#a4262c}.p-High{background:#fff4ce;color:#8a5300}.p-Review{background:#e8e8ff;color:#3b3a8f}
.p-Medium{background:#eef6fc;color:#005a9e}.p-Low{background:#f3f2f1;color:#444}.p-Info{background:#f1faf1;color:#107c10}
.foot{margin-top:20px;font-size:12px;color:#555}
</style></head><body>
<h1>Post-quantum cryptography inventory</h1>
<div class="sub">Assessed as of $($AsOf.ToString('yyyy-MM-dd')). Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm'). $($Findings.Count) findings.</div>
<div class="tiles">$($tiles -join '')</div>
<table><thead><tr><th>Priority</th><th>Source</th><th>Location</th><th>Name</th><th>Key</th><th>Use</th><th>Expires</th><th>Now</th><th>2028</th><th>2029 to 2032</th><th>Action</th></tr></thead>
<tbody>$($rows -join "`n")</tbody></table>
<div class="foot">Statuses follow the NIST crypto transitions timelines (csrc.nist.gov/projects/crypto-transitions/timelines) and the December 2026 NIST schedule.
This report is an inventory aid, not a compliance determination. Check each finding against your own requirements.</div>
</body></html>
"@
}
