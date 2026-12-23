# AAP-PQC: "before" state for Windows - IIS with an RSA-2048 certificate on 443, hybrid ML-KEM groups off.
param([string]$DnsName, [string]$IpAddress, [string]$OrgName)
$ErrorActionPreference = 'Stop'
Import-Module WebAdministration
$changed = $false
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'AAP-PQC demo (RSA)' } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -DnsName $DnsName, $IpAddress -CertStoreLocation Cert:\LocalMachine\My `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -FriendlyName 'AAP-PQC demo (RSA)' `
        -Subject "CN=$DnsName, O=$OrgName" -NotAfter (Get-Date).AddYears(1)
    $changed = $true
}
if (-not (Get-WebBinding -Name 'Default Web Site' -Protocol https -Port 443 -ErrorAction SilentlyContinue)) {
    New-WebBinding -Name 'Default Web Site' -Protocol https -Port 443 -IPAddress '*'
    $changed = $true
}
$b = Get-WebBinding -Name 'Default Web Site' -Protocol https -Port 443
if ($b.certificateHash -ne $cert.Thumbprint) {
    $b.AddSslCertificate($cert.Thumbprint, 'my')
    $changed = $true
}
if (-not (Get-NetFirewallRule -DisplayName 'AAP-PQC HTTPS 443' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'AAP-PQC HTTPS 443' -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow | Out-Null
    $changed = $true
}
$page = 'C:\inetpub\wwwroot\index.html'
Set-Content -Path $page -Value "<html><body><h1>$OrgName - Windows Server 2025 (IIS / Schannel)</h1><p>AAP-PQC demo service</p></body></html>"
# Get-TlsEccCurve emits its list as ONE object; ForEach-Object unrolls it into the group names
$on = @(Get-TlsEccCurve | ForEach-Object { $_ })
foreach ($g in @('X25519_MLKEM768', 'SecP256r1_MLKEM768', 'SecP384r1_MLKEM1024')) {
    if ($on -contains $g) { Disable-TlsEccCurve -Name $g; $changed = $true }
}
if ($changed) { & iisreset.exe /restart | Out-Null }
$Ansible.Changed = $changed
$Ansible.Result = [ordered]@{ thumbprint = $cert.Thumbprint; curves = @(Get-TlsEccCurve | ForEach-Object { $_ }) }
