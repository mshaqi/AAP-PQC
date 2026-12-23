# AAP-PQC: turn on hybrid ML-KEM key exchange in Schannel (TLS 1.3), hybrid groups first.
param([string[]]$Groups, [bool]$CheckOnly = $false)
$ErrorActionPreference = 'Stop'
$before = @(Get-TlsEccCurve)
$want = $true
for ($i = 0; $i -lt $Groups.Count; $i++) {
    if ($before.Count -le $i -or $before[$i] -ne $Groups[$i]) { $want = $false }
}
$changed = $false
if (-not $want -and -not $CheckOnly) {
    $pos = 0
    foreach ($g in $Groups) {
        Disable-TlsEccCurve -Name $g -ErrorAction SilentlyContinue
        Enable-TlsEccCurve -Name $g -Position $pos
        $pos++
    }
    $changed = $true
}
# TLS 1.3 must not be switched off for the server role
$p = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Server'
if ((Test-Path $p) -and ((Get-ItemProperty $p -ErrorAction SilentlyContinue).Enabled -eq 0) -and -not $CheckOnly) {
    Set-ItemProperty -Path $p -Name Enabled -Value 1 -Type DWord
    $changed = $true
}
if ($changed -and (Get-Service W3SVC -ErrorAction SilentlyContinue)) {
    & iisreset.exe /restart | Out-Null
}
$Ansible.Changed = $changed
$Ansible.Result = [ordered]@{ before = $before; after = @(Get-TlsEccCurve); already_ok = $want; check_only = $CheckOnly }
