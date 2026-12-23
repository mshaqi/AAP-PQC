# AAP-PQC: read-only inventory of Windows Server 2025 cryptography (Schannel, CNG, certificates, IIS, FIPS).
$ErrorActionPreference = 'Continue'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance Win32_OperatingSystem

# Get-TlsEccCurve emits its list as ONE object; ForEach-Object unrolls it into the group names
$curves = @()
try { $curves = @(Get-TlsEccCurve | ForEach-Object { $_ }) } catch { $curves = @() }
$hybrid = @($curves | Where-Object { $_ -match 'MLKEM' })
$suites = @()
try { $suites = @(Get-TlsCipherSuite | Select-Object -ExpandProperty Name) } catch { $suites = @() }

$tls13 = $null
$p = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Server'
if (Test-Path $p) {
    $e = (Get-ItemProperty $p -ErrorAction SilentlyContinue).Enabled
    if ($null -ne $e) { $tls13 = [bool]$e }
}

$fips = $false
$f = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' -ErrorAction SilentlyContinue
if ($f -and $f.Enabled -eq 1) { $fips = $true }

# Post-quantum algorithms in CNG (Windows Server 2025, November 2025 update and later)
if (-not ('PqcLab.Cng' -as [type])) {
    Add-Type -Namespace PqcLab -Name Cng -MemberDefinition @'
[DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
public static extern int BCryptOpenAlgorithmProvider(out IntPtr phAlgorithm, string pszAlgId, string pszImplementation, uint dwFlags);
[DllImport("bcrypt.dll")]
public static extern int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);
'@
}
$cng = [ordered]@{}
foreach ($alg in @('ML-KEM', 'ML-DSA')) {
    $h = [IntPtr]::Zero
    $rc = [PqcLab.Cng]::BCryptOpenAlgorithmProvider([ref]$h, $alg, $null, 0)
    $cng[$alg] = ($rc -eq 0)
    if ($rc -eq 0) { [void][PqcLab.Cng]::BCryptCloseAlgorithmProvider($h, 0) }
}

$sha = [System.Security.Cryptography.SHA256]::Create()
$certs = @()
foreach ($c in Get-ChildItem Cert:\LocalMachine\My) {
    $alg = $c.PublicKey.Oid.FriendlyName
    $bits = $null
    try { if ($alg -eq 'RSA') { $bits = $c.PublicKey.Key.KeySize } } catch { }
    try {
        if ($alg -eq 'ECC') {
            $k = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c)
            $bits = $k.KeySize
        }
    } catch { }
    $certs += [ordered]@{
        subject    = $c.Subject
        issuer     = $c.Issuer
        thumbprint = $c.Thumbprint
        key_alg    = $alg
        key_bits   = $bits
        sig_alg    = $c.SignatureAlgorithm.FriendlyName
        not_before = $c.NotBefore.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        not_after  = $c.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        sha256     = ([System.BitConverter]::ToString($sha.ComputeHash($c.RawData))).Replace('-', '')
    }
}

$iis = [ordered]@{ installed = $false; https_bindings = @() }
if (Get-Service W3SVC -ErrorAction SilentlyContinue) {
    $iis.installed = $true
    try {
        Import-Module WebAdministration -ErrorAction Stop
        $iis.https_bindings = @(Get-WebBinding -Protocol https | ForEach-Object {
                [ordered]@{ binding = $_.bindingInformation; thumbprint = $_.certificateHash } })
    } catch { }
}

$Ansible.Changed = $false
$Ansible.Result = [ordered]@{
    os            = [ordered]@{ caption = $os.Caption; version = $os.Version; build = [int]$cv.CurrentBuild
                                ubr = [int]$cv.UBR; hostname = $env:COMPUTERNAME; display = $cv.DisplayVersion }
    schannel      = [ordered]@{ curves_enabled = @($curves); hybrid_enabled = @($hybrid); tls13_server_enabled = $tls13 }
    cipher_suites = @($suites)
    cng           = $cng
    fips_policy   = $fips
    certs         = @($certs)
    iis           = $iis
}
