<#
.SYNOPSIS
    Firma digital de binarios e instaladores para el ecosistema UnifySuite.
    Soporta certificados PFX persistentes (vía secretos UNIFYSUITE_CERT_BASE64 / UNIFYSUITE_CERT_PASSWORD,
    con fallback a MEDIAHUB_CERT_BASE64 / MEDIAHUB_CERT_PASSWORD, o parámetro -PfxPath)
    con timestamping RFC 3161 (DigiCert / Sectigo / GlobalSign).

.PARAMETER FilePath
    Ruta del ejecutable o instalador a firmar.
.PARAMETER PfxPath
    (Opcional) Ruta de certificado PFX existente.
.PARAMETER PfxPassword
    (Opcional) Contraseña del PFX.
.PARAMETER RequireCert
    (Opcional) Si se especifica, falla si no se entrega un certificado persistente (PFX o UNIFYSUITE_CERT_BASE64).
#>
param(
    [Parameter(Mandatory=$true)]
    [string]$FilePath,

    [Parameter(Mandatory=$false)]
    [string]$PfxPath = "",

    [Parameter(Mandatory=$false)]
    [string]$PfxPassword = "",

    [Parameter(Mandatory=$false)]
    [switch]$RequireCert
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $FilePath)) {
    Write-Error "El archivo especificado no existe: $FilePath"
    exit 1
}

$resolvedFile = (Resolve-Path $FilePath).Path
Write-Host "Iniciando proceso de firma digital para: $resolvedFile" -ForegroundColor Cyan

$cert = $null
$tempPfx = $null

$certBase64 = if (-not [string]::IsNullOrWhiteSpace($env:UNIFYSUITE_CERT_BASE64)) {
    $env:UNIFYSUITE_CERT_BASE64
} elseif (-not [string]::IsNullOrWhiteSpace($env:MEDIAHUB_CERT_BASE64)) {
    $env:MEDIAHUB_CERT_BASE64
} else {
    ""
}

$certPassword = if ($null -ne $env:UNIFYSUITE_CERT_PASSWORD -and $env:UNIFYSUITE_CERT_PASSWORD -ne "") {
    $env:UNIFYSUITE_CERT_PASSWORD
} elseif ($null -ne $env:MEDIAHUB_CERT_PASSWORD) {
    $env:MEDIAHUB_CERT_PASSWORD
} else {
    ""
}

try {
    $keyFlags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet -bor `
                [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable

    # 1. Cargar certificado persistente desde archivo PFX o secreto UNIFYSUITE_CERT_BASE64 (fallback MEDIAHUB_CERT_BASE64)
    if ($PfxPath -and (Test-Path $PfxPath)) {
        $resolvedPfx = (Resolve-Path $PfxPath).Path
        Write-Host "Cargando certificado desde $resolvedPfx..." -ForegroundColor Yellow
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($resolvedPfx, $PfxPassword, $keyFlags)
    } elseif (-not [string]::IsNullOrWhiteSpace($certBase64)) {
        try {
            Write-Host "Cargando certificado persistente desde secreto UNIFYSUITE_CERT_BASE64..." -ForegroundColor Yellow
            $certBytes = [Convert]::FromBase64String($certBase64.Trim())
            $tempPfx = Join-Path ([System.IO.Path]::GetTempPath()) ("unifysuite_cert_" + [Guid]::NewGuid().ToString("N") + ".pfx")
            [System.IO.File]::WriteAllBytes($tempPfx, $certBytes)
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($tempPfx, $certPassword, $keyFlags)
        } catch {
            Write-Warning "No se pudo cargar el certificado desde secreto ($($_.Exception.Message)). Se usará fallback..."
            $cert = $null
        }
    }

    if (-not $cert) {
        if ($RequireCert) {
            Write-Error "No se encontró certificado persistente (-PfxPath ni UNIFYSUITE_CERT_BASE64) y -RequireCert está activo."
            exit 1
        }

        if ($env:GITHUB_ACTIONS -eq "true") {
            Write-Host "::warning::UNIFYSUITE_CERT_BASE64 no está configurado en este repositorio/organización. Se usará un certificado autofirmado efímero que NO conserva reputación entre versiones."
        }

        # 2. Fallback local: buscar certificado existente en el almacén del usuario o generar uno autofirmado
        $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
            Where-Object { $_.Subject -like "*UnifySuite*" -or $_.Subject -like "*Media Hub*" -or $_.Subject -like "*Alan Dave*" } |
            Sort-Object NotAfter -Descending |
            Select-Object -First 1

        if (-not $cert) {
            Write-Host "Generando certificado de firma de código autofirmado (fallback)..." -ForegroundColor Yellow
            $cert = New-SelfSignedCertificate `
                -Type CodeSigningCert `
                -Subject "CN=UnifySuite (Alan Dave), O=UnifySuite, C=CL" `
                -CertStoreLocation "Cert:\CurrentUser\My" `
                -KeyUsage DigitalSignature `
                -KeySpec Signature `
                -KeyLength 2048 `
                -HashAlgorithm "SHA256" `
                -NotAfter (Get-Date).AddYears(5)
            Write-Host "Certificado autofirmado creado con huella digital: $($cert.Thumbprint)" -ForegroundColor Yellow
        } else {
            Write-Host "Usando certificado local: $($cert.Subject) [Thumbprint: $($cert.Thumbprint)]" -ForegroundColor Green
        }
    }

    Write-Host "Certificado activo -> Subject: $($cert.Subject) | Issuer: $($cert.Issuer) | Thumbprint: $($cert.Thumbprint) | Expira: $($cert.NotAfter.ToString('yyyy-MM-dd'))" -ForegroundColor Cyan
    if ($cert.Subject -eq $cert.Issuer) {
        Write-Host "Nota: El certificado es autofirmado (Subject == Issuer). Para reputación automática en SmartScreen, reemplaza el secreto por un PFX emitido por una CA pública." -ForegroundColor DarkYellow
    }

    # 3. Firmar el archivo con marca de tiempo RFC 3161 (mantiene la validez tras la expiración del certificado)
    $timestampServers = @(
        "http://timestamp.digicert.com",
        "http://timestamp.sectigo.com",
        "http://timestamp.globalsign.com/tsa/r6advanced1"
    )

    $sig = $null
    $signed = $false
    foreach ($ts in $timestampServers) {
        try {
            Write-Host "Firmando con marca de tiempo de: $ts ..."
            $sig = Set-AuthenticodeSignature -FilePath $resolvedFile -Certificate $cert -TimestampServer $ts -HashAlgorithm "SHA256"
            if ($sig -and ($sig.Status -eq "Valid" -or $sig.Status -eq "UnknownError")) {
                Write-Host "Archivo firmado exitosamente. Estado: $($sig.StatusMessage) ($($sig.Status))" -ForegroundColor Green
                $signed = $true
                break
            } else {
                Write-Warning "Respuesta inesperada con $ts : $($sig.StatusMessage) ($($sig.Status)). Reintentando..."
            }
        } catch {
            Write-Warning "Fallo con $ts : $_. Reintentando con siguiente servidor..."
        }
    }

    if (-not $signed) {
        Write-Warning "Todos los servidores de marcas de tiempo fallaron. Firmando sin timestamp..."
        $sig = Set-AuthenticodeSignature -FilePath $resolvedFile -Certificate $cert -HashAlgorithm "SHA256"
        Write-Host "Resultado final: $($sig.StatusMessage) ($($sig.Status))" -ForegroundColor Yellow
    }

    if (-not $sig -or -not $sig.SignerCertificate) {
        Write-Error "Error: el archivo no quedó firmado correctamente ($resolvedFile)."
        exit 1
    }
} finally {
    if ($tempPfx -and (Test-Path $tempPfx)) {
        Remove-Item -Path $tempPfx -Force -ErrorAction SilentlyContinue
    }
}
