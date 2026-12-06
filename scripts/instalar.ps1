# ---------------------------------------------------------------------------
# Instalador de 0ctopus (Windows / PowerShell)
#   - Crea el entorno virtual de Python e instala las dependencias.
#   - Instala/actualiza las herramientas externas disponibles.
# Uso:  ./scripts/instalar.ps1 [-SinExternas]
# ---------------------------------------------------------------------------
param([switch]$SinExternas)
$ErrorActionPreference = "Stop"

# Ir a la raíz del proyecto (carpeta padre de scripts/)
Set-Location (Join-Path $PSScriptRoot "..")

Write-Host "🐙 Instalando 0ctopus ..." -ForegroundColor Cyan

# 0) Verificar requisitos
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "❌ No se encontró Python. Instalalo desde https://www.python.org/downloads/" -ForegroundColor Red
    Write-Host "   (marcá 'Add Python to PATH' al instalar). Guía: docs/INICIO-RAPIDO.md" -ForegroundColor Yellow
    exit 1
}
Write-Host "• Python detectado: $(python --version)"

# 1) Entorno virtual
if (-not (Test-Path "env")) {
    Write-Host "• Creando entorno virtual en .\env"
    python -m venv env
}
& .\env\Scripts\Activate.ps1

# 2) Dependencias de Python
Write-Host "• Instalando dependencias de Python"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# 3) Herramientas externas
if (-not $SinExternas) {
    Write-Host "• Instalando/actualizando herramientas externas (puede tardar)"
    try { python 0ctopus.py actualizar --externas } catch { Write-Host "  (algunas herramientas no se pudieron instalar)" -ForegroundColor Yellow }
} else {
    Write-Host "• (omitido) herramientas externas — instalalas luego con: python 0ctopus.py actualizar --externas"
}

Write-Host ""
Write-Host "✅ ¡Listo! Próximos pasos:" -ForegroundColor Green
Write-Host "   1) Activá el entorno:   .\env\Scripts\Activate.ps1"
Write-Host "   2) Guía de inicio:      python 0ctopus.py start"
Write-Host "   3) Primera vez:         abrí docs/INICIO-RAPIDO.md"
Write-Host ""
Write-Host "   Luego, en Claude Code, pedí: 'auditá la seguridad de <tu sitio> (tengo autorización)'"

# Nota: en Windows, muchas herramientas externas se instalan mejor con scoop o choco.
# Instalá uno de esos gestores para maximizar la cobertura del actualizador.
