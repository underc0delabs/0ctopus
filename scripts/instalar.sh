#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Instalador de 0ctopus (Linux / macOS)
#   - Crea el entorno virtual de Python e instala las dependencias.
#   - Instala/actualiza las herramientas externas a su última versión.
# Uso:  ./scripts/instalar.sh [--sin-externas]
# ---------------------------------------------------------------------------
set -euo pipefail

# Ir a la raíz del proyecto (carpeta padre de scripts/)
cd "$(dirname "$0")/.."

echo "🐙 Instalando 0ctopus ..."

# 0) Verificar requisitos
if ! command -v python3 >/dev/null 2>&1; then
  echo "❌ No se encontró Python 3. Instalalo desde https://www.python.org/downloads/ y volvé a intentar."
  echo "   (Guía para principiantes: docs/INICIO-RAPIDO.md)"
  exit 1
fi
echo "• Python detectado: $(python3 --version)"

# 1) Entorno virtual
if [ ! -d "env" ]; then
  echo "• Creando entorno virtual en ./env"
  python3 -m venv env
fi
# shellcheck disable=SC1091
source env/bin/activate

# 2) Dependencias de Python
echo "• Instalando dependencias de Python"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# 3) Herramientas externas (última versión)
if [ "${1:-}" != "--sin-externas" ]; then
  echo "• Instalando/actualizando herramientas externas (puede tardar)"
  python 0ctopus.py actualizar --externas || true
else
  echo "• (omitido) herramientas externas — podés instalarlas luego con: python 0ctopus.py actualizar --externas"
fi

echo
echo "✅ ¡Listo! Próximos pasos:"
echo "   1) Activá el entorno:   source env/bin/activate"
echo "   2) Guía de inicio:      python 0ctopus.py start"
echo "   3) Primera vez:         abrí docs/INICIO-RAPIDO.md"
echo
echo "   Luego, en Claude Code, pedí por ejemplo: \"auditá la seguridad de <tu sitio> (tengo autorización)\""
