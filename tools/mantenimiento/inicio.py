# Archivo: tools/mantenimiento/inicio.py
# ---------------------------------------------------------------------------
# Comando `start`: guía de inicio paso a paso. Detecta el estado del entorno
# y le indica al usuario qué hacer, empezando por instalar las herramientas.
# ---------------------------------------------------------------------------

import os
import sys
import shutil

import click
from colorama import Fore, Style


def _ok(b):
    return (Fore.GREEN + "✓" + Style.RESET_ALL) if b else (Fore.RED + "✗" + Style.RESET_ALL)


@click.command(name="start")
def cmd_start():
    """Guía de inicio: te indica los pasos para usar 0ctopus (empezando por instalar herramientas)."""
    # --- Diagnóstico rápido del entorno -----------------------------------
    en_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    try:
        from tools.mantenimiento.actualizador import estado
        filas = estado()
        inst = sum(1 for f in filas if f["instalada"])
        total = len(filas)
    except Exception:  # noqa: BLE001
        inst, total = 0, 0

    try:
        from config import HOST, URL_BASE
        objetivo = f"{HOST} / {URL_BASE}"
    except Exception:  # noqa: BLE001
        objetivo = "(revisar config.py)"

    hay_auditorias = os.path.isdir("auditorias") and any(
        d not in ("_plantilla",) and os.path.isdir(os.path.join("auditorias", d))
        for d in (os.listdir("auditorias") if os.path.isdir("auditorias") else [])
    )

    c = Fore.CYAN
    y = Fore.YELLOW
    w = Fore.WHITE
    g = Fore.GREEN

    click.echo(c + "═" * 68)
    click.echo(y + "🐙  0CTOPUS — GUÍA DE INICIO".center(68))
    click.echo(c + "═" * 68)
    click.echo(w + "Navaja suiza de seguridad de Underc0de para auditorías "
               + "AUTORIZADAS.\n")

    click.echo(f"{_ok(en_venv)} Entorno virtual activo"
               + ("" if en_venv else y + "  → recomendado: activá el venv"))
    click.echo(f"{_ok(inst > 0)} Herramientas externas instaladas: {g}{inst}/{total}" + Style.RESET_ALL)
    click.echo(f"{w}• Objetivo por defecto (config.py): {g}{objetivo}")
    click.echo(f"{_ok(hay_auditorias)} Carpeta de auditoría creada\n")

    click.echo(c + "PASOS PARA USAR 0CTOPUS\n")

    click.echo(y + "1) Instalar dependencias y herramientas (primero esto)")
    click.echo(w + "   Linux/macOS:  ./scripts/instalar.sh")
    click.echo(w + "   Windows:      ./scripts/instalar.ps1")
    click.echo(w + "   (o manual: pip install -r requirements.txt  +  "
               + "python 0ctopus.py actualizar --externas)\n")

    click.echo(y + "2) Verificar las herramientas")
    click.echo(w + "   python 0ctopus.py herramientas")
    click.echo(w + "   python 0ctopus.py actualizar        # mantener todo al día\n")

    click.echo(y + "3) Definir el objetivo AUTORIZADO")
    click.echo(w + "   • Editá config.py (HOST / URL_BASE), o")
    click.echo(w + "   • Creá una auditoría trazable:")
    click.echo(w + "     cp -r auditorias/_plantilla auditorias/cliente-fecha")
    click.echo(w + "     → completá auditorias/cliente-fecha/ALCANCE.md\n")

    click.echo(y + "4) Ejecutar")
    click.echo(w + "   • Menú interactivo:   python 0ctopus.py")
    click.echo(w + "   • Un comando directo: python 0ctopus.py scan-ports --host <host>")
    click.echo(w + "   • Con Claude (agentes): pedile al orquestador")
    click.echo(w + "     \"auditá la seguridad de <objetivo autorizado>\" y te guía por preguntas.\n")

    click.echo(y + "5) Ver resultados")
    click.echo(w + "   Abrí output/index.html (dashboard con todos los reportes de marca).\n")

    click.echo(c + "¿Primera vez? " + g + "docs/INICIO-RAPIDO.md" + w + " te lleva de cero, paso a paso.")
    click.echo(c + "Más ayuda: " + w + "README.md · marco/ (framework) · docs/ · CLAUDE.md")
    click.echo(Fore.RED + "⚠  Usar SOLO sobre objetivos autorizados. Ver marco/AUTORIZACION.md\n")
