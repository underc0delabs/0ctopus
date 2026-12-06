# Archivo: tools/mantenimiento/actualizador.py
# ---------------------------------------------------------------------------
# Mantiene 0ctopus al día:
#   - repo:    git pull
#   - python:  pip install -U -r requirements.txt
#   - externas: instala/actualiza las herramientas del manifiesto a su última
#               versión usando el gestor disponible (pipx, go, brew, apt, ...).
#
# Comandos CLI:
#   python 0ctopus.py herramientas
#   python 0ctopus.py actualizar [--repo] [--python] [--externas] [--solo a,b]
# ---------------------------------------------------------------------------

import os
import sys
import shutil
import subprocess

import click
from colorama import Fore

from tools.mantenimiento.herramientas import HERRAMIENTAS, por_id, ids

# Orden de preferencia de gestores: primero los que dan la ÚLTIMA versión.
PRIORIDAD_GESTORES = ["pipx", "go", "cargo", "npm", "gem", "brew", "scoop", "choco", "dnf", "pacman", "apt", "git"]

DIR_GIT = os.path.join(os.path.expanduser("~"), ".0ctopus", "herramientas")


# --- Utilidades -------------------------------------------------------------

def _existe(binario):
    return shutil.which(binario) is not None


def _correr(argv, timeout=1800):
    """Ejecuta argv (lista, sin shell). Devuelve (ok, salida)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        salida = (p.stdout or "") + (p.stderr or "")
        return p.returncode == 0, salida.strip()
    except FileNotFoundError:
        return False, f"no se encontró el ejecutable: {argv[0]}"
    except subprocess.TimeoutExpired:
        return False, "tiempo de espera agotado"
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def _version(h):
    """Primera línea de la versión de una herramienta, o '' si falla."""
    cmd = h.get("version_cmd")
    if not cmd or not _existe(h["binario"]):
        return ""
    ok, out = _correr(cmd, timeout=20)
    if not out:
        return ""
    for linea in out.splitlines():
        linea = linea.strip()
        if linea:
            return linea[:80]
    return ""


def _gestores_disponibles():
    disp = {g for g in PRIORIDAD_GESTORES if _existe(g)}
    return disp


def _sudo_prefijo():
    """Prefijo sudo en sistemas POSIX cuando no somos root."""
    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0 and _existe("sudo"):
        return ["sudo"]
    return []


def _metodo(h, gestores):
    """Devuelve (gestor, destino) del primer método disponible, o (None, None)."""
    inst = h.get("instalar", {})
    for g in PRIORIDAD_GESTORES:
        if g in inst and (g in gestores):
            return g, inst[g]
    return None, None


def _comando_instalar(gestor, destino, instalado):
    """Construye el argv para instalar/actualizar según el gestor."""
    if gestor == "pipx":
        return ["pipx", "install", "--force", destino]
    if gestor == "go":
        return ["go", "install", destino]
    if gestor == "cargo":
        return ["cargo", "install", destino]
    if gestor == "npm":
        return ["npm", "install", "-g", destino]
    if gestor == "gem":
        return ["gem", "install", destino]
    if gestor == "brew":
        return ["brew", "upgrade", destino] if instalado else ["brew", "install", destino]
    if gestor == "scoop":
        return ["scoop", "update", destino] if instalado else ["scoop", "install", destino]
    if gestor == "choco":
        return ["choco", "upgrade" if instalado else "install", destino, "-y"]
    if gestor == "apt":
        base = ["apt-get", "install", "-y"]
        if instalado:
            base = ["apt-get", "install", "--only-upgrade", "-y"]
        return _sudo_prefijo() + base + [destino]
    if gestor == "dnf":
        return _sudo_prefijo() + ["dnf", "install", "-y", destino]
    if gestor == "pacman":
        return _sudo_prefijo() + ["pacman", "-S", "--noconfirm", destino]
    if gestor == "git":
        return None  # se maneja aparte
    return None


def _actualizar_git(h):
    """Clona o actualiza una herramienta instalada vía git en ~/.0ctopus/herramientas."""
    os.makedirs(DIR_GIT, exist_ok=True)
    destino = os.path.join(DIR_GIT, h["id"])
    if os.path.isdir(os.path.join(destino, ".git")):
        return _correr(["git", "-C", destino, "pull", "--ff-only"], timeout=300)
    url = h["instalar"]["git"]
    return _correr(["git", "clone", "--depth", "1", url, destino], timeout=600)


# --- Estado -----------------------------------------------------------------

def estado():
    """Lista de dicts con el estado de cada herramienta externa."""
    gestores = _gestores_disponibles()
    filas = []
    for h in HERRAMIENTAS:
        instalado = _existe(h["binario"])
        gestor, _destino = _metodo(h, gestores)
        filas.append({
            "id": h["id"],
            "categoria": h["categoria"],
            "descripcion": h["descripcion"],
            "instalada": instalado,
            "version": _version(h) if instalado else "",
            "metodo": gestor or "(sin gestor disponible)",
        })
    return filas


# --- Actualizaciones --------------------------------------------------------

def actualizar_repo():
    if not os.path.isdir(".git"):
        return False, "no es un repositorio git"
    return _correr(["git", "pull", "--ff-only"], timeout=300)


def actualizar_python():
    req = "requirements.txt"
    if not os.path.isfile(req):
        return False, "no se encontró requirements.txt"
    return _correr([sys.executable, "-m", "pip", "install", "-U", "-r", req], timeout=1800)


def actualizar_externas(solo=None):
    """Instala/actualiza las herramientas externas. `solo` = lista de ids o None."""
    gestores = _gestores_disponibles()
    objetivo = HERRAMIENTAS if not solo else [h for h in HERRAMIENTAS if h["id"] in solo]
    resultados = []
    for h in objetivo:
        instalado = _existe(h["binario"])
        gestor, destino = _metodo(h, gestores)
        if gestor is None:
            resultados.append((h["id"], False, "sin gestor disponible para esta plataforma"))
            continue
        if gestor == "git":
            ok, out = _actualizar_git(h)
        else:
            argv = _comando_instalar(gestor, destino, instalado)
            ok, out = _correr(argv)
        resultados.append((h["id"], ok, f"[{gestor}] {out.splitlines()[-1] if out else 'ok'}"))
    return resultados


# --- Comandos CLI -----------------------------------------------------------

@click.command(name="herramientas")
@click.option("--categoria", default=None, help="Filtrar por categoría (recon, redes, web, tls, config, cloud, codigo, osint)")
def cmd_herramientas(categoria):
    """Muestra el estado de las herramientas externas (instaladas y versión)."""
    filas = estado()
    if categoria:
        filas = [f for f in filas if f["categoria"] == categoria]

    instaladas = sum(1 for f in filas if f["instalada"])
    click.echo(Fore.CYAN + "\n" + "═" * 72)
    click.echo(Fore.YELLOW + "🧰 HERRAMIENTAS EXTERNAS DE 0CTOPUS".center(72))
    click.echo(Fore.CYAN + "═" * 72)
    click.echo(Fore.GREEN + f"Instaladas: {instaladas}/{len(filas)}   "
               + Fore.WHITE + "(actualizá con: python 0ctopus.py actualizar --externas)\n")
    click.echo(Fore.CYAN + f"{'Estado':<8} {'Herramienta':<16} {'Categoría':<10} Versión / método")
    click.echo(Fore.WHITE + "-" * 72)
    for f in filas:
        if f["instalada"]:
            marca = Fore.GREEN + "  ✓    "
            detalle = f["version"] or "instalada"
        else:
            marca = Fore.RED + "  ✗    "
            detalle = f"falta · instalar con: {f['metodo']}"
        click.echo(marca + Fore.WHITE + f"{f['id']:<16} {f['categoria']:<10} {detalle}")
    click.echo()

    # Reporte HTML de marca
    try:
        from tools import report
        rows = [[f["id"], f["categoria"], "Instalada" if f["instalada"] else "Falta",
                 f["version"] or "-", f["metodo"]] for f in filas]
        html = report.save(
            tool="herramientas", title="Estado de herramientas externas", target="local",
            stats=[report.stat("Total", len(filas)),
                   report.stat("Instaladas", instaladas, "ok"),
                   report.stat("Faltantes", len(filas) - instaladas, "warn")],
            sections=[report.table("Herramientas", ["Herramienta", "Categoría", "Estado", "Versión", "Método"],
                                   rows, status_col=2)],
        )
        click.echo(Fore.GREEN + f"📄 Reporte HTML: {html}")
    except Exception as e:  # noqa: BLE001
        click.echo(Fore.YELLOW + f"(No se pudo generar el HTML: {e})")


@click.command(name="actualizar")
@click.option("--repo", is_flag=True, help="Actualizar el repositorio (git pull)")
@click.option("--python", "python_", is_flag=True, help="Actualizar dependencias de Python")
@click.option("--externas", is_flag=True, help="Actualizar herramientas externas")
@click.option("--solo", default=None, help="Solo estas herramientas externas (ids separados por coma)")
def cmd_actualizar(repo, python_, externas, solo):
    """Actualiza repo + dependencias de Python + herramientas externas a la última versión."""
    solo_ids = None
    if solo:
        solo_ids = [s.strip() for s in solo.split(",") if s.strip()]
        desconocidas = [s for s in solo_ids if s not in ids()]
        if desconocidas:
            click.echo(Fore.RED + f"Herramientas desconocidas: {', '.join(desconocidas)}")
            click.echo(Fore.WHITE + f"Disponibles: {', '.join(ids())}")
            return
        externas = True

    # Sin flags => todo
    if not (repo or python_ or externas):
        repo = python_ = externas = True

    click.echo(Fore.CYAN + "\n🔄 Actualizando 0ctopus\n")

    if repo:
        ok, out = actualizar_repo()
        click.echo((Fore.GREEN + "✓" if ok else Fore.RED + "✗") + Fore.WHITE
                   + f" repo (git pull): {out.splitlines()[-1] if out else ''}")

    if python_:
        click.echo(Fore.WHITE + "… instalando dependencias de Python (puede tardar)")
        ok, out = actualizar_python()
        click.echo((Fore.GREEN + "✓" if ok else Fore.RED + "✗") + Fore.WHITE
                   + f" dependencias de Python {'actualizadas' if ok else 'con errores'}")

    if externas:
        click.echo(Fore.WHITE + "… actualizando herramientas externas (puede tardar)")
        resultados = actualizar_externas(solo_ids)
        for tid, ok, msg in resultados:
            click.echo((Fore.GREEN + "✓" if ok else Fore.RED + "✗") + Fore.WHITE + f" {tid:<16} {msg}")
        logradas = sum(1 for _, ok, _ in resultados if ok)
        click.echo(Fore.CYAN + f"\nHerramientas actualizadas: {logradas}/{len(resultados)}")

    click.echo(Fore.GREEN + "\n✅ Listo.\n")
