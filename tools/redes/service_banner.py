# Archivo: tools/redes/service_banner.py
# Captura de banners de servicios TCP (stdlib) para enumeración ligera de servicios.

import os
import socket
import click
from config import HOST as DEFAULT_HOST

PUERTOS_COMUNES = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443]


def _grab(host: str, puerto: int, timeout: float = 2.0) -> str:
    """Intenta conectar y leer un banner del puerto."""
    try:
        with socket.create_connection((host, puerto), timeout=timeout) as s:
            s.settimeout(timeout)
            # Para HTTP enviamos una petición mínima para provocar respuesta
            if puerto in (80, 8080, 443, 8443):
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                except OSError:
                    pass
            try:
                data = s.recv(256)
            except socket.timeout:
                return "(abierto, sin banner)"
            return data.decode("utf-8", "replace").strip().split("\n")[0][:120] or "(abierto, sin banner)"
    except (socket.timeout, ConnectionRefusedError, OSError):
        return ""


def enumerar(host: str, puertos) -> list:
    resultados = []
    for p in puertos:
        banner = _grab(host, p)
        if banner:
            resultados.append({"puerto": p, "banner": banner})
    return resultados


@click.command(name="service-banner")
@click.argument("host", required=False)
@click.option("--puertos", default=None, help="Lista de puertos separados por coma (por defecto, comunes)")
def cmd_service_banner(host, puertos):
    """Captura banners de servicios TCP de un host (enumeración ligera)."""
    host = host or DEFAULT_HOST
    lista = [int(p) for p in puertos.split(",")] if puertos else PUERTOS_COMUNES
    click.echo(click.style(f"🔌 Enumerando servicios de {host} ({len(lista)} puertos)...\n", fg="cyan"))

    resultados = enumerar(host, lista)
    for r in resultados:
        click.echo(click.style(f"  {r['puerto']:<6} {r['banner']}", fg="green"))
    if not resultados:
        click.echo(click.style("  (sin puertos abiertos en la lista)", fg="yellow"))

    os.makedirs("output", exist_ok=True)
    from tools import report
    rows = [[r["puerto"], r["banner"]] for r in resultados]
    html_path = report.save(
        tool="service-banner", title="Enumeración de servicios (banners)", target=host,
        stats=[report.stat("Puertos probados", len(lista)),
               report.stat("Abiertos", len(resultados), "ok" if resultados else "muted")],
        sections=[report.table("Servicios detectados", ["Puerto", "Banner"], rows)] if resultados else
                 [report.text("Resultado", "No se detectaron servicios abiertos en los puertos probados.")],
    )
    click.echo(click.style(f"\n📄 Reporte HTML: {html_path}", fg="green", bold=True))


if __name__ == "__main__":
    cmd_service_banner()
