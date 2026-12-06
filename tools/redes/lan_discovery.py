# Archivo: tools/redes/lan_discovery.py
# Descubrimiento de dispositivos en la red local vía SSDP/UPnP (stdlib, sin dependencias extra).
# Complementa a arp_scan: encuentra dispositivos que anuncian servicios UPnP (routers, TVs, IoT).

import os
import socket
import click
from datetime import datetime

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900
M_SEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: ssdp:all\r\n"
    "\r\n"
)


def descubrir_ssdp(timeout: int = 3) -> list:
    """Envía un M-SEARCH SSDP y recolecta las respuestas de la LAN."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(timeout)
    try:
        s.sendto(M_SEARCH.encode("ascii"), (SSDP_ADDR, SSDP_PORT))
    except OSError as e:
        s.close()
        raise click.ClickException(f"No se pudo enviar SSDP: {e}")

    vistos = {}
    import time
    fin = time.time() + timeout
    while time.time() < fin:
        try:
            data, addr = s.recvfrom(65507)
        except socket.timeout:
            break
        except OSError:
            break
        ip = addr[0]
        texto = data.decode("utf-8", "replace")
        cab = {}
        for linea in texto.split("\r\n")[1:]:
            if ":" in linea:
                k, v = linea.split(":", 1)
                cab[k.strip().upper()] = v.strip()
        info = vistos.get(ip, {"ip": ip, "server": "", "st": set(), "location": ""})
        info["server"] = info["server"] or cab.get("SERVER", "")
        info["location"] = info["location"] or cab.get("LOCATION", "")
        if cab.get("ST"):
            info["st"].add(cab["ST"])
        vistos[ip] = info
    s.close()
    return [{"ip": v["ip"], "server": v["server"] or "—",
             "location": v["location"] or "—", "servicios": len(v["st"])}
            for v in vistos.values()]


@click.command(name="lan-discovery")
@click.option("--timeout", default=3, type=int, help="Segundos de escucha SSDP")
def cmd_lan_discovery(timeout):
    """Descubre dispositivos UPnP/SSDP en la red local."""
    click.echo(click.style(f"📡 Descubriendo dispositivos en la LAN (SSDP, {timeout}s)...\n", fg="cyan"))
    dispositivos = descubrir_ssdp(timeout)

    if not dispositivos:
        click.echo(click.style("  (sin respuestas SSDP; probá también arp-scan)", fg="yellow"))
    for d in dispositivos:
        click.echo(click.style(f"  • {d['ip']:<16} {d['server']}", fg="green"))

    os.makedirs("output", exist_ok=True)
    from tools import report
    rows = [[d["ip"], d["server"], d["servicios"], d["location"]] for d in dispositivos]
    html_path = report.save(
        tool="lan-discovery", title="Descubrimiento de dispositivos en la LAN", target="red-local",
        stats=[report.stat("Dispositivos", len(dispositivos), "ok" if dispositivos else "muted")],
        sections=[report.table("Dispositivos UPnP/SSDP", ["IP", "Server", "Servicios", "Location"],
                               rows)] if dispositivos else
                 [report.text("Resultado", "No se recibieron respuestas SSDP en la ventana de tiempo.")],
    )
    click.echo(click.style(f"\n📄 Reporte HTML: {html_path}", fg="green", bold=True))


if __name__ == "__main__":
    cmd_lan_discovery()
