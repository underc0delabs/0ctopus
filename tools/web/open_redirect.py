# Archivo: tools/web/open_redirect.py
# Detección de open redirect en parámetros comunes de una URL.

import os
import click
import requests
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse
from config import URL_BASE as DEFAULT_URL

PARAMS = ["next", "url", "redirect", "return", "returnUrl", "dest", "destination",
          "redir", "redirect_uri", "continue", "r", "u"]
CANARIO = "https://evil-0ctopus.example/"


def probar(url: str) -> dict:
    base = urlparse(url)
    resultados = []
    for p in PARAMS:
        q = {p: CANARIO}
        nueva = urlunparse((base.scheme, base.netloc, base.path or "/", "", urlencode(q), ""))
        try:
            r = requests.get(nueva, timeout=10, allow_redirects=False)
            location = r.headers.get("Location", "")
            vulnerable = location.startswith(CANARIO) or location.rstrip("/") == CANARIO.rstrip("/")
            resultados.append({"param": p, "status": r.status_code,
                               "location": location or "—", "vulnerable": vulnerable})
        except Exception as e:  # noqa: BLE001
            resultados.append({"param": p, "status": "error", "location": str(e), "vulnerable": False})
    return {"url": url, "resultados": resultados}


@click.command(name="open-redirect")
@click.argument("url", required=False)
def cmd_open_redirect(url):
    """Prueba open redirect en parámetros comunes (next, url, redirect, ...)."""
    url = url or DEFAULT_URL
    click.echo(f"↪️  Probando open redirect en: {click.style(url, fg='cyan')}\n")
    try:
        data = probar(url)
    except Exception as e:
        raise click.ClickException(f"❌ Error: {e}")

    vulns = [r for r in data["resultados"] if r["vulnerable"]]
    for r in data["resultados"]:
        if r["vulnerable"]:
            click.echo(click.style(f"  ✘ {r['param']} → {r['location']}", fg="red"))
    if not vulns:
        click.echo(click.style("  ✔ Sin open redirect en los parámetros probados", fg="green"))

    os.makedirs("output", exist_ok=True)
    from tools import report
    rows = [[r["param"], r["status"], r["location"], "VULNERABLE" if r["vulnerable"] else "OK"]
            for r in data["resultados"]]
    html_path = report.save(
        tool="open-redirect", title="Prueba de open redirect", target=url,
        stats=[report.stat("Parámetros", len(data["resultados"])),
               report.stat("Vulnerables", len(vulns), "bad" if vulns else "ok")],
        sections=[report.table("Resultados", ["Parámetro", "Status", "Location", "Estado"],
                               rows, status_col=3)],
    )
    click.echo(click.style(f"\n📄 Reporte HTML: {html_path}", fg="green", bold=True))


if __name__ == "__main__":
    cmd_open_redirect()
