# Archivo: tools/web/clickjacking.py
# Chequeo de protección contra clickjacking (X-Frame-Options / CSP frame-ancestors).

import os
import click
import requests
from config import URL_BASE as DEFAULT_URL


def analizar(url: str) -> dict:
    r = requests.get(url, timeout=10, allow_redirects=True)
    h = dict(r.headers)
    xfo = h.get("X-Frame-Options", "")
    csp = h.get("Content-Security-Policy", "")
    frame_ancestors = "frame-ancestors" in csp.lower()
    protegido = bool(xfo) or frame_ancestors
    return {"url": r.url, "xfo": xfo or "—", "frame_ancestors": frame_ancestors,
            "csp": csp, "protegido": protegido}


@click.command(name="clickjacking")
@click.argument("url", required=False)
def cmd_clickjacking(url):
    """Verifica si la URL está protegida contra clickjacking."""
    url = url or DEFAULT_URL
    click.echo(f"🖼️  Chequeando clickjacking en: {click.style(url, fg='cyan')}\n")
    try:
        data = analizar(url)
    except Exception as e:
        raise click.ClickException(f"❌ Error: {e}")

    if data["protegido"]:
        click.echo(click.style(f"  ✔ Protegido (X-Frame-Options={data['xfo']}, "
                               f"frame-ancestors={'sí' if data['frame_ancestors'] else 'no'})", fg="green"))
    else:
        click.echo(click.style("  ✘ Sin protección contra clickjacking "
                               "(falta X-Frame-Options y frame-ancestors)", fg="red"))

    os.makedirs("output", exist_ok=True)
    from tools import report
    html_path = report.save(
        tool="clickjacking", title="Protección contra clickjacking", target=data["url"],
        stats=[report.stat("Estado", "Protegido" if data["protegido"] else "Vulnerable",
                           "ok" if data["protegido"] else "bad")],
        sections=[report.keyvalue("Detalle", {
            "X-Frame-Options": data["xfo"],
            "CSP frame-ancestors": "presente" if data["frame_ancestors"] else "ausente",
            "Resultado": "Protegido" if data["protegido"] else "Vulnerable a clickjacking",
        })],
    )
    click.echo(click.style(f"\n📄 Reporte HTML: {html_path}", fg="green", bold=True))


if __name__ == "__main__":
    cmd_clickjacking()
