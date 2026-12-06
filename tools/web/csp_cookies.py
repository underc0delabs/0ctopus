# Archivo: tools/web/csp_cookies.py
# Análisis de Content-Security-Policy y de los flags de seguridad de las cookies.

import os
import click
import requests
from datetime import datetime
from config import URL_BASE as DEFAULT_URL

# Directivas CSP consideradas inseguras si aparecen
CSP_RIESGOS = {
    "unsafe-inline": "Permite scripts/estilos en línea (riesgo XSS)",
    "unsafe-eval": "Permite eval() (riesgo XSS)",
    "*": "Comodín demasiado permisivo",
    "data:": "Permite esquemas data: (posible exfiltración/XSS)",
}


def analizar(url: str) -> dict:
    r = requests.get(url, timeout=10, allow_redirects=True)
    headers = dict(r.headers)
    csp = headers.get("Content-Security-Policy", "")

    riesgos_csp = []
    if not csp:
        riesgos_csp.append(("(sin CSP)", "No se encontró Content-Security-Policy"))
    else:
        low = csp.lower()
        for token, desc in CSP_RIESGOS.items():
            if token in low:
                riesgos_csp.append((token, desc))

    # Cookies y sus flags
    cookies = []
    for ck in r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") else r.headers.get("Set-Cookie", "").split("\n"):
        if not ck:
            continue
        nombre = ck.split("=", 1)[0].strip()
        low = ck.lower()
        cookies.append({
            "nombre": nombre,
            "httponly": "httponly" in low,
            "secure": "secure" in low,
            "samesite": "samesite" in low,
        })
    return {"url": r.url, "csp": csp, "riesgos_csp": riesgos_csp, "cookies": cookies}


@click.command(name="csp-cookies")
@click.argument("url", required=False)
def cmd_csp_cookies(url):
    """Analiza la CSP y los flags de seguridad de las cookies (HttpOnly/Secure/SameSite)."""
    url = url or DEFAULT_URL
    click.echo(f"🍪 Analizando CSP y cookies de: {click.style(url, fg='cyan')}\n")
    try:
        data = analizar(url)
    except Exception as e:
        raise click.ClickException(f"❌ Error: {e}")

    if data["csp"]:
        click.echo(click.style(f"CSP: {data['csp'][:120]}...", fg="blue"))
    for token, desc in data["riesgos_csp"]:
        click.echo(click.style(f"  ⚠ {token}: {desc}", fg="red"))
    click.echo()
    for c in data["cookies"]:
        faltan = [f for f, ok in (("HttpOnly", c["httponly"]), ("Secure", c["secure"]), ("SameSite", c["samesite"])) if not ok]
        color = "red" if faltan else "green"
        click.echo(click.style(f"  {'✘' if faltan else '✔'} {c['nombre']}: faltan {', '.join(faltan) or 'nada'}", fg=color))

    os.makedirs("output", exist_ok=True)
    from tools import report
    cookie_rows = [[c["nombre"],
                    "Sí" if c["httponly"] else "No",
                    "Sí" if c["secure"] else "No",
                    "Sí" if c["samesite"] else "No",
                    "OK" if (c["httponly"] and c["secure"] and c["samesite"]) else "Revisar"]
                   for c in data["cookies"]]
    csp_rows = [[t, d] for t, d in data["riesgos_csp"]] or [["—", "Sin hallazgos de CSP"]]
    html_path = report.save(
        tool="csp-cookies", title="CSP y seguridad de cookies", target=data["url"],
        stats=[report.stat("CSP", "Presente" if data["csp"] else "Ausente",
                           "ok" if data["csp"] else "bad"),
               report.stat("Cookies", len(data["cookies"])),
               report.stat("Riesgos CSP", len(data["riesgos_csp"]), "warn")],
        sections=[report.table("Riesgos en CSP", ["Directiva", "Descripción"], csp_rows),
                  report.table("Flags de cookies", ["Cookie", "HttpOnly", "Secure", "SameSite", "Estado"],
                               cookie_rows, status_col=4)],
    )
    click.echo(click.style(f"\n📄 Reporte HTML: {html_path}", fg="green", bold=True))


if __name__ == "__main__":
    cmd_csp_cookies()
