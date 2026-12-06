# Archivo: tools/web/subdomain_takeover.py
# Detección básica de subdomain takeover: CNAME colgante hacia servicios conocidos
# cuya página de error indica que el recurso no está reclamado.

import os
import click
from config import HOST as DEFAULT_HOST

# Huellas (fingerprints) de servicios comunes vulnerables a takeover.
HUELLAS = {
    "GitHub Pages": ["There isn't a GitHub Pages site here", "github.io"],
    "Amazon S3": ["NoSuchBucket", "The specified bucket does not exist", "s3.amazonaws.com"],
    "Heroku": ["No such app", "herokuapp.com"],
    "Azure": ["Web Site not found", "azurewebsites.net", "cloudapp.net"],
    "Fastly": ["Fastly error: unknown domain"],
    "Shopify": ["Sorry, this shop is currently unavailable", "myshopify.com"],
    "Zendesk": ["Help Center Closed", "zendesk.com"],
    "Pantheon": ["The gods are wise", "pantheonsite.io"],
    "Readme.io": ["Project doesnt exist", "readme.io"],
}


def chequear(dominio: str) -> dict:
    import requests
    try:
        import dns.resolver  # dnspython (dependencia del proyecto)
        tiene_dns = True
    except Exception:  # noqa: BLE001
        tiene_dns = False

    cname = ""
    if tiene_dns:
        try:
            respuestas = dns.resolver.resolve(dominio, "CNAME")
            cname = str(respuestas[0].target).rstrip(".")
        except Exception:  # noqa: BLE001
            cname = ""

    cuerpo = ""
    servicio = "—"
    vulnerable = False
    try:
        r = requests.get(f"http://{dominio}", timeout=10, allow_redirects=True)
        cuerpo = r.text[:4000]
    except Exception:  # noqa: BLE001
        cuerpo = ""

    objetivo = (cname + " " + cuerpo).lower()
    for serv, patrones in HUELLAS.items():
        if any(p.lower() in objetivo for p in patrones):
            # Señal fuerte: huella de error de "no reclamado" en el cuerpo
            if any(p.lower() in cuerpo.lower() for p in patrones):
                servicio, vulnerable = serv, True
                break
            servicio = serv  # al menos apunta al servicio por CNAME
    return {"dominio": dominio, "cname": cname or "—", "servicio": servicio, "vulnerable": vulnerable}


@click.command(name="subdomain-takeover")
@click.argument("dominio", required=False)
def cmd_subdomain_takeover(dominio):
    """Chequea indicios de subdomain takeover (CNAME colgante a servicios conocidos)."""
    dominio = dominio or DEFAULT_HOST
    click.echo(f"🪝 Chequeando subdomain takeover en: {click.style(dominio, fg='cyan')}\n")
    data = chequear(dominio)

    if data["vulnerable"]:
        click.echo(click.style(f"  ✘ Posible takeover: {data['servicio']} (CNAME {data['cname']})", fg="red"))
    elif data["servicio"] != "—":
        click.echo(click.style(f"  ⚠ Apunta a {data['servicio']} (CNAME {data['cname']}); verificar manualmente", fg="yellow"))
    else:
        click.echo(click.style("  ✔ Sin indicios de takeover", fg="green"))

    os.makedirs("output", exist_ok=True)
    from tools import report
    html_path = report.save(
        tool="subdomain-takeover", title="Chequeo de subdomain takeover", target=dominio,
        stats=[report.stat("Servicio", data["servicio"], "info"),
               report.stat("Estado", "Posible takeover" if data["vulnerable"] else "Sin indicios",
                           "bad" if data["vulnerable"] else "ok")],
        sections=[report.keyvalue("Detalle", {
            "Dominio": data["dominio"],
            "CNAME": data["cname"],
            "Servicio detectado": data["servicio"],
            "Resultado": "Posible takeover" if data["vulnerable"] else "Sin indicios claros",
        })],
    )
    click.echo(click.style(f"\n📄 Reporte HTML: {html_path}", fg="green", bold=True))


if __name__ == "__main__":
    cmd_subdomain_takeover()
