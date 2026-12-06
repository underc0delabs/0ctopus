# Archivo: tools/web/cors_check.py
# Detección de malas configuraciones de CORS (Cross-Origin Resource Sharing).

import os
import click
import requests
from datetime import datetime
from config import URL_BASE as DEFAULT_URL

PRUEBAS = [
    ('Reflejo de Origin arbitrario', 'https://evil-0ctopus.example'),
    ('Origin nulo', 'null'),
    ('Subdominio falso', None),  # se calcula a partir del host
]


def analizar_cors(url: str) -> dict:
    """Prueba varios Origin y evalúa las cabeceras Access-Control-Allow-*."""
    from urllib.parse import urlparse
    host = urlparse(url).netloc or url
    pruebas = [(n, o) for n, o in PRUEBAS]
    pruebas[2] = ('Subdominio falso', f'https://evil.{host}')

    resultados = []
    for nombre, origin in pruebas:
        try:
            r = requests.get(url, headers={'Origin': origin}, timeout=10, allow_redirects=True)
            acao = r.headers.get('Access-Control-Allow-Origin', '')
            acac = r.headers.get('Access-Control-Allow-Credentials', '')
            refleja = acao == origin or acao == '*'
            credenciales = acac.lower() == 'true'
            vulnerable = refleja and (acao == origin or (acao == '*' and credenciales))
            severidad = 'bad' if (vulnerable and credenciales) else ('warn' if vulnerable else 'ok')
            resultados.append({
                'prueba': nombre, 'origin': origin, 'acao': acao or '—',
                'acac': acac or '—', 'vulnerable': vulnerable, 'severidad': severidad,
            })
        except Exception as e:  # noqa: BLE001
            resultados.append({'prueba': nombre, 'origin': origin, 'acao': f'error: {e}',
                               'acac': '—', 'vulnerable': False, 'severidad': 'muted'})
    return {'url': url, 'resultados': resultados}


@click.command(name='cors-check')
@click.argument('url', required=False)
def cmd_cors(url):
    """Prueba malas configuraciones de CORS en una URL."""
    url = url or DEFAULT_URL
    click.echo(f"🌐 Analizando CORS de: {click.style(url, fg='cyan')}\n")
    try:
        data = analizar_cors(url)
    except Exception as e:
        raise click.ClickException(f"❌ Error: {e}")

    vulns = sum(1 for r in data['resultados'] if r['vulnerable'])
    for r in data['resultados']:
        color = 'red' if r['vulnerable'] else 'green'
        marca = '✘' if r['vulnerable'] else '✔'
        click.echo(click.style(f"  {marca} {r['prueba']}: ACAO={r['acao']} ACAC={r['acac']}", fg=color))

    os.makedirs('output', exist_ok=True)
    from tools import report
    rows = [[r['prueba'], r['origin'], r['acao'], r['acac'],
             'VULNERABLE' if r['vulnerable'] else 'OK'] for r in data['resultados']]
    html_path = report.save(
        tool='cors-check', title='Análisis de CORS', target=url,
        stats=[report.stat('Pruebas', len(data['resultados'])),
               report.stat('Vulnerables', vulns, 'bad' if vulns else 'ok')],
        sections=[report.table('Resultados CORS',
                               ['Prueba', 'Origin enviado', 'Allow-Origin', 'Allow-Credentials', 'Estado'],
                               rows, status_col=4)],
    )
    click.echo(click.style(f"\n📄 Reporte HTML: {html_path}", fg='green', bold=True))


if __name__ == '__main__':
    cmd_cors()
