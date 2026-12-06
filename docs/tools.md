# Referencia de herramientas

Cada herramienta propia vive en `tools/<categoría>/<nombre>.py`, expone un comando `click` y genera
un **reporte HTML** en `output/reports/`. Categorías: `reconocimiento`, `redes`, `web`, `wireless`,
`cripto` (infra: `mantenimiento`). El motor `tools/report.py` es compartido.

| Comando | Descripción | Objetivo | Categoría |
|---------|-------------|----------|-----------|
| `scan-ports` | Escaneo de puertos con detección de servicio/versión | `--host` | redes |
| `arp-scan` | Descubre hosts en la LAN (ARP) | `--network`, `--timeout` | redes |
| `lan-discovery` | Dispositivos UPnP/SSDP/IoT en la LAN | `--timeout` | redes |
| `service-banner` | Banners de servicios TCP | `<host>`, `--puertos` | redes |
| `sniff-packets` | Captura de paquetes a `.pcap` | `--interface`, `--count`, `--timeout` | redes |
| `dns-recon` | Registros A/AAAA/MX/NS/TXT/CNAME/SOA | `<dominio>` | reconocimiento |
| `enum-subdomains` | Subdominios vía crt.sh + wordlist + DNS | `--domain` | reconocimiento |
| `whois` | Datos WHOIS del dominio | `<dominio>` | reconocimiento |
| `geoip` | Geolocalización de IP | `<ip>` | reconocimiento |
| `wayback-urls` | URLs históricas (Wayback Machine) | `<dominio>`, `--limit` | reconocimiento |
| `vuln-check` | Chequeo de vulnerabilidades (TLS, cabeceras, archivos, CVEs) | `--url` | web |
| `header-analyzer` | Auditoría de cabeceras de seguridad HTTP | `<url>` | web |
| `dirb` | Crawling de directorios internos | `--url`, `--max-depth`, `--verbose` | web |
| `find-admin` | Búsqueda de paneles de administración | `<url>`, `-w`, `-t` | web |
| `cors-check` | Malas configuraciones de CORS | `[url]` | web |
| `csp-cookies` | CSP y flags de seguridad de cookies | `[url]` | web |
| `open-redirect` | Open redirect en parámetros comunes | `[url]` | web |
| `clickjacking` | Protección contra clickjacking | `[url]` | web |
| `subdomain-takeover` | Indicios de subdomain takeover (CNAME colgante) | `[dominio]` | web |
| `hash-identify` | Identifica el tipo probable de un hash | `<hash>` | cripto |
| `wifi-scan` / `wifi-handshake` / `wifi-crack` | Auditoría WiFi | *(interactivo)* | wireless |
| `herramientas` | Estado de las herramientas externas | `--categoria` | mantenimiento |
| `actualizar` | Actualiza repo + deps de Python + herramientas externas | `--repo/--python/--externas/--solo` | mantenimiento |
| `report-build` | Reporte HTML consolidado desde JSON | `<json>` | reportes |
| `rebuild-index` | Regenera el dashboard | — | reportes |

## Herramientas externas

Además de las propias, los agentes usan **herramientas externas** (nmap, nuclei, sqlmap, …) que se
instalan/actualizan con `python 0ctopus.py actualizar --externas`. Manifiesto en
`tools/mantenimiento/herramientas.py`. Ver [`../marco/HERRAMIENTAS.md`](../marco/HERRAMIENTAS.md).

## Notas por categoría

- **Red** (`scan-ports`, `arp-scan`, `lan-discovery`, `service-banner`, `sniff-packets`): `arp-scan` y
  `sniff-packets` requieren privilegios (admin/root) y, en Windows, Npcap.
- **Wireless** (`wifi-*`): requieren hardware compatible y son interactivas.
- **Recon**: rápidas y poco intrusivas; ideales para mapear la superficie.
- **Web**: `dirb`/`find-admin`/`cors-check`/`open-redirect` generan tráfico; confirmá autorización.

## Añadir una herramienta nueva

1. Creá `tools/<categoría>/mi_tool.py` con un comando `@click.command(name='mi-tool')` (`cmd_*`).
2. Al final, generá el reporte: `from tools import report; report.save(tool='mi-tool', title=..., target=..., sections=[...], stats=[...])`.
3. Registrala en `0ctopus.py` (`from tools.<categoría>.mi_tool import cmd_mi_tool` + `cli.add_command(...)`) y agregala al menú.

Ver también [`../CONTRIBUTING.md`](../CONTRIBUTING.md) y [`../marco/HERRAMIENTAS.md`](../marco/HERRAMIENTAS.md).
