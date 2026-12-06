# 0ctopus — Guía para Claude

**0ctopus** es la navaja suiza de seguridad de **Underc0de**: una CLI de herramientas en Python +
un **framework de orquestación de agentes** para conducir **auditorías autorizadas** de forma
ordenada y trazable.

## ⚠️ Autorización y alcance (SIEMPRE)

0ctopus es una herramienta **ofensiva usada con fines defensivos**. Antes de ejecutar cualquier
herramienta activa:
- Confirmá que el objetivo está **dentro de un alcance autorizado** (`auditorias/<n>/ALCANCE.md`).
- Objetivo por defecto: el de `config.py` (`underc0de.org`). Otro objetivo requiere **autorización explícita**.
- Técnicas intrusivas (fuerza bruta, cracking, explotación, captura de handshakes) solo con **permiso expreso**.
- Ante un objetivo de un tercero sin autorización: **detenerse y preguntar**.
- Política completa: [`marco/AUTORIZACION.md`](marco/AUTORIZACION.md).

## Estructura del repositorio

```
0ctopus.py            CLI (menú + comandos + actualizador)
config.py             objetivo por defecto
tools/                herramientas propias por tipo de testing
  reconocimiento/ · redes/ · web/ · wireless/ · cripto/
  mantenimiento/      actualizador + manifiesto de herramientas externas
  report.py           motor de reportes de marca (compartido)
.claude/agents/       orquestador + líderes + 119 agentes
.claude/skills/       15 habilidades por dominio
marco/                documentación del framework
auditorias/           trazabilidad por auditoría (versionada)
output/               HTML de marca + dashboard (ignorado por git)
scripts/              instaladores
docs/                 documentación de usuario
```

## Ejecutar herramientas (CLI)

Desde la raíz: `python 0ctopus.py <comando> [opciones]`

- Recon: `dns-recon <dominio>` · `enum-subdomains --domain <d>` · `whois <d>` · `wayback-urls <d>` · `geoip <ip>`
- Red/LAN: `scan-ports --host <h>` · `arp-scan` · `lan-discovery` · `service-banner <h>` · `sniff-packets`
- Web: `header-analyzer <url>` · `dirb --url <url>` · `find-admin <url>` · `vuln-check --url <url>` ·
  `cors-check <url>` · `csp-cookies <url>` · `open-redirect <url>` · `clickjacking <url>` · `subdomain-takeover <d>`
- Cripto: `hash-identify <hash>`  · Wireless: `wifi-scan` · `wifi-handshake` · `wifi-crack`
- Reportes: `report-build <archivo.json>` · `rebuild-index`
- Mantenimiento: `herramientas` (estado) · `actualizar [--repo --python --externas --solo a,b]`

## Dos capas de herramientas

1. **Propias** (`tools/<categoría>/*.py`): Python, versionadas, por tipo de testing.
2. **Externas** (nmap, nuclei, sqlmap, …): **no se bundlean**; se invocan del sistema y las mantiene
   al día el **actualizador** (manifiesto en `tools/mantenimiento/herramientas.py`). Ver
   [`marco/HERRAMIENTAS.md`](marco/HERRAMIENTAS.md). Un agente invoca la herramienta; no la reimplementa.

## Reportes HTML

Cada herramienta genera su HTML con el estilo de Underc0de en `output/reports/`, mantiene
`output/reports.json` y regenera el dashboard `output/index.html`. Motor: `tools/report.py`
(API: `save()`, `build_from_json()`, `rebuild_index()`, helpers `table/keyvalue/listing/text/stat`).

## Capa agéntica

- **Orquestador**: `orquestador-auditoria` — verifica alcance, planifica y delega.
- **Líderes de equipo**: `agente-lider-recon`, `agente-lider-red`, `agente-lider-web`,
  `agente-lider-infra` — coordinan a su escuadrón y consolidan (ver [`marco/TRABAJO-EN-EQUIPO.md`](marco/TRABAJO-EN-EQUIPO.md)).
- **Especialistas**: 119 en total por dominio (recon, red/LAN, web — OWASP Top 10 + 50 vulns —,
  CMS, config/nube, dependencias, cripto, wireless). Catálogo: [`.claude/agents/README.md`](.claude/agents/README.md).
- **Triage/Reporte**: `agente-priorizacion-hallazgos` → `agente-reporte`.
- **Skills** (`.claude/skills/`): metodología por dominio (14).
- Protocolo de handoff y registro de hallazgos: [`marco/PROTOCOLO-COMUNICACION.md`](marco/PROTOCOLO-COMUNICACION.md).

### Uso típico
> "Auditá la seguridad de underc0de.org" → `orquestador-auditoria` valida alcance (`centinela-alcance`),
> delega en los líderes (recon → red/web/infra en paralelo), que coordinan a sus equipos; luego
> triage y reporte. Todo queda en `auditorias/<n>/` y `output/` (abrir `output/index.html`).

## Convenciones de código

- Cada herramienta vive en `tools/<categoría>/<nombre>.py` y expone un comando `click` (`cmd_*`),
  registrado en `0ctopus.py` y en el menú. `report.py` queda en la raíz de `tools/`.
- Salida bajo `output/` (en `.gitignore`: artefactos de ejecución).
- Estilo: `click` + `colorama`, mensajes en español con emojis, reportes TXT/JSON + HTML de marca.
- Reporte HTML desde una herramienta: `from tools import report` → `report.save(...)`.
- Agregar agentes/skills: [`marco/AGREGAR-AGENTES.md`](marco/AGREGAR-AGENTES.md) ·
  [`marco/AGREGAR-HABILIDADES.md`](marco/AGREGAR-HABILIDADES.md).
