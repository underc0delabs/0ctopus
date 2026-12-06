# Changelog

Todos los cambios notables de 0ctopus. Formato basado en *Keep a Changelog* y
versionado semántico (**SemVer**: MAYOR.MENOR.PARCHE). La versión vive en `VERSION` y
`tools/version.py`; consultala con `python 0ctopus.py --version`.

## [1.0.0] — 2026-12-06 · Framework de auditorías

Primera versión estable del framework de orquestación de agentes.

### Agregado
- **Framework de orquestación de agentes** para auditorías autorizadas, documentado en [`marco/`](marco/):
  arquitectura, flujo de trabajo, autorización, protocolo de comunicación, trabajo en equipo,
  catálogo y guías para agregar agentes/skills, con plantillas.
- **118 agentes** curados en español (`.claude/agents/`): orquestador, 4 líderes de equipo
  (recon/red/web/infra), centinela de alcance, triage, reporte y especialistas por dominio
  (recon, red/LAN, web — OWASP Top 10 + 50 vulnerabilidades conocidas —, CMS/plataformas,
  config/hardening, nube/contenedores, dependencias/código, cripto y wireless).
- **14 skills** de metodología (`.claude/skills/`), incluida `owasp-top10` (catálogo de 60 vulns web)
  y `auditoria-cms` (WordPress, Joomla, Drupal, Magento, PrestaShop, Shopify, Salesforce).
- **Trabajo en equipo entre agentes**: líderes de dominio que coordinan escuadrones y almacén
  compartido de hallazgos (`auditorias/<n>/hallazgos/`).
- **Capa de mantenimiento** (`tools/mantenimiento/`): manifiesto de **295 herramientas externas**
  (arsenal estilo Kali) y un **actualizador** — `python 0ctopus.py herramientas` (estado),
  `python 0ctopus.py actualizar` (repo + dependencias de Python + herramientas externas al día) y
  `python 0ctopus.py start` (guía de inicio paso a paso).
- **Instaladores** `scripts/instalar.sh` y `scripts/instalar.ps1`.
- **Nuevas tools propias**: `cors-check`, `csp-cookies`, `open-redirect`, `clickjacking`,
  `subdomain-takeover` (web) y `lan-discovery`, `service-banner` (red local).
- **Trazabilidad por auditoría** (`auditorias/`) con plantilla (`ALCANCE.md`, `NOTAS.md`, `hallazgos/`, `reporte/`).
- Archivos de proyecto: `.editorconfig`, `.gitattributes`, `CONTRIBUTING.md`, este `CHANGELOG.md`.

### Cambiado
- **`tools/` reorganizado por tipo de testing**: `reconocimiento/`, `redes/`, `web/`, `wireless/`,
  `cripto/` (+ `mantenimiento/`). `report.py` queda en la raíz de `tools/` como motor compartido.
- `0ctopus.py`: imports actualizados a los subpaquetes; nuevos comandos registrados en la CLI y el menú.
- `README.md` y `CLAUDE.md` actualizados al framework y la nueva estructura.

### Eliminado
- Catálogo anterior de 307 agentes y 43 skills genéricas (reemplazado por el set curado). Recuperable
  en el historial de git si se necesita.

### Pendiente / mejoras futuras
- Refactor de `0ctopus.py` para mover la lógica de reporte inline a cada tool (reducir el monolito).
- `.claude/settings.json` con allowlist de permisos (crear con `/config`).
