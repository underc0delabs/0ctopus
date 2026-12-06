# Capa agéntica

![Arquitectura](assets/architecture.svg)

0ctopus incluye un **framework de orquestación de agentes** para Claude Code (`.claude/`) que conduce
auditorías **autorizadas** con lenguaje natural, de forma ordenada y trazable. Documentación completa
en [`../marco/`](../marco/).

## Roles

- **Orquestador** — `orquestador-auditoria`: confirma alcance/autorización, planifica y delega.
- **Líderes de equipo** — `agente-lider-recon`, `agente-lider-red`, `agente-lider-web`,
  `agente-lider-infra`: cada uno coordina a su escuadrón de especialistas y consolida su parte.
  Así los agentes **colaboran** en un reporte completo (ver [`../marco/TRABAJO-EN-EQUIPO.md`](../marco/TRABAJO-EN-EQUIPO.md)).
- **Centinela** — `centinela-alcance`: valida la autorización antes de cualquier acción activa.
- **Especialistas** — por dominio (ver catálogo en [`../.claude/agents/README.md`](../.claude/agents/README.md)).
- **Triage y reporte** — `agente-priorizacion-hallazgos` y `agente-reporte`: priorizan y consolidan en `output/`.

**119 agentes** y **15 skills** en total.

## Dominios cubiertos

Reconocimiento/OSINT · Red e infraestructura · **Red local (LAN)** · Escaneo de servidores
(puertos/servicios/versiones/CVE) · **Web — OWASP Top 10 + 50 vulnerabilidades conocidas**
(inyección, XSS, auth/acceso, exposición, API/GraphQL, etc.) · **CMS/plataformas** (WordPress,
Joomla, Drupal, Magento, PrestaShop, Shopify, Salesforce) · Configuración/Hardening (SSH, SO, bbdd) ·
Nube/Contenedores (AWS/Azure/GCP, Kubernetes, Docker, IaC) · Dependencias/Código (SCA, SAST, SBOM,
secretos) · Criptografía/Credenciales · Wireless (WiFi).

## Skills

En `.claude/skills/` hay 15 skills de metodología: `autorizacion-alcance`, `reconocimiento`, `osint`,
`descubrimiento-red`, `auditoria-web`, `owasp-top10`, `auditoria-cms`, `tls-cripto`,
`hardening-configuracion`, `cloud-contenedores`, `analisis-dependencias`, `auditoria-wifi`,
`priorizacion-cvss`, `reportes`.

## Herramientas

Los agentes invocan herramientas **propias** (`tools/<categoría>/`) y **externas** (nmap, nuclei,
sqlmap, …), estas últimas mantenidas al día por el actualizador (`python 0ctopus.py actualizar`).
Ver [`../marco/HERRAMIENTAS.md`](../marco/HERRAMIENTAS.md).

## Uso típico

> *"Auditá la seguridad de underc0de.org"*

El orquestador: (1) valida alcance (`centinela-alcance`) → (2) delega en los líderes de equipo
(recon → red/web/infra en paralelo, cada uno coordinando a su escuadrón) → (3) triage con
`agente-priorizacion-hallazgos` → (4) `agente-reporte` consolida → (5) abrís `output/index.html`.
Todo queda registrado en `auditorias/<nombre>/`.

## Autorización

Todos los agentes trabajan **solo sobre objetivos autorizados**. Las técnicas intrusivas requieren
permiso explícito. Ver [`../marco/AUTORIZACION.md`](../marco/AUTORIZACION.md), [security.md](security.md) y `CLAUDE.md`.
