# Catálogo de agentes — 0ctopus

**119 agentes** del framework de auditorías autorizadas. El `orquestador-auditoria` coordina y
delega en **líderes de equipo** por dominio, que arman sus escuadrones; `agente-priorizacion-hallazgos`
y `agente-reporte` consolidan. Modelo de colaboración: [`../../marco/TRABAJO-EN-EQUIPO.md`](../../marco/TRABAJO-EN-EQUIPO.md).

> ⚠️ Todos trabajan **solo sobre objetivos autorizados**. Ver [`../../marco/AUTORIZACION.md`](../../marco/AUTORIZACION.md).

## Coordinación y entorno (10)
- `orquestador-auditoria` — orquestador general.
- `centinela-alcance` — valida autorización/alcance (fase 0).
- `agente-entorno` — instala/actualiza/verifica herramientas y prepara auditorías.
- `agente-lider-recon` · `agente-lider-red` · `agente-lider-web` · `agente-lider-infra` — líderes de equipo.
- `agente-priorizacion-hallazgos` — triage/CVSS · `agente-analisis-vulnerabilidad` — ficha de explotación (CVE/PoC) · `agente-reporte` — reporte consolidado.

## Reconocimiento (7)
`agente-recon-dns` · `agente-enum-subdominios` · `agente-whois` · `agente-wayback` · `agente-geoip` · `agente-osint` · `agente-postura-email`

## Red y red local / LAN (12)
`agente-escaneo-puertos` · `agente-nmap` · `agente-descubrimiento-hosts` · `agente-lan-discovery` · `agente-enum-servicios` · `agente-enum-smb` · `agente-enum-snmp` · `agente-captura-paquetes` · `agente-segmentacion-red` · `agente-lan-vulnerabilidades` · `agente-auditoria-servidor` · `agente-cve`

## Web — base e infraestructura (10)
`agente-tecnologias` · `agente-waf` · `agente-cabeceras-http` · `agente-tls-ssl` · `agente-crawling-directorios` · `agente-fuzzing-web` · `agente-paneles-admin` · `agente-superficie-vulns` · `agente-escaneo-plantillas` · `agente-cms`

## Web — OWASP Top 10 (10)
`agente-owasp-a01-control-acceso` · `agente-owasp-a02-fallos-cripto` · `agente-owasp-a03-inyeccion` · `agente-owasp-a04-diseno-inseguro` · `agente-owasp-a05-misconfiguracion` · `agente-owasp-a06-componentes-vulnerables` · `agente-owasp-a07-fallos-autenticacion` · `agente-owasp-a08-integridad` · `agente-owasp-a09-logging-monitoreo` · `agente-owasp-a10-ssrf`

## Web — inyección (12)
`agente-sql-injection` · `agente-sql-injection-ciega` · `agente-nosql-injection` · `agente-command-injection` · `agente-ldap-injection` · `agente-xpath-injection` · `agente-ssti` · `agente-xxe` · `agente-crlf-injection` · `agente-host-header-injection` · `agente-deserializacion` · `agente-file-upload`

## Web — XSS y lado cliente (12)
`agente-xss-reflejado` · `agente-xss-almacenado` · `agente-xss-dom` · `agente-csrf` · `agente-cors` · `agente-clickjacking` · `agente-open-redirect` · `agente-request-smuggling` · `agente-cache-poisoning` · `agente-websocket` · `agente-prototype-pollution` · `agente-hpp`

## Web — autenticación y control de acceso (13)
`agente-idor` · `agente-path-traversal` · `agente-lfi-rfi` · `agente-auth-sesiones` · `agente-jwt` · `agente-oauth-oidc` · `agente-saml` · `agente-mfa-bypass` · `agente-password-reset` · `agente-enum-usuarios` · `agente-rate-limiting` · `agente-mass-assignment` · `agente-race-condition`

## Web — exposición y API (7)
`agente-exposicion-datos` · `agente-csp-cookies` · `agente-subdomain-takeover` · `agente-graphql` · `agente-api-security` · `agente-business-logic` · `agente-waf-bypass`

## CMS y plataformas (7)
`agente-wordpress` · `agente-joomla` · `agente-drupal` · `agente-magento` · `agente-prestashop` · `agente-shopify` · `agente-salesforce`

## Configuración y hardening (4)
`agente-hardening-ssh` · `agente-config-servidor` · `agente-hardening-so` · `agente-bbdd`

## Nube y contenedores (6)
`agente-postura-cloud` · `agente-buckets` · `agente-kubernetes` · `agente-docker` · `agente-iac` · `agente-config-contenedores`

## Dependencias y código (4)
`agente-dependencias` · `agente-sast` · `agente-sbom` · `agente-fuga-secretos`

## Criptografía y credenciales (3)
`agente-identificar-hash` · `agente-cripto` · `agente-cracking-credenciales`

## Wireless (2)
`agente-wifi` · `agente-wifi-pmkid`

---
**Total: 119 agentes.** Skills de dominio en [`../skills/`](../skills/). Cómo agregar uno:
[`../../marco/AGREGAR-AGENTES.md`](../../marco/AGREGAR-AGENTES.md).
