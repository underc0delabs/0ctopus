# Catálogo de agentes y habilidades

Vista por fase del framework. El catálogo completo y agrupado por dominio está en
[`../.claude/agents/README.md`](../.claude/agents/README.md). Flujo: [`FLUJO-DE-TRABAJO.md`](FLUJO-DE-TRABAJO.md).
Colaboración: [`TRABAJO-EN-EQUIPO.md`](TRABAJO-EN-EQUIPO.md).

## Agentes por fase

| Fase | Líder | Especialistas |
|------|-------|---------------|
| **Coordinación** | `orquestador-auditoria` | `centinela-alcance`, `agente-priorizacion-hallazgos`, `agente-reporte` |
| **1 · Recon** | `agente-lider-recon` | recon-dns, enum-subdominios, whois, wayback, geoip, osint, postura-email |
| **2 · Red / LAN** | `agente-lider-red` | escaneo-puertos, nmap, descubrimiento-hosts, lan-discovery, enum-servicios/smb/snmp, captura-paquetes, segmentacion-red, lan-vulnerabilidades, auditoria-servidor, cve |
| **3 · Web** | `agente-lider-web` | base (tecnologias, waf, cabeceras-http, tls-ssl, crawling, fuzzing, paneles-admin, superficie-vulns, escaneo-plantillas, cms); OWASP A01–A10; inyección; XSS/cliente; auth/acceso; exposición/API; CMS (wordpress, joomla, drupal, magento, prestashop, shopify, salesforce) |
| **4 · Config / Nube** | `agente-lider-infra` | hardening-ssh, config-servidor, hardening-so, bbdd, postura-cloud, buckets, kubernetes, docker, iac, config-contenedores |
| **5 · Dependencias / código** | `agente-lider-infra` | dependencias, sast, sbom, fuga-secretos |
| **6 · Cripto** | — | identificar-hash, cripto, cracking-credenciales |
| **7 · Wireless** | — | wifi, wifi-pmkid |
| **8 · Triage / Reporte** | — | priorizacion-hallazgos, reporte |

**Total: 118 agentes.**

## Habilidades (14)

| Skill | Dominio |
|-------|---------|
| `autorizacion-alcance` | Verificación de autorización (fase 0) |
| `reconocimiento` | Recon y mapeo de superficie |
| `osint` | OSINT corporativo |
| `descubrimiento-red` | Red y LAN |
| `auditoria-web` | Metodología web general |
| `owasp-top10` | Catálogo OWASP Top 10 + 50 vulns web |
| `auditoria-cms` | WordPress, Joomla, Drupal, Magento, PrestaShop, Shopify, Salesforce |
| `tls-cripto` | TLS/SSL y criptografía |
| `hardening-configuracion` | Hardening de servidores/SO/SSH/bbdd |
| `cloud-contenedores` | Nube, Kubernetes, contenedores, IaC |
| `analisis-dependencias` | Dependencias, SAST, SBOM, secretos |
| `auditoria-wifi` | Redes inalámbricas |
| `priorizacion-cvss` | Triage y CVSS |
| `reportes` | Reporte HTML de marca |

Cómo agregar: [`AGREGAR-AGENTES.md`](AGREGAR-AGENTES.md) · [`AGREGAR-HABILIDADES.md`](AGREGAR-HABILIDADES.md).
