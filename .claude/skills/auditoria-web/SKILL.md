---
name: auditoria-web
description: Metodología de auditoría de aplicaciones web — descubrimiento, fingerprinting, cabeceras, TLS, fuzzing, escaneo por plantillas y pruebas de vulnerabilidades. Usar en la fase web. Para el catálogo de vulnerabilidades ver la skill owasp-top10.
---

# Skill: Auditoría web (0ctopus)

Guía general para auditar una aplicación web. El **catálogo de vulnerabilidades** (OWASP Top 10 +
50 más) está en la skill [`owasp-top10`](../owasp-top10/SKILL.md).

## Herramientas propias (CLI 0ctopus)

```bash
python 0ctopus.py header-analyzer <url>        # cabeceras de seguridad
python 0ctopus.py dirb --url <url> [--max-depth N --verbose]   # crawling de directorios
python 0ctopus.py find-admin <url>             # paneles de administración
python 0ctopus.py vuln-check --url <url>       # chequeo rápido de superficie
python 0ctopus.py cors-check <url>             # malas configuraciones CORS
python 0ctopus.py csp-cookies <url>            # CSP + flags de cookies
python 0ctopus.py open-redirect <url>          # open redirect
python 0ctopus.py clickjacking <url>           # X-Frame-Options / frame-ancestors
python 0ctopus.py subdomain-takeover <dominio> # CNAME colgante
```

## Herramientas externas (ver manifiesto)

- Fingerprint: `whatweb`, `httpx`; WAF: `wafw00f`.
- Contenido/fuzzing: `ffuf`, `feroxbuster`, `gobuster`, `dirsearch`, `katana`; parámetros: `arjun`, `paramspider`.
- Vulnerabilidades: `nuclei` (plantillas), `nikto`; específicas: `sqlmap`, `dalfox`, `commix`, etc. (ver `owasp-top10`).
- CMS: `wpscan`, `cmseek`.

## Metodología

1. **Fingerprint**: `whatweb`/`httpx` (tecnologías), `wafw00f` (WAF).
2. **Superficie**: `dirb`/`ffuf` (contenido), `arjun` (parámetros), `find-admin` (paneles).
3. **Configuración**: `header-analyzer`, `csp-cookies`, `cors-check`, TLS (skill `tls-cripto`).
4. **Escaneo amplio**: `nuclei`, `nikto`.
5. **Pruebas dirigidas** por clase de vulnerabilidad → delegar a los agentes de `owasp-top10`.
6. Documentar cada hallazgo con severidad y evidencia.

## Autorización

Todo esto es **activo**: solo sobre URLs autorizadas. Pruebas intrusivas (inyección, fuzzing
agresivo) requieren permiso expreso.
