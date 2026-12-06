---
name: owasp-top10
description: Catálogo de vulnerabilidades web — OWASP Top 10 (2021) y 50 vulnerabilidades web conocidas más, cada una con método de detección, herramienta y agente. Usar para elegir qué probar y cómo en una auditoría web.
---

# Skill: OWASP Top 10 + 50 vulnerabilidades web (0ctopus)

Catálogo de referencia para la fase web. Para cada vulnerabilidad: **cómo detectarla**,
**herramienta** (propia de 0ctopus o externa del manifiesto) y **agente** sugerido.

> ⚠️ Pruebas activas/intrusivas **solo con autorización** (ver [`autorizacion-alcance`](../autorizacion-alcance/SKILL.md)).
> Preferir detección no destructiva; confirmar manualmente antes de reportar.

## OWASP Top 10 (2021)

| ID | Categoría | Detección | Herramienta | Agente |
|----|-----------|-----------|-------------|--------|
| A01 | Broken Access Control | IDOR, forced browsing, verbos HTTP, escalada | Burp, `ffuf`, manual | `agente-owasp-a01-control-acceso` |
| A02 | Cryptographic Failures | TLS débil, datos sin cifrar, hashes débiles | `testssl.sh`, `sslyze` | `agente-owasp-a02-fallos-cripto` |
| A03 | Injection | SQL/NoSQL/cmd/LDAP/XPath/SSTI | `sqlmap`, `commix`, `nuclei` | `agente-owasp-a03-inyeccion` |
| A04 | Insecure Design | Revisión de lógica y flujos | manual, threat modeling | `agente-owasp-a04-diseno-inseguro` |
| A05 | Security Misconfiguration | Cabeceras, defaults, directorios, errores | `header-analyzer`, `nuclei`, `nikto` | `agente-owasp-a05-misconfiguracion` |
| A06 | Vulnerable & Outdated Components | Versiones, CVE de componentes | `nuclei`, `retire`, `trivy` | `agente-owasp-a06-componentes-vulnerables` |
| A07 | Identification & Auth Failures | Fuerza bruta, sesión, MFA, reset | `hydra`, manual | `agente-owasp-a07-fallos-autenticacion` |
| A08 | Software & Data Integrity Failures | Deserialización, CI/CD, update inseguro | `nuclei`, manual | `agente-owasp-a08-integridad` |
| A09 | Logging & Monitoring Failures | Cobertura de logs, alertas | revisión/entrevista | `agente-owasp-a09-logging-monitoreo` |
| A10 | SSRF | Peticiones a recursos internos | `nuclei`, Burp, manual | `agente-owasp-a10-ssrf` |

## 50 vulnerabilidades web conocidas (adicionales / de detalle)

### Inyección
1. **SQL Injection** — `sqlmap` · `agente-sql-injection`
2. **SQL Injection ciega (blind/time-based)** — `sqlmap --technique=BT` · `agente-sql-injection-ciega`
3. **NoSQL Injection** — `nosqlmap`, payloads `$ne/$gt` · `agente-nosql-injection`
4. **Command Injection** — `commix` · `agente-command-injection`
5. **LDAP Injection** — payloads `*)(` · `agente-ldap-injection`
6. **XPath Injection** — payloads XPath · `agente-xpath-injection`
7. **SSTI (Server-Side Template Injection)** — `tplmap`, `{{7*7}}` · `agente-ssti`
8. **XXE (XML External Entity)** — entidades externas, `nuclei` · `agente-xxe`
9. **CRLF Injection / HTTP response splitting** — `crlfuzz` · `agente-crlf-injection`
10. **Host Header Injection** — header `Host` manipulado · `agente-host-header-injection`
11. **Expression Language / OGNL Injection** — payloads EL · `agente-ssti`
12. **SSI Injection (Server-Side Includes)** — `<!--#exec` · `agente-command-injection`

### Cross-Site Scripting
13. **XSS reflejado** — `dalfox`, `XSStrike` · `agente-xss-reflejado`
14. **XSS almacenado** — inyección persistente · `agente-xss-almacenado`
15. **XSS basado en DOM** — análisis de sinks JS · `agente-xss-dom`

### Control de acceso y autenticación
16. **IDOR** — manipular identificadores · `agente-idor`
17. **Path Traversal / LFI** — `../`, `ffuf` · `agente-path-traversal`
18. **Remote File Inclusion (RFI)** — inclusión remota · `agente-lfi-rfi`
19. **Broken Authentication** — flujos de login · `agente-auth-sesiones`
20. **Session Fixation / sesión débil** — cookies de sesión · `agente-auth-sesiones`
21. **JWT inseguro** (alg=none, clave débil) — `jwt_tool` · `agente-jwt`
22. **OAuth2/OIDC misconfig** — redirect_uri, state · `agente-oauth-oidc`
23. **SAML mal implementado** — firmas, XSW · `agente-saml`
24. **MFA bypass** — flujos de segundo factor · `agente-mfa-bypass`
25. **Password reset poisoning** — Host header en reset · `agente-password-reset`
26. **Enumeración de usuarios** — mensajes/tiempos distintos · `agente-enum-usuarios`
27. **Rate limiting ausente / fuerza bruta** — `hydra` · `agente-rate-limiting`
28. **Mass assignment / over-posting** — parámetros extra · `agente-mass-assignment`
29. **Escalada de privilegios (horizontal/vertical)** — roles · `agente-owasp-a01-control-acceso`
30. **Verb tampering / métodos HTTP** — PUT/DELETE/TRACE · `agente-owasp-a01-control-acceso`

### Protocolo, cliente y caché
31. **CSRF** — tokens anti-CSRF · `agente-csrf`
32. **CORS misconfigurado** — `cors-check` · `agente-cors`
33. **Clickjacking** — `clickjacking` · `agente-clickjacking`
34. **Open Redirect** — `open-redirect`, `oralyzer` · `agente-open-redirect`
35. **HTTP Request Smuggling** — `smuggler` · `agente-request-smuggling`
36. **Web Cache Poisoning** — headers no clave · `agente-cache-poisoning`
37. **Web Cache Deception** — extensiones engañosas · `agente-cache-poisoning`
38. **WebSocket inseguro** — origen, auth · `agente-websocket`
39. **Prototype Pollution** — `__proto__` · `agente-prototype-pollution`
40. **Race conditions / TOCTOU** — peticiones concurrentes · `agente-race-condition`
41. **HTTP Parameter Pollution (HPP)** — parámetros duplicados · `agente-hpp`
42. **Dependency Confusion** — paquetes internos · `agente-fuga-secretos`

### Exposición y configuración
43. **Sensitive data exposure / info disclosure** — `nuclei`, `nikto` · `agente-exposicion-datos`
44. **Directory listing** — índices abiertos · `agente-exposicion-datos`
45. **Backup / código fuente expuesto** (.git, .bak) — `ffuf`, `nuclei` · `agente-exposicion-datos`
46. **Cabeceras de seguridad faltantes** — `header-analyzer` · `agente-cabeceras-http`
47. **CSP débil / cookies inseguras** — `csp-cookies` · `agente-csp-cookies`
48. **Subdomain takeover** — `subdomain-takeover`, `subzy` · `agente-subdomain-takeover`
49. **Insecure Deserialization** — objetos serializados · `agente-deserializacion`
50. **File upload inseguro** — tipo/extensión/contenido · `agente-file-upload`

### API y lógica
- **GraphQL (introspección, batching)** — `graphw00f` · `agente-graphql`
- **API: BOLA/BFLA (OWASP API Top 10)** — autorización por objeto/función · `agente-api-security`
- **Business logic flaws** — abuso de flujos · `agente-business-logic`
- **WAF bypass** — evasión de filtros · `agente-waf-bypass`

## Cómo usar este catálogo

1. Elegí las vulnerabilidades aplicables según el fingerprint (skill `auditoria-web`).
2. Delegá en el agente correspondiente, que invoca la herramienta.
3. Confirmá manualmente antes de reportar; documentá con la plantilla de hallazgo y CVSS.
