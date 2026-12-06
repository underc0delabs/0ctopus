# Trabajo en equipo entre agentes

Los agentes de 0ctopus **colaboran** para producir un reporte completo. No trabajan aislados: se
coordinan en cascada, comparten hallazgos y se pasan contexto entre fases.

## Cómo colaboran (fan-out / fan-in)

```
            orquestador-auditoria
                     │  (reparte por dominio)
   ┌─────────────┬───┴────┬──────────────┬─────────────┐
   ▼             ▼        ▼              ▼             ▼
lider-recon  lider-red  lider-web   lider-infra   (cripto/wifi)
   │             │        │              │
 (fan-out a sus especialistas en paralelo; fan-in de sus hallazgos)
   └─────────────┴────────┴──────────────┘
                     │  (todos escriben en el mismo lugar)
         auditorias/<n>/hallazgos/  ◄── almacén compartido
                     │
        agente-priorizacion-hallazgos  →  agente-reporte  →  output/
```

### 1. Coordinadores de equipo (líderes)

Cada dominio tiene un **líder** que arma el equipo y consolida su parte:

| Líder | Coordina a |
|-------|-----------|
| `agente-lider-recon` | recon-dns, enum-subdominios, whois, wayback, geoip, osint, postura-email |
| `agente-lider-red` | escaneo-puertos, nmap, descubrimiento-hosts, lan-discovery, enum-servicios/smb/snmp, auditoria-servidor, cve |
| `agente-lider-web` | tecnologias, cabeceras-http, tls-ssl, crawling, fuzzing, escaneo-plantillas, los OWASP A01–A10, las vulns específicas (SQLi, XSS, CSRF, SSRF…), CMS |
| `agente-lider-infra` | hardening-ssh/so, config-servidor, bbdd, postura-cloud, buckets, kubernetes, docker, iac, dependencias, sast, sbom, fuga-secretos |

El líder **lanza en paralelo** a sus especialistas, **junta** (fan-in) sus bloques de handoff y
entrega un sub-reporte consolidado del dominio al orquestador.

> Si el entorno no permite que un subagente delegue en otros, el orquestador cumple el rol del
> líder directamente: lanza a los especialistas del dominio y consolida. El resultado es el mismo.

### 2. Almacén compartido de hallazgos

Todos los agentes escriben sus hallazgos en `auditorias/<nombre>/hallazgos/` con el formato de la
[`plantilla de hallazgo`](plantillas/plantilla-hallazgo.md). Así un agente puede **leer** lo que
encontraron los demás y construir sobre eso (colaboración por estado compartido), y la
deduplicación/priorización final es simple.

### 3. Paso de contexto entre fases

El recon alimenta a las demás fases. El orquestador (o el líder) **pasa los resultados** de una
fase a la siguiente en el encargo:

- Subdominios/hosts de `lider-recon` → objetivos para `lider-red` y `lider-web`.
- Versiones de servicios de `lider-red` → `agente-cve` para mapear vulnerabilidades.
- Tecnología detectada por `agente-tecnologias` → elige los agentes web y de CMS pertinentes.

## Ejemplo: "auditá la web de ejemplo.org"

1. `orquestador-auditoria` valida alcance (`centinela-alcance`) y delega en `agente-lider-web`.
2. `agente-lider-web` arma el equipo y lanza en paralelo:
   - `agente-tecnologias` + `agente-waf` (fingerprint).
   - `agente-cabeceras-http`, `agente-tls-ssl`, `agente-csp-cookies` (configuración).
   - `agente-crawling-directorios`, `agente-fuzzing-web`, `agente-paneles-admin` (superficie).
   - `agente-escaneo-plantillas` y los agentes OWASP/específicos según la tecnología.
   - `agente-wordpress`/`agente-magento`/… si corresponde al CMS detectado.
3. Cada especialista deja sus hallazgos en el almacén compartido.
4. `agente-lider-web` consolida el sub-reporte web y lo devuelve al orquestador.
5. `agente-priorizacion-hallazgos` prioriza todo y `agente-reporte` arma el **reporte completo**.

## Reglas de la colaboración

- **Objetivo y alcance explícitos** en cada encargo (ver [`PROTOCOLO-COMUNICACION.md`](PROTOCOLO-COMUNICACION.md)).
- **Paralelo** cuando las tareas son independientes; **en serie** cuando una depende de otra.
- **Sin duplicar**: si un hallazgo ya está en el almacén, se referencia, no se repite.
- **Trazabilidad**: todo queda en `auditorias/<nombre>/` y en `output/`.
