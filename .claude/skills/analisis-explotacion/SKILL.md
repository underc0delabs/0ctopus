---
name: analisis-explotacion
description: Documenta cada vulnerabilidad confirmada con su CVE, CVSS, técnica de explotación/PoC, referencias y remediación — para validar el riesgo en auditorías autorizadas. Usar tras confirmar un hallazgo, antes del reporte.
---

# Skill: Análisis y documentación de explotación (0ctopus)

Para cada **vulnerabilidad confirmada**, armá una **ficha** que demuestre el riesgo de forma clara
y accionable. Objetivo: que el reporte explique *qué es, cómo se explota, cuánto importa y cómo se
arregla* — en el marco de una **auditoría autorizada**.

## ⚠️ Autorización (importante)

- La documentación de explotación es para **validar y demostrar** el riesgo sobre el **objetivo
  autorizado**, no para atacar terceros.
- **Ejecutar** un exploit/PoC es una técnica **intrusiva**: requiere **permiso expreso** en el
  `ALCANCE.md`. Si no está autorizado, documentá la vía de explotación de forma **conceptual** (sin
  ejecutarla) y marcalo.
- No incluyas datos sensibles reales (credenciales, PII) en claro en la ficha.

## Fuentes de CVE / exploits

- **CVE / CVSS**: NVD (nvd.nist.gov), base de datos del fabricante, `nuclei` (plantillas por CVE).
- **Exploits/PoC**: `searchsploit` (Exploit-DB), repos oficiales de PoC, advisories del fabricante.
- **Versión → vulnerabilidad**: `agente-cve` y `nmap --script vulners`, `grype`/`osv-scanner` (dependencias).

```bash
searchsploit <producto> <version>
nuclei -u <objetivo> -tags cve
nmap --script vulners -sV <host>
```

## Ficha por vulnerabilidad (estructura)

1. **Resumen**: qué es, en una frase.
2. **CVE(s) y CVSS**: identificadores, vector y puntaje; severidad.
3. **Componente/versión afectada** y precondiciones.
4. **Vía de explotación / PoC**: pasos para reproducir/validar (conceptual si no hay permiso de ejecución).
5. **Evidencia**: salida de la herramienta, request/response (sin exponer secretos).
6. **Impacto**: qué logra un atacante (confidencialidad/integridad/disponibilidad).
7. **Remediación**: parche/versión, mitigación, configuración.
8. **Referencias**: NVD, Exploit-DB, advisory del fabricante, OWASP/CWE.

## Salida

Agregá la ficha al hallazgo (`auditorias/<n>/hallazgos/HALL-XXX.md`) y marcala para que
`agente-reporte` la incluya en el reporte técnico. Verificá cada CVE/aplicabilidad: no reportes
CVE que no apliquen a la versión/condición reales.
