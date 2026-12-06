---
id: HALL-000
titulo: Título corto y descriptivo del hallazgo
severidad: Informativa        # Crítica | Alta | Media | Baja | Informativa
cvss: ""                       # opcional, ej. 7.5 (CVSS v3.1)
activo: ejemplo.org            # URL / IP / host / recurso afectado
categoria: ""                  # ej. OWASP A05:2021 / CWE-16
estado: abierto               # abierto | confirmado | falso-positivo | remediado
agente: nombre-del-agente      # agente que lo produjo
auditoria: ""                 # carpeta en auditorias/<nombre>
fecha: 2026-01-01
---

## Descripción

<Qué es el problema, en lenguaje claro. Qué comportamiento/configuración lo causa.>

## Evidencia

<Prueba concreta: salida de la herramienta, request/response, ruta del reporte HTML en
`output/reports/...`. Pegá solo lo necesario para demostrarlo. Nunca inventes evidencia.>

## Impacto

<Qué puede pasar si no se corrige, en el contexto del activo auditado.>

## Recomendación

<Cómo remediarlo, de forma accionable. Referencias a guías de hardening si aplica.>

## Referencias

- <enlace a OWASP / CWE / documentación del fabricante>
