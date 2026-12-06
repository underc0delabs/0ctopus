---
name: priorizacion-cvss
description: Priorización y triage de hallazgos — deduplicación, asignación de severidad y CVSS, y ordenamiento por riesgo. Usar en la fase de triage antes del reporte.
---

# Skill: Priorización y CVSS (0ctopus)

Convierte los hallazgos crudos de los agentes en una lista priorizada y sin duplicados.

## Entrada

Hallazgos en `auditorias/<nombre>/hallazgos/HALL-*.md` y los handoffs de los subagentes.

## Procedimiento

1. **Deduplicar**: unificar hallazgos repetidos (mismo activo + misma causa). Conservar la mejor evidencia.
2. **Severidad**: asignar `Crítica / Alta / Media / Baja / Informativa` según impacto × probabilidad.
3. **CVSS v3.1** (opcional pero recomendado): calcular el vector base
   (AV/AC/PR/UI/S/C/I/A) y el puntaje. Rango → severidad:
   - 9.0–10.0 Crítica · 7.0–8.9 Alta · 4.0–6.9 Media · 0.1–3.9 Baja.
4. **Contexto**: ajustar por exposición real (¿Internet vs interno?), datos afectados y
   existencia de exploit público.
5. **Ordenar**: de mayor a menor riesgo; agrupar por activo/categoría si ayuda.

## Criterios rápidos de severidad

| Severidad | Ejemplos |
|-----------|----------|
| Crítica | RCE, SQLi explotable, credenciales/datos masivos expuestos |
| Alta | Auth bypass, SSRF a interno, deserialización, takeover |
| Media | XSS, CORS laxo, TLS débil, cabeceras faltantes en app sensible |
| Baja | Info disclosure menor, cookies sin flags en recursos no sensibles |
| Informativa | Buenas prácticas, hallazgos sin impacto directo |

## Salida

Lista priorizada con id, título, severidad, CVSS, activo y recomendación — lista para que
`agente-reporte` arme el consolidado. No inflar ni minimizar: justificar cada severidad.
