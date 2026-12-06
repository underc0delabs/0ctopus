# Protocolo de comunicación

Cómo se comunican el **orquestador** y los **subagentes** del framework, y cómo se registran
los hallazgos. El objetivo es que toda auditoría sea **trazable y reproducible**.

## 1. Delegación (orquestador → subagente)

El orquestador invoca a un subagente con el tool `Agent`, pasándole **siempre** y de forma explícita:

- **objetivo**: dominio / IP / URL / rango / recurso.
- **alcance**: qué está autorizado y qué no (ver [`AUTORIZACION.md`](AUTORIZACION.md)).
- **auditoría**: carpeta destino en `auditorias/<nombre>/`.
- **tarea**: qué se espera que haga, y el contexto de fases anteriores si es útil.

Ejemplo de encargo:

```
Objetivo: https://ejemplo.org
Alcance: solo ejemplo.org y subdominios en auditorias/ejemplo-2026-01/ALCANCE.md. Sin intrusivo.
Auditoría: auditorias/ejemplo-2026-01
Tarea: auditá las cabeceras de seguridad HTTP y devolvé el bloque de handoff.
```

## 2. Entrega (subagente → orquestador): bloque de handoff

Cada subagente termina devolviendo **un bloque de handoff** con esta forma (JSON o su equivalente
en texto estructurado):

```json
{
  "agente": "agente-cabeceras-http",
  "objetivo": "https://ejemplo.org",
  "estado": "completado",
  "resumen": "Faltan HSTS y CSP; X-Frame-Options presente. 2 hallazgos medios.",
  "hallazgos": [
    {
      "id": "HALL-012",
      "titulo": "Falta cabecera HSTS",
      "severidad": "Media",
      "activo": "https://ejemplo.org",
      "categoria": "OWASP A05:2021 / CWE-319",
      "evidencia": "Respuesta 200 sin Strict-Transport-Security (ver output/reports/...html)",
      "recomendacion": "Añadir Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"
    }
  ],
  "artefactos": ["output/reports/header-analyzer-ejemplo.org-<ts>.html"],
  "proximos_pasos": ["Revisar configuración TLS con agente-tls-ssl"]
}
```

### Valores de `estado`

| Estado | Significado |
|--------|-------------|
| `completado` | Terminó y devuelve hallazgos (o cero hallazgos). |
| `parcial` | Terminó parte; explica en `resumen` qué faltó y por qué. |
| `bloqueado` | No pudo seguir (falta herramienta, sin red, etc.); detalle en `resumen`. |
| `sin-autorizacion` | El objetivo no está confirmado como autorizado. **No ejecutó nada activo.** |

### Severidades

`Crítica` · `Alta` · `Media` · `Baja` · `Informativa`. Opcionalmente, puntaje **CVSS v3.1**.
La priorización formal la hace `agente-priorizacion-hallazgos` (ver [`FLUJO-DE-TRABAJO.md`](FLUJO-DE-TRABAJO.md)).

## 3. Registro de hallazgos (trazabilidad)

- Cada hallazgo relevante se persiste como archivo `.md` en
  `auditorias/<nombre>/hallazgos/HALL-XXX.md`, con el formato de
  [`plantillas/plantilla-hallazgo.md`](plantillas/plantilla-hallazgo.md).
- Los IDs son correlativos dentro de la auditoría (`HALL-001`, `HALL-002`, …).
- Los **artefactos** (HTML de marca) viven en `output/` y se referencian desde el hallazgo.

## 4. Consolidación y reporte

1. `agente-priorizacion-hallazgos` lee `auditorias/<nombre>/hallazgos/`, deduplica y ordena por severidad/CVSS.
2. `agente-reporte` arma el JSON consolidado y genera el HTML de marca:
   ```bash
   python 0ctopus.py report-build auditorias/<nombre>/reporte/consolidado.json
   python 0ctopus.py rebuild-index
   ```
3. El orquestador cierra indicando al usuario que abra `output/index.html` y resume riesgo global + hallazgos clave.

## Reglas

- **Objetivo explícito siempre.** Ningún subagente asume el objetivo.
- **Nada inventado.** Solo se reporta lo que devuelven las herramientas.
- **Paralelismo** cuando las tareas son independientes; no saturar con más subagentes de los que pide el alcance.
