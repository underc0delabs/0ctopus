---
name: reportes
description: Generación de reportes HTML con la marca Underc0de — esquema JSON, helpers y construcción del reporte consolidado y el dashboard. Usar en la fase de reporte.
---

# Skill: Reportes (0ctopus)

Genera reportes HTML con el estilo visual de Underc0de. El motor es `tools/report.py`.

## Cómo se generan

- Cada herramienta ya crea su HTML en `output/reports/`, mantiene `output/reports.json`
  (manifiesto) y regenera el dashboard `output/index.html`. **No** regenerar esos.
- El reporte **consolidado de la auditoría** se arma desde un JSON y se construye con:

```bash
python 0ctopus.py report-build <archivo.json>   # construye un HTML desde JSON
python 0ctopus.py rebuild-index                 # regenera el dashboard
```

## Esquema del JSON

```json
{
  "tool": "engagement",
  "title": "Auditoría de ejemplo.org",
  "target": "ejemplo.org",
  "stats": [
    {"label": "Riesgo global", "value": "Alto", "accent": "bad"},
    {"label": "Hallazgos", "value": 12, "accent": "info"},
    {"label": "Críticos", "value": 2, "accent": "bad"}
  ],
  "sections": [
    {"type": "text", "title": "Resumen ejecutivo", "body": "..."},
    {"type": "table", "title": "Hallazgos",
     "headers": ["ID","Título","Severidad","Activo"],
     "rows": [["HALL-001","SQLi en login","Crítica","/login"]],
     "status_col": 2},
    {"type": "keyvalue", "title": "Alcance", "items": [["Objetivo","ejemplo.org"]]},
    {"type": "list", "title": "Recomendaciones", "items": ["..."]}
  ]
}
```

Claves importantes del esquema:
- **stats**: cada uno `{"label","value","accent"}`. `accent` ∈ `ok` (verde), `warn` (amarillo),
  `info` (celeste), `bad` (rojo), `muted` (gris).
- **table**: `{"type":"table","title","headers":[...],"rows":[[...]],"status_col": N}` — `status_col`
  es el índice (desde 0) de la columna que colorea la fila (ok/warn/bad según su texto).
- **keyvalue**: `{"type":"keyvalue","title","items":[["clave","valor"], ...]}` (lista de pares).
- **list**: `{"type":"list","title","items":[...]}`.
- **text**: `{"type":"text","title","body":"..."}`.

## Helpers (uso desde Python)

```python
from tools import report
report.save(tool=..., title=..., target=..., stats=[report.stat(...)], sections=[report.table(...)])
report.build_from_json("auditorias/<n>/reporte/consolidado.json")
report.rebuild_index()
```

## Flujo del reporte consolidado

1. Tomar la lista priorizada (skill `priorizacion-cvss`).
2. Escribir `auditorias/<nombre>/reporte/consolidado.json` con resumen ejecutivo, tabla de
   hallazgos por severidad, recomendaciones y referencias a los reportes individuales.
3. `report-build` + `rebuild-index`.
4. Entregar la ruta de `output/index.html` y un resumen de riesgo global.

No inventar hallazgos: basarse solo en lo producido por las herramientas/subagentes.
