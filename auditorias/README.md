# Auditorías

Cada auditoría autorizada vive en su propia carpeta, **versionada en git** para dejar trazabilidad.

## Crear una auditoría nueva

```bash
cp -r auditorias/_plantilla auditorias/<cliente>-<fecha>     # ej. underc0de-2026-01
```

Luego completá `auditorias/<cliente>-<fecha>/ALCANCE.md` **antes** de ejecutar nada activo.

## Estructura de una auditoría

```
auditorias/<cliente>-<fecha>/
├─ ALCANCE.md        autorización, objetivos, exclusiones, ventana, técnicas, contacto
├─ NOTAS.md          bitácora de la auditoría
├─ hallazgos/        un .md por hallazgo (plantilla en marco/plantillas/plantilla-hallazgo.md)
└─ reporte/          JSON consolidado y salidas del reporte
```

## Flujo

1. Completar `ALCANCE.md`; `centinela-alcance` lo valida.
2. El orquestador delega por fases; los subagentes dejan hallazgos en `hallazgos/`.
3. `agente-priorizacion-hallazgos` prioriza; `agente-reporte` genera el consolidado.
4. Los HTML de marca quedan en `output/` (no versionado); el dashboard es `output/index.html`.

> ⚠️ Nada activo sin alcance confirmado. Ver [`../marco/AUTORIZACION.md`](../marco/AUTORIZACION.md).

Las carpetas de auditorías reales (`<cliente>-<fecha>/`) pueden contener información sensible:
decidí con tu equipo si se versionan en un repositorio privado o se mantienen fuera de git.
