# Arquitectura

![Arquitectura](assets/architecture.svg)

## Componentes

```
0ctopus/
├── 0ctopus.py            # CLI principal (click) + menú interactivo
├── config.py             # HOST / URL_BASE por defecto
├── requirements.txt
├── tools/                # Herramientas propias por tipo de testing
│   ├── report.py         # Motor de reportes HTML + dashboard (compartido)
│   ├── reconocimiento/ · redes/ · web/ · wireless/ · cripto/
│   └── mantenimiento/    # Actualizador + manifiesto de herramientas externas
├── .claude/
│   ├── agents/           # Orquestador + líderes + 119 agentes + catálogo
│   └── skills/           # 15 skills de dominio
├── marco/                # Documentación del framework
├── auditorias/           # Trazabilidad por auditoría (versionada)
├── scripts/              # Instaladores
├── docs/                 # Esta documentación (md, web, imágenes, PDF)
└── output/               # Reportes generados (gitignored)
```

## Flujo de una herramienta

1. El comando `click` en `0ctopus.py` (o el módulo) recibe el objetivo.
2. Llama a la función de la herramienta en `tools/`.
3. Guarda la salida clásica (TXT/JSON/PCAP) en `output/`.
4. Llama a `report.save(...)` → genera el HTML del reporte, actualiza `reports.json` y regenera `index.html`.

## Flujo agéntico

1. `orquestador-auditoria` valida alcance (`centinela-alcance`), planifica y delega en los **líderes
   de equipo** (`agente-lider-recon/red/web/infra`), que coordinan a sus especialistas (tool `Agent`).
2. Cada especialista ejecuta tools de 0ctopus (vía `Bash`) y/o metodología de su `Skill`.
3. Los reportes individuales caen en `output/reports/`; los hallazgos, en `auditorias/<n>/hallazgos/`.
4. `agente-priorizacion-hallazgos` prioriza y `agente-reporte` consolida con `report-build`.

Ver [`../marco/TRABAJO-EN-EQUIPO.md`](../marco/TRABAJO-EN-EQUIPO.md).

## Principios de diseño

- **Una herramienta = un archivo** en `tools/<categoría>/`, con comando `click` y reporte HTML.
- **Salida unificada** en `output/` (gitignored).
- **Objetivo configurable** por `config.py` o por argumento.
- **Agentes self-contained** con guard de autorización y referencia a su skill.
