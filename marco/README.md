<p align="center"><img src="../docs/assets/0ctopus-logo.png" alt="0ctopus — Underc0de Labs" width="220"></p>

# Framework de auditorías — 0ctopus

Andamiaje de **orquestación de agentes** para conducir **auditorías de seguridad autorizadas** de
forma ordenada, trazable y con la marca de Underc0de. Un **orquestador** coordina el flujo y delega
en **subagentes especializados**, que se apoyan en **habilidades (skills)** y en **herramientas**
(propias de 0ctopus o externas al día).

> ⚠️ Uso **solo sobre objetivos autorizados**. Leé [`AUTORIZACION.md`](AUTORIZACION.md) antes de nada.

## Índice de la documentación

| Documento | Para qué |
|-----------|----------|
| [`ARQUITECTURA.md`](ARQUITECTURA.md) | Capas del framework, componentes y las dos capas de herramientas |
| [`FLUJO-DE-TRABAJO.md`](FLUJO-DE-TRABAJO.md) | Ciclo de vida de una auditoría (fases 0–8) |
| [`TRABAJO-EN-EQUIPO.md`](TRABAJO-EN-EQUIPO.md) | Cómo colaboran los agentes (líderes de equipo, almacén compartido) |
| [`AUTORIZACION.md`](AUTORIZACION.md) | Política de alcance y autorización (obligatoria) |
| [`PROTOCOLO-COMUNICACION.md`](PROTOCOLO-COMUNICACION.md) | Handoff orquestador ↔ subagentes y registro de hallazgos |
| [`HERRAMIENTAS.md`](HERRAMIENTAS.md) | Herramientas propias vs externas; actualizador y estado |
| [`CATALOGO-AGENTES.md`](CATALOGO-AGENTES.md) | Todos los agentes por fase |
| [`AGREGAR-AGENTES.md`](AGREGAR-AGENTES.md) | Cómo sumar un subagente |
| [`AGREGAR-HABILIDADES.md`](AGREGAR-HABILIDADES.md) | Cómo sumar una skill |
| [`plantillas/`](plantillas/) | Plantillas de agente, habilidad y hallazgo |

## Mapa del repositorio

```
0ctopus/
├─ 0ctopus.py            CLI (menú + comandos + actualizador)
├─ config.py             objetivo por defecto
├─ tools/                herramientas propias por tipo de testing
│  ├─ reconocimiento/ · redes/ · web/ · wireless/ · cripto/
│  ├─ mantenimiento/     actualizador + manifiesto de herramientas externas
│  └─ report.py          motor de reportes de marca (compartido)
├─ .claude/
│  ├─ agents/            orquestador + subagentes
│  └─ skills/            habilidades por dominio
├─ marco/                esta documentación
├─ auditorias/           trazabilidad por auditoría (versionada)
│  └─ _plantilla/        ALCANCE, NOTAS, hallazgos/, reporte/
├─ output/               HTML de marca + dashboard (ignorado por git)
├─ scripts/              instaladores (instalar.sh / instalar.ps1)
└─ docs/                 documentación de usuario (web, PDF, markdown)
```

## Arranque rápido

```bash
# 1. Instalar dependencias y herramientas externas (última versión)
./scripts/instalar.sh          # Linux/macOS   ·   ./scripts/instalar.ps1 en Windows

# 2. Ver estado de herramientas
python 0ctopus.py herramientas

# 3. Preparar una auditoría
cp -r auditorias/_plantilla auditorias/cliente-2026-01
#    → completar auditorias/cliente-2026-01/ALCANCE.md

# 4. Pedirle al orquestador (en Claude Code)
#    "Auditá la seguridad de <objetivo autorizado> según auditorias/cliente-2026-01/ALCANCE.md"

# 5. Abrir el reporte
#    output/index.html
```

## Cómo pedir una auditoría

En Claude Code, el agente `orquestador-auditoria` toma pedidos como *"auditá la seguridad de
ejemplo.org"*: verifica la autorización, planifica las fases, delega en los subagentes
(recon → red/web/config/deps/… en paralelo), y cierra con `agente-priorizacion-hallazgos` y
`agente-reporte`, dejando todo en `output/` y `auditorias/`.
