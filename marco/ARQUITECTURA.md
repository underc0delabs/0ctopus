# Arquitectura del framework

0ctopus combina una **CLI de herramientas** con una **capa de orquestación de agentes** para
conducir auditorías de seguridad **autorizadas**, de forma ordenada y trazable.

## Capas

```
┌──────────────────────────────────────────────────────────────┐
│  USUARIO (auditor)                                            │
│    "Auditá la seguridad de ejemplo.org (autorizado)"         │
└───────────────────────────────┬──────────────────────────────┘
                                 │
┌───────────────────────────────▼──────────────────────────────┐
│  ORQUESTADOR  ·  orquestador-auditoria                        │
│   - Verifica alcance/autorización (centinela-alcance)        │
│   - Planifica fases y delega en subagentes (tool Agent)      │
│   - Consolida hallazgos y cierra con el reporte              │
└───────────────────────────────┬──────────────────────────────┘
                                 │  (protocolo de handoff)
┌───────────────────────────────▼──────────────────────────────┐
│  SUBAGENTES ESPECIALIZADOS  (.claude/agents/)                 │
│   recon · red · web · config/hardening · dependencias ·      │
│   cripto · wireless · triage · reporte                       │
│   cada uno con rol, alcance y skills propias                 │
└───────────────┬───────────────────────────┬──────────────────┘
                │ invocan                     │ consultan
┌───────────────▼─────────────┐   ┌───────────▼──────────────────┐
│  HABILIDADES (.claude/skills)│   │  HERRAMIENTAS                │
│  metodología por dominio     │   │  (a) propias: tools/<cat>/*.py│
│                              │   │  (b) externas: nmap, nuclei,  │
│                              │   │      sqlmap… (invocadas)      │
└──────────────────────────────┘   └───────────┬──────────────────┘
                                                │ generan
┌───────────────────────────────────────────────▼──────────────┐
│  SALIDA                                                       │
│   output/           HTML de marca Underc0de + dashboard      │
│   auditorias/<n>/   alcance, hallazgos .md, reporte (git)    │
└──────────────────────────────────────────────────────────────┘
```

## Las dos capas de herramientas

El framework distingue deliberadamente entre:

1. **Herramientas propias (`tools/<categoría>/*.py`)** — implementaciones de 0ctopus en Python,
   organizadas por tipo de testing (`reconocimiento`, `redes`, `web`, `wireless`, `cripto`).
   Se usan para funcionalidad estable que no conviene delegar a un binario externo.
   El motor de reportes (`tools/report.py`) es compartido y vive en la raíz de `tools/`.

2. **Herramientas externas** (nmap, nuclei, sqlmap, nikto, subfinder, httpx, testssl, trufflehog,
   semgrep, trivy, …) — **no se bundlean** en el repo (envejecen). Se **invocan del sistema** y se
   gestionan con el actualizador para tener siempre la última versión. Ver
   [`HERRAMIENTAS.md`](HERRAMIENTAS.md).

> Por eso un "agente especialista en nmap" **no** lleva nmap adentro del repo: lo invoca, y el
> actualizador mantiene nmap al día. El repo queda liviano y las apps, actualizadas.

## Componentes

| Componente | Ubicación | Rol |
|-----------|-----------|-----|
| CLI | `0ctopus.py` | Punto de entrada, menú y comandos |
| Herramientas propias | `tools/<categoría>/` | Testing por tipo (Python) |
| Motor de reportes | `tools/report.py` | HTML de marca + dashboard |
| Mantenimiento | `tools/mantenimiento/` | Actualizador y estado de herramientas externas |
| Orquestador + subagentes | `.claude/agents/` | Capa agéntica |
| Habilidades | `.claude/skills/` | Metodología por dominio |
| Documentación del framework | `marco/` | Esta carpeta |
| Trazabilidad por auditoría | `auditorias/` | Alcance, hallazgos, reporte (versionado) |
| Artefactos de ejecución | `output/` | HTML generados (ignorado por git) |

## Principios de diseño

- **Trazabilidad:** toda auditoría deja registro versionado en `auditorias/`.
- **No reinventar:** los agentes invocan herramientas (propias o externas), no las reimplementan.
- **Apps al día:** las externas se actualizan, no se congelan en el repo.
- **Autorización primero:** nada activo sin alcance confirmado ([`AUTORIZACION.md`](AUTORIZACION.md)).
- **Marca consistente:** toda salida sale con la identidad visual de Underc0de.
