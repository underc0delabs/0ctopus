# Contribuir a 0ctopus

¡Gracias por contribuir! 0ctopus es la navaja suiza de seguridad de Underc0de: una CLI de
herramientas + un framework de orquestación de agentes para auditorías **autorizadas**.

## Reglas de oro

- **Solo objetivos autorizados.** Todo lo que se agregue debe respetar la política de
  [`marco/AUTORIZACION.md`](marco/AUTORIZACION.md).
- **No reinventar:** los agentes invocan herramientas (propias o externas), no las reimplementan.
- **En español**, con el estilo del proyecto (mensajes con emojis, `click` + `colorama`).

## Cómo empezar

```bash
./scripts/instalar.sh          # Linux/macOS (o ./scripts/instalar.ps1 en Windows)
python 0ctopus.py herramientas # estado de herramientas externas
```

## Agregar una herramienta propia (`tools/`)

1. Creá `tools/<categoría>/<nombre>.py` con un comando `click` (`cmd_*`).
   Categorías: `reconocimiento`, `redes`, `web`, `wireless`, `cripto` (infra: `mantenimiento`).
2. Generá su reporte de marca con `from tools import report` → `report.save(...)`.
3. Registrá el comando en `0ctopus.py` (import + `cli.add_command(...)`) y en el menú.
4. Documentalo en `docs/tools.md`.

## Agregar una herramienta externa

Agregá una entrada al manifiesto `tools/mantenimiento/herramientas.py` (binario, `version_cmd`,
métodos de instalación). El actualizador la gestionará. Ver [`marco/HERRAMIENTAS.md`](marco/HERRAMIENTAS.md).

## Agregar un agente o una skill

- Agente: seguí [`marco/AGREGAR-AGENTES.md`](marco/AGREGAR-AGENTES.md).
- Skill: seguí [`marco/AGREGAR-HABILIDADES.md`](marco/AGREGAR-HABILIDADES.md).
- Usá las plantillas de [`marco/plantillas/`](marco/plantillas/).

## Pull Requests

1. Hacé un fork y una rama (`feature/mi-herramienta`).
2. Probá tus cambios (al menos `python -c "import ast; ..."` de sintaxis y, si podés, ejecución real).
3. Actualizá la documentación afectada (`docs/`, `marco/`, `README.md`, `CHANGELOG.md`).
4. Abrí el PR describiendo qué agrega y por qué.
