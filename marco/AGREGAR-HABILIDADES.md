# Cómo agregar una habilidad (skill)

Las **skills** documentan la metodología de un dominio y cómo usar sus herramientas. Los agentes
las invocan con el tool `Skill` para no repetir la guía en cada agente.

## 1. Creá la carpeta y el archivo

Una skill es una carpeta con un `SKILL.md`:

```bash
mkdir -p .claude/skills/nombre-de-la-habilidad
cp marco/plantillas/plantilla-habilidad.md .claude/skills/nombre-de-la-habilidad/SKILL.md
```

Frontmatter obligatorio:

```yaml
---
name: nombre-de-la-habilidad   # en español, kebab-case; == nombre de la carpeta
description: Qué cubre y cuándo usarla. Los agentes la eligen por esta descripción.
---
```

## 2. Escribí el contenido

- **Cuándo usarla** — en qué fase/situación.
- **Herramientas** — comandos concretos (CLI de 0ctopus y/o herramientas externas), qué devuelven
  y qué mirar. Siempre desde la raíz del proyecto: `python 0ctopus.py <comando>`.
- **Metodología** — pasos, y qué constituye un hallazgo y con qué severidad.
- **Salida y hallazgos** — cómo documentar con `plantilla-hallazgo.md`.

## 3. Reglas

- **En español.** Nombre en kebab-case con el nombre de la carpeta.
- **No reimplementar:** la skill explica cómo usar herramientas existentes.
- **Herramientas externas:** si la skill usa una, debe estar en el manifiesto
  `tools/mantenimiento/herramientas.py` (ver [`HERRAMIENTAS.md`](HERRAMIENTAS.md)).
- **Archivos extra:** una skill puede incluir recursos (wordlists, plantillas, scripts) en su carpeta;
  referencialos con rutas relativas desde el `SKILL.md`.

## 4. Conectá agentes

- En cada agente que la use, referenciala en su sección **Habilidades**:
  "Invocá la skill `nombre-de-la-habilidad` para la metodología detallada".

## Skills del framework

Ver la lista actual en `.claude/skills/` y su mapeo a fases en
[`FLUJO-DE-TRABAJO.md`](FLUJO-DE-TRABAJO.md). Al agregar una, sumala también al índice de
[`README.md`](README.md) de esta carpeta.

## Checklist

- [ ] Carpeta `.claude/skills/<nombre>/` con `SKILL.md`.
- [ ] `name` == nombre de carpeta, español kebab-case.
- [ ] `description` clara para que los agentes la elijan.
- [ ] Comandos concretos y cómo interpretar la salida.
- [ ] Herramientas externas registradas en el manifiesto.
- [ ] Referenciada desde los agentes que la usan.
