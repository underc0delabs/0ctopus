# Cómo agregar un subagente

Guía para extender el framework con un subagente nuevo, de forma consistente.

## 1. Elegí nombre y fase

- Nombre en **español, kebab-case**, con prefijo `agente-` (ej. `agente-graphql`).
- Ubicalo en una fase del [`FLUJO-DE-TRABAJO.md`](FLUJO-DE-TRABAJO.md).

## 2. Creá el archivo

Copiá la plantilla y completala:

```bash
cp marco/plantillas/plantilla-agente.md .claude/agents/agente-nuevo.md
```

Frontmatter obligatorio:

```yaml
---
name: agente-nuevo          # == nombre del archivo, sin .md
description: ...            # cuándo delegar en él (incluí palabras clave del dominio)
tools: Bash, Read, Write, Glob, Grep, Skill
model: sonnet              # sonnet por defecto; opus para razonamiento complejo
---
```

Completá: **Autorización**, **Rol**, **Alcance** (hace / no hace), **Herramientas**, **Habilidades**,
**Flujo de trabajo** y **Entrega** (protocolo de handoff).

## 3. Conectá la herramienta

Cada agente debe apoyarse en herramientas **existentes**, no reimplementar:

- ¿Hay una herramienta **propia** que sirva? Usá `python 0ctopus.py <comando>`.
- ¿Conviene una herramienta **externa** (nmap, nuclei, …)? Agregala al manifiesto
  `tools/mantenimiento/herramientas.py` para que el actualizador la gestione, e invocala desde el agente
  (verificando antes que esté instalada). Ver [`HERRAMIENTAS.md`](HERRAMIENTAS.md).
- ¿Falta funcionalidad simple y estable? Creá un módulo nuevo en `tools/<categoría>/` (ver abajo).

## 4. (Opcional) Herramienta propia nueva en `tools/`

1. Creá `tools/<categoría>/<nombre>.py` con un comando `click` (`cmd_*`).
2. Generá su reporte de marca: `from tools import report` → `report.save(...)`.
3. Registrá el comando en `0ctopus.py` (import + `cli.add_command(...)`) y en el menú.
4. Documentá el comando en `docs/tools.md`.

## 5. Asociá una skill

- Si existe una skill de ese dominio, referenciala en el agente.
- Si no, creá una nueva ([`AGREGAR-HABILIDADES.md`](AGREGAR-HABILIDADES.md)).

## 6. Registrá en el catálogo

Agregá el agente a [`CATALOGO-AGENTES.md`](CATALOGO-AGENTES.md) y a `.claude/agents/README.md`,
en su fase correspondiente.

## Checklist

- [ ] `name` == nombre de archivo, en español kebab-case con prefijo `agente-`.
- [ ] `description` clara (el orquestador la usa para delegar).
- [ ] Sección de **Autorización** presente.
- [ ] Alcance (hace / no hace) y a quién deriva.
- [ ] Herramienta conectada (propia, externa en manifiesto, o nueva en `tools/`).
- [ ] Entrega por el **protocolo de handoff**.
- [ ] Agregado al catálogo y al README.
