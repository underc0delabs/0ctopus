---
name: nombre-de-la-habilidad
description: Qué metodología/dominio cubre esta skill y cuándo usarla. Los agentes la invocan con el tool Skill para obtener la guía detallada de uso de herramientas.
---

# Skill: <Nombre legible> (0ctopus)

> Plantilla base para una habilidad del framework. Copiala a
> `.claude/skills/<nombre-de-la-habilidad>/SKILL.md` y completá las secciones.
> Guía: [`../../marco/AGREGAR-HABILIDADES.md`](../../marco/AGREGAR-HABILIDADES.md).

Guía para <objetivo de la skill>. Ejecutar siempre desde la raíz del proyecto:
`python 0ctopus.py <comando>`.

## Cuándo usarla

<En qué fase/situación un agente debería apoyarse en esta skill.>

## Herramientas

### <comando o herramienta>
```bash
python 0ctopus.py <comando> [opciones]
```
<Qué hace, qué devuelve y dónde guarda la salida (output/...). Qué mirar en el resultado.>

### <herramienta del sistema, si aplica>
```bash
<binario> <args>
```
<Para qué sirve, cómo interpretar la salida. Verificá que esté instalada antes de usarla.>

## Metodología

1. <paso metodológico>
2. <paso>
3. <qué constituye un hallazgo y con qué severidad>

## Salida y hallazgos

- Cada herramienta de 0ctopus genera su HTML de marca en `output/reports/`.
- Documentá cada hallazgo con el formato de
  [`../../marco/plantillas/plantilla-hallazgo.md`](../../marco/plantillas/plantilla-hallazgo.md).
- No reportes nada que las herramientas no hayan devuelto.
