---
name: osint
description: OSINT sobre una organización o persona en el marco de una auditoría autorizada — correos, usuarios, metadatos de documentos, exposición pública. Usar en la fase de recon.
---

# Skill: OSINT (0ctopus)

Inteligencia de fuentes abiertas, **solo dentro del alcance autorizado** y respetando la privacidad.

## Cuándo usarla

Para entender la exposición pública del objetivo: correos corporativos, cuentas, documentos
filtrados, tecnologías. No para perfilar a personas fuera del alcance.

## Herramientas externas (ver manifiesto)

```bash
theHarvester -d <dominio> -b all     # correos, hosts, subdominios
exiftool <archivo>                   # metadatos de documentos/imágenes
sherlock <usuario>                   # presencia de un usuario en sitios (si está en alcance)
holehe <email>                       # en qué servicios está registrado un email
spiderfoot                           # automatización de OSINT
```

## Metodología

1. Recolectar correos y hosts con `theHarvester`.
2. Descargar documentos públicos del objetivo y extraer metadatos con `exiftool`
   (usuarios, software, rutas internas).
3. Chequear exposición de credenciales/cuentas corporativas (fugas conocidas).
4. Correlacionar con el recon técnico (subdominios, tecnologías).

## Consideraciones

- Respetar la **privacidad**: solo datos relevantes al alcance; no exponer PII de terceros.
- No interactuar activamente con cuentas/personas.

## Salida

Correos y usuarios expuestos, metadatos reveladores, exposición pública relevante. Documentar
con la plantilla de hallazgo y generar el reporte correspondiente.
