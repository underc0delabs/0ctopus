---
name: autorizacion-alcance
description: Verificar que un objetivo esté dentro del alcance autorizado antes de cualquier acción activa. Usar al inicio de toda auditoría y antes de cada fase que toque el objetivo.
---

# Skill: Autorización y alcance (0ctopus)

Garantiza que **nada activo** se ejecute sin autorización. Es la primera skill de toda auditoría.
Política completa en [`marco/AUTORIZACION.md`](../../../marco/AUTORIZACION.md).

## Cuándo usarla

- Antes de delegar o ejecutar cualquier herramienta activa.
- Cuando el objetivo no es el de `config.py` o no está confirmado como autorizado.

## Procedimiento

1. **Ubicá el alcance**: leé `auditorias/<nombre>/ALCANCE.md`. Si no existe, creá la carpeta
   desde `auditorias/_plantilla/` y pedí que se complete.
2. **Validá el objetivo** contra:
   - Objetivos autorizados (dominios, IPs, rangos, URLs).
   - Exclusiones.
   - Ventana temporal.
   - Nivel de técnica permitido (pasivo / activo no intrusivo / intrusivo).
3. **Decidí**:
   - Dentro de alcance y técnica permitida → seguir.
   - Fuera de alcance, ventana vencida o técnica no permitida → **detener** y devolver
     estado `sin-autorizacion` (ver [`PROTOCOLO-COMUNICACION.md`](../../../marco/PROTOCOLO-COMUNICACION.md)).

## Clasificación de técnicas

| Nivel | Requisito |
|-------|-----------|
| Pasivo (WHOIS, DNS, OSINT) | Dentro del alcance |
| Activo no intrusivo (escaneo, cabeceras, crawling) | Objetivo autorizado |
| Intrusivo (fuerza bruta, cracking, explotación, DoS) | Permiso expreso en `ALCANCE.md` |

## Salida

Confirmación explícita de "objetivo autorizado para técnica X" o un bloqueo `sin-autorizacion`
con el motivo. No ejecutar nada activo hasta tener el visto bueno.
