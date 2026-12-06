# Autorización y alcance

0ctopus es una herramienta de seguridad **ofensiva usada con fines defensivos**: auditorías
**autorizadas** sobre infraestructura propia o de clientes con permiso explícito. Esta política
es de cumplimiento **obligatorio** para el orquestador y todos los subagentes.

## Regla de oro

> **Sin autorización confirmada, no se ejecuta ninguna acción activa.**

Ante la duda, el agente **se detiene** y devuelve estado `sin-autorizacion` (ver
[`PROTOCOLO-COMUNICACION.md`](PROTOCOLO-COMUNICACION.md)).

## Antes de empezar una auditoría

1. Crear la carpeta de la auditoría desde la plantilla:
   `auditorias/_plantilla/` → `auditorias/<cliente>-<fecha>/`.
2. Completar `ALCANCE.md` con:
   - **Objetivos autorizados** (dominios, IPs, rangos, URLs, apps).
   - **Exclusiones** (lo que NO se puede tocar).
   - **Ventana temporal** permitida.
   - **Técnicas permitidas** (¿solo pasivo? ¿activo no intrusivo? ¿intrusivo con permiso?).
   - **Contacto** del responsable que autoriza.
3. El orquestador no delega nada activo hasta que `ALCANCE.md` esté completo.

## Objetivo por defecto

El objetivo por defecto es el de `config.py` (actualmente `underc0de.org`, infraestructura
propia de Underc0de). **Cualquier otro objetivo requiere confirmación explícita** del usuario de
que tiene autorización.

## Clasificación de técnicas

| Nivel | Ejemplos | Requisito |
|-------|----------|-----------|
| **Pasivo** | WHOIS, DNS, crt.sh, Wayback, OSINT público | Dentro del alcance |
| **Activo no intrusivo** | Escaneo de puertos, cabeceras, crawling, detección de versiones | Objetivo autorizado |
| **Intrusivo** | Fuerza bruta, cracking, captura activa de handshakes, explotación, fuzzing agresivo, DoS | **Permiso expreso** por escrito en `ALCANCE.md` |

- Técnicas que puedan **degradar el servicio** (DoS, fuzzing agresivo) requieren además acordar ventana y monitoreo.
- `centinela-alcance` es el agente que valida el objetivo contra `ALCANCE.md` antes de cada fase activa.

## Señales de alto

Detenerse y preguntar si:

- El objetivo parece de un **tercero** sin autorización.
- El alcance es ambiguo o la ventana expiró.
- Una técnica supera el nivel autorizado.
- Aparecen datos sensibles de terceros (PII, credenciales ajenas) no previstos en el alcance.

## Marco de uso

Pentesting autorizado, CTF, investigación y **defensa**. **No** se facilita uso malicioso,
ataque a terceros sin permiso, ni evasión de controles con fin ofensivo no autorizado.
