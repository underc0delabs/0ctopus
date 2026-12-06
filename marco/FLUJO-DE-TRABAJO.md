# Flujo de trabajo de una auditoría

Ciclo de vida que sigue el `orquestador-auditoria`, de la autorización al reporte. No todas las
fases aplican a toda auditoría: el orquestador elige según el alcance.

## Fase 0 · Autorización y preparación
- Crear `auditorias/<cliente>-<fecha>/` desde `auditorias/_plantilla/`.
- Completar `ALCANCE.md` (objetivos, exclusiones, ventana, técnicas, contacto).
- `centinela-alcance` valida que el objetivo esté autorizado. Ver [`AUTORIZACION.md`](AUTORIZACION.md).

## Fase 1 · Reconocimiento (pasivo / OSINT)
Mapear la superficie sin tocar agresivamente el objetivo.
- Agentes: `agente-recon-dns`, `agente-enum-subdominios`, `agente-whois`, `agente-wayback`,
  `agente-geoip`, `agente-osint`, `agente-postura-email`.

## Fase 2 · Descubrimiento de red
Puertos, hosts y servicios expuestos.
- Agentes: `agente-escaneo-puertos`, `agente-nmap`, `agente-descubrimiento-hosts`,
  `agente-enum-servicios`, `agente-enum-smb`, `agente-enum-snmp`, `agente-captura-paquetes`,
  `agente-segmentacion-red`.

## Fase 3 · Análisis web y de aplicaciones
Vulnerabilidades y configuración de las apps/servicios web.
- Agentes: `agente-cabeceras-http`, `agente-tls-ssl`, `agente-crawling-directorios`,
  `agente-fuzzing-web`, `agente-paneles-admin`, `agente-superficie-vulns`, `agente-escaneo-plantillas`,
  `agente-cms`, `agente-waf`, `agente-api-rest`, `agente-graphql`, `agente-inyecciones`,
  `agente-xss`, `agente-auth-sesiones`, `agente-control-acceso`, `agente-cors-csrf`,
  `agente-ssrf-xxe`, `agente-csp-cookies`, `agente-exposicion-datos`.

## Fase 4 · Configuración y hardening
Postura de servidores, nube y contenedores.
- Agentes: `agente-hardening-ssh`, `agente-config-servidor`, `agente-postura-cloud`,
  `agente-buckets`, `agente-kubernetes`, `agente-docker`, `agente-iac`, `agente-config-contenedores`,
  `agente-hardening-so`, `agente-bbdd`.

## Fase 5 · Dependencias, código y supply chain
- Agentes: `agente-dependencias`, `agente-sast`, `agente-sbom`, `agente-fuga-secretos`.

## Fase 6 · Criptografía y credenciales
- Agentes: `agente-identificar-hash`, `agente-cripto`.

## Fase 7 · Wireless (opcional, requiere hardware y permiso)
- Agentes: `agente-wifi`.

## Fase 8 · Triage y reporte
- `agente-priorizacion-hallazgos`: deduplica y ordena por severidad/CVSS.
- `agente-reporte`: genera el HTML consolidado de marca y actualiza el dashboard.
- El orquestador cierra: riesgo global, hallazgos clave y `output/index.html`.

---

## Diagrama resumido

```
[0] Autorización ─► [1] Recon ─► [2] Red ─┬─► [3] Web ───┐
                                          ├─► [4] Config ─┤
                                          ├─► [5] Deps ───┼─► [8] Triage ─► Reporte
                                          ├─► [6] Cripto ─┤
                                          └─► [7] Wireless┘
```

Las fases 3–7 pueden correr en **paralelo** cuando son independientes. El recon (1) alimenta a
todas. El triage (8) espera a que cierren las fases de análisis.

## Trazabilidad

Cada fase deja hallazgos en `auditorias/<nombre>/hallazgos/` y artefactos en `output/`. El estado
de la auditoría se sigue con `TodoWrite` en el orquestador y con los archivos de la carpeta de la auditoría.
