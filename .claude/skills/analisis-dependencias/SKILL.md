---
name: analisis-dependencias
description: Análisis de dependencias y supply chain — componentes vulnerables, SBOM, SAST de código y secretos filtrados en repositorios. Usar en la fase de dependencias/código.
---

# Skill: Dependencias, código y supply chain (0ctopus)

Evalúa el software desde el código y sus dependencias (sobre repos/artefactos autorizados).

## Herramientas externas (ver manifiesto)

- **Dependencias/CVE**: `trivy`, `grype`, `osv-scanner`, `safety` (Python), `retire` (JS).
- **SBOM**: `syft` (genera), `grype` (escanea el SBOM).
- **SAST**: `semgrep` (multi-lenguaje), `bandit` (Python).
- **Secretos**: `trufflehog`, `gitleaks`.

## Metodología

1. **Inventario (SBOM)**: `syft <ruta|imagen> -o cyclonedx-json` → base del análisis.
2. **Vulnerabilidades de dependencias**: `grype`/`trivy`/`osv-scanner` sobre el repo o SBOM;
   priorizar CVE críticas con exploit conocido.
3. **SAST**: `semgrep --config auto` (o reglas específicas), `bandit` para Python.
4. **Secretos**: `gitleaks detect` y `trufflehog filesystem/git` — claves, tokens, credenciales.
5. **Supply chain**: dependencias sin mantener, typosquatting, dependency confusion.

## Qué es hallazgo

Componentes con CVE conocidas, secretos en el repo/historial, patrones inseguros (SAST),
dependencias abandonadas. Documentar con CVE/CWE y recomendación de actualización/rotación.

## Autorización

Solo sobre repos/artefactos del alcance. Tratar los secretos hallados como sensibles: no
exponerlos en claro en el reporte; indicar ubicación y recomendar rotación.
