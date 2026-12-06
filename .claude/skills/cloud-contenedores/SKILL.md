---
name: cloud-contenedores
description: Auditoría de postura en la nube (AWS/Azure/GCP), Kubernetes, contenedores Docker, IaC y buckets de almacenamiento. Usar en la fase de configuración para objetivos cloud.
---

# Skill: Cloud y contenedores (0ctopus)

Evalúa configuración y postura de seguridad en la nube, Kubernetes, contenedores e IaC.

## Herramientas externas (ver manifiesto)

- **Nube**: `prowler`, `scoutsuite` (AWS/Azure/GCP); `s3scanner` (buckets abiertos).
- **IaC**: `checkov`, `tfsec`, `trivy config`.
- **Contenedores**: `trivy image`, `dockle`.
- **Kubernetes**: `kubescape`, `kube-bench` (CIS), `kube-hunter`.

## Metodología

1. **Postura de nube**: `prowler`/`scoutsuite` con credenciales **de solo lectura** provistas y
   autorizadas. Revisar IAM, cifrado, logging, exposición pública.
2. **Buckets**: `s3scanner` para almacenamiento público; verificar ACLs/políticas.
3. **IaC**: `checkov`/`tfsec` sobre Terraform/CloudFormation del repo autorizado.
4. **Imágenes/contenedores**: `trivy image` (vulns), `dockle` (buenas prácticas de Dockerfile).
5. **Kubernetes**: `kube-bench` (CIS), `kubescape` (frameworks), `kube-hunter` (debilidades).

## Qué es hallazgo

IAM excesivo, recursos públicos no deseados, cifrado/logging desactivado, buckets abiertos,
imágenes con CVE o corriendo como root, clusters sin políticas, secretos en IaC.

## Autorización

Usar **solo credenciales autorizadas y de lectura**. No modificar recursos. Documentar alcance
cloud en `ALCANCE.md`.
