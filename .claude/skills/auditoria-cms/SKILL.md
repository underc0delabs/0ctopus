---
name: auditoria-cms
description: Auditoría de CMS y plataformas SaaS/e-commerce — WordPress, Joomla, Drupal, Magento, PrestaShop, Shopify y Salesforce. Identificación de versión, plugins/temas/apps vulnerables y malas configuraciones. Usar en la fase web cuando el objetivo corre sobre una de estas plataformas.
---

# Skill: Auditoría de CMS y plataformas (0ctopus)

Metodología para auditar sitios montados sobre CMS o plataformas SaaS/e-commerce. Primero
**identificar la plataforma** (skill `auditoria-web`: `whatweb`/`httpx`, `cmseek`) y luego aplicar
la guía específica.

## Herramientas externas (ver manifiesto)

- **Detección**: `cmseek`, `whatweb`, `nuclei` (plantillas por tecnología).
- **WordPress**: `wpscan` (núcleo, plugins, temas, usuarios, vulns conocidas).
- **Joomla**: `joomscan`.
- **Drupal / otros**: `droopescan`.
- **Magento / PrestaShop / Shopify / Salesforce**: `nuclei` (plantillas) + revisión manual.

## Guías por plataforma

### WordPress
```bash
wpscan --url <url> --enumerate vp,vt,u    # plugins/temas vulnerables, usuarios
```
Mirar: versión del núcleo, plugins/temas desactualizados o con CVE, `xmlrpc.php`, `wp-json`
(enumeración de usuarios), `/wp-content/uploads` expuesto, login sin rate limiting.

### Joomla
```bash
joomscan --url <url>
```
Versión, componentes vulnerables, directorios y archivos de configuración expuestos.

### Drupal
```bash
droopescan scan drupal -u <url>
```
Versión, módulos, "Drupalgeddon" y similares; endpoints de API REST.

### Magento (e-commerce)
`nuclei` con plantillas de Magento. Mirar: `/magento_version`, admin expuesto, parches de
seguridad (SUPEE), configuración de pagos, APIs.

### PrestaShop (e-commerce)
`nuclei` + manual. Versión, módulos vulnerables, `/admin*` (carpeta admin), controladores
expuestos, parámetros de pago.

### Shopify (SaaS)
Mayormente gestionado. Revisar: apps de terceros y sus permisos, temas con Liquid inseguro,
endpoints personalizados, exposición de tokens/claves en el front, configuración de checkout.

### Salesforce (SaaS/CRM)
Revisar: acceso de usuario invitado (Guest User) en comunidades/Experience Cloud, componentes
Aura/Lightning expuestos, objetos y campos accesibles sin autorización, endpoints `/aura`,
configuración de sharing y permisos de perfil.

## Qué es hallazgo

Versión/plugins/temas/apps con CVE, paneles de admin expuestos, enumeración de usuarios,
configuraciones por defecto, exposición de datos/objetos, permisos excesivos (guest/sharing).

## Autorización

Todo activo: solo sobre sitios autorizados. `wpscan` con token de API para datos de vulns.
No alterar contenido ni configuración de la plataforma.
