---
name: hardening-configuracion
description: Revisión de configuración y hardening de servidores, sistemas operativos, SSH y bases de datos. Usar en la fase de configuración/hardening.
---

# Skill: Hardening y configuración (0ctopus)

Evalúa la postura de endurecimiento de servidores, SO, servicios y bases de datos.

## Herramientas externas (ver manifiesto)

- `nmap` (NSE: `ssh2-enum-algos`, `ssl-enum-ciphers`, scripts de servicios).
- `nuclei` — misconfiguraciones y exposición.
- `trivy` — escaneo de sistema de archivos/configuración.
- Bases de datos: clientes nativos + `nmap` NSE (mysql/ms-sql/mongodb/redis-info).

## Metodología

1. **SSH**: algoritmos y cifrados (`nmap --script ssh2-enum-algos`), auth por password vs llave,
   root login, versión. Buscar config débil en `sshd_config` si hay acceso.
2. **Servidor web**: versión, métodos HTTP, directory listing, páginas de error, TLS
   (skill `tls-cripto`), cabeceras (skill `auditoria-web`).
3. **Sistema operativo**: servicios innecesarios, parches, permisos, usuarios, firewall.
4. **Bases de datos**: expuestas a Internet, credenciales por defecto, sin autenticación
   (Redis/Mongo abiertos), cifrado en tránsito.

## Qué es hallazgo

SSH con cifrados débiles o login root, servicios innecesarios, defaults, bases de datos
expuestas/sin auth, falta de firewall, parches ausentes. Documentar con recomendación de hardening.

## Autorización

Revisión activa sobre objetivos autorizados; el acceso a configuración local requiere permiso.
