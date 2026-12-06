---
name: tls-cripto
description: Auditoría de TLS/SSL y criptografía — protocolos y cifrados débiles, certificados, hashes y almacenamiento de credenciales. Usar en las fases web y cripto.
---

# Skill: TLS / SSL y criptografía (0ctopus)

## Herramientas propias

```bash
python 0ctopus.py hash-identify <hash>     # identifica el tipo de hash
```

## Herramientas externas (ver manifiesto)

- `testssl.sh`, `sslscan`, `sslyze`, `tlsx` — configuración TLS/SSL.
- `hashcat`, `john` — cracking de hashes (**solo con autorización expresa**).

## Metodología TLS

1. `testssl.sh <host>:443` o `sslyze <host>` — protocolos, cifrados, certificado.
2. Buscar: SSLv3/TLS1.0/1.1 habilitados, cifrados débiles (RC4, 3DES, NULL), claves cortas,
   certificado expirado/autofirmado/dominio no coincidente, falta de HSTS, Heartbleed/POODLE.
3. Verificar cadena y caducidad del certificado.

## Metodología cripto

1. Identificar hashes con `hash-identify`.
2. Evaluar algoritmos: MD5/SHA1 para contraseñas = débil; esperar bcrypt/scrypt/argon2.
3. Revisar manejo de claves y secretos (no hardcodeados; ver skill `analisis-dependencias`).

## Qué es hallazgo

Protocolos/cifrados obsoletos, certificados inválidos, hashing de contraseñas débil, uso de
cripto rota, claves expuestas. Documentar con severidad (muchos TLS = Media/Alta).
