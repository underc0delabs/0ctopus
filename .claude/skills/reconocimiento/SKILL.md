---
name: reconocimiento
description: Reconocimiento y mapeo de superficie de un objetivo — subdominios, DNS, WHOIS, URLs históricas, geolocalización y hosts vivos. Usar en la fase de recon antes de las fases activas.
---

# Skill: Reconocimiento (0ctopus)

Mapea la superficie de ataque de un objetivo. Ejecutar desde la raíz: `python 0ctopus.py <comando>`.

## Herramientas propias (CLI 0ctopus)

```bash
python 0ctopus.py enum-subdomains --domain <dominio>   # crt.sh + wordlist + DNS
python 0ctopus.py dns-recon <dominio>                  # A/AAAA/MX/NS/TXT/CNAME/SOA
python 0ctopus.py whois <dominio>                      # registrador, fechas, NS
python 0ctopus.py wayback-urls <dominio> [--limit N]   # URLs históricas
python 0ctopus.py geoip <ip>                           # geolocalización de IP
```

## Herramientas externas (ver manifiesto; instalar con `actualizar --externas`)

- `subfinder`, `amass`, `assetfinder`, `sublist3r` — subdominios a mayor escala.
- `dnsx` — resolución masiva; `httpx` — hosts vivos, títulos y tecnologías.
- `katana`, `gospider`, `gau`, `waybackurls` — descubrimiento de URLs/endpoints.
- `gowitness` — capturas de pantalla de los hosts hallados.

## Metodología

1. Subdominios (CLI + `subfinder`/`amass`), deduplicar.
2. Resolver con `dnsx` y filtrar vivos con `httpx`.
3. `dns-recon` y `whois` para infra y postura (MX/NS/TXT).
4. URLs históricas (`wayback-urls`, `gau`) para endpoints viejos/olvidados.
5. Marcar hosts/IPs de interés para las fases de red y web.

## Qué es hallazgo

Subdominios olvidados, paneles expuestos, registros DNS peligrosos (ej. wildcard, zona
transferible), endpoints históricos sensibles. Documentar con la plantilla de hallazgo.

## Salida

Cada comando CLI genera su HTML en `output/reports/`. Entregar subdominios, DNS clave, WHOIS y
lista de objetivos para fases siguientes.
