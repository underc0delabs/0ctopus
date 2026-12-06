---
name: descubrimiento-red
description: Descubrimiento y auditoría de la red (incluida la red local/LAN) — hosts vivos, puertos, servicios, SMB/SNMP, dispositivos UPnP y escaneo de vulnerabilidades de red. Usar en la fase de red.
---

# Skill: Descubrimiento y auditoría de red (0ctopus)

Mapea hosts, puertos y servicios, y detecta vulnerabilidades de red. Incluye la **red local (LAN)**.

## Herramientas propias (CLI 0ctopus)

```bash
python 0ctopus.py scan-ports --host <host>        # puertos + servicios/versión
python 0ctopus.py arp-scan [--network CIDR]       # hosts en la LAN por ARP
python 0ctopus.py lan-discovery [--timeout N]     # dispositivos UPnP/SSDP en la LAN
python 0ctopus.py service-banner <host> [--puertos 22,80,443]  # banners de servicios
python 0ctopus.py sniff-packets [--interface IF --timeout N]   # captura de tráfico (.pcap)
```

## Herramientas externas (ver manifiesto)

- `nmap` (NSE), `masscan`, `naabu` — escaneo de puertos/servicios a distintas escalas.
- `netdiscover`, `arp-scan`, `nbtscan` — descubrimiento de hosts en la LAN.
- `enum4linux-ng`, `smbmap`, `netexec` — enumeración SMB/NetBIOS.
- `onesixtyone`, `snmpwalk` — enumeración SNMP.
- `nuclei` — escaneo de vulnerabilidades sobre los hosts/servicios hallados.
- `tcpdump`, `tshark` — análisis de tráfico.

## Metodología (LAN y remoto)

1. Descubrir hosts: `arp-scan`/`netdiscover` (LAN) o rango autorizado.
2. `lan-discovery` para dispositivos IoT/UPnP (routers, TVs, cámaras, impresoras).
3. Escanear puertos/servicios con `nmap -sV` (o `scan-ports`), priorizar expuestos.
4. Enumerar servicios sensibles: SMB (`enum4linux-ng`), SNMP (`onesixtyone`), bases de datos.
5. Correr `nuclei` contra los servicios web/CVE detectados.
6. Revisar segmentación: ¿llega a redes/servicios que no debería?

## Qué es hallazgo

Servicios innecesarios expuestos, versiones vulnerables (CVE), SMB/SNMP con info sensible,
credenciales por defecto, segmentación deficiente, dispositivos IoT inseguros.

## Autorización

Escaneos y captura de tráfico son **activos**: solo sobre objetivos/rangos autorizados.
`sniff-packets` y algunos escaneos requieren privilegios.
