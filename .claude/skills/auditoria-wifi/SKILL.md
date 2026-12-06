---
name: auditoria-wifi
description: Auditoría de redes inalámbricas WiFi — escaneo de redes, captura y cracking de handshakes. Requiere hardware compatible y autorización expresa. Usar en la fase wireless.
---

# Skill: Auditoría WiFi (0ctopus)

Evalúa la seguridad de redes inalámbricas. **Intrusivo**: requiere hardware (adaptador en modo
monitor) y **autorización expresa** sobre las redes del alcance.

## Herramientas propias (CLI 0ctopus)

```bash
python 0ctopus.py wifi-scan        # escaneo de redes cercanas
python 0ctopus.py wifi-handshake   # captura de handshake (red autorizada)
python 0ctopus.py wifi-crack       # intento de cracking del handshake capturado
```

## Herramientas externas (ver manifiesto)

- `aircrack-ng` (suite completa: airodump, aireplay, aircrack).
- `hcxtools` (procesar capturas WPA/PMKID), `hashcat` (cracking por GPU).

## Metodología

1. `wifi-scan` / `airodump-ng` — inventario de redes (SSID, BSSID, canal, cifrado, clientes).
2. Identificar cifrado: WEP (roto), WPA/WPA2-PSK, WPA3, Enterprise.
3. Solo en redes **autorizadas**: capturar handshake/PMKID.
4. Cracking offline contra wordlist autorizada (`wifi-crack`/`hashcat`).
5. Evaluar: cifrado débil, PSK adivinable, WPS activo, redes abiertas, evil twin posible.

## Qué es hallazgo

WEP/WPA en vez de WPA2/WPA3, PSK débil, WPS habilitado, redes abiertas corporativas,
segmentación WiFi inexistente. Documentar sin exponer la PSK en claro salvo necesidad.

## Autorización

Capturar y crackear tráfico WiFi es **intrusivo y regulado**. Confirmar propiedad/autorización
de cada red en `ALCANCE.md` antes de actuar.
