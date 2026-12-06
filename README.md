<div align="center">

<img src="docs/assets/0ctopus-logo.png" alt="Logo de Underc0de" width="520">

# 0ctopus

### 🐙 La navaja suiza de seguridad de Underc0de — auditorías con Claude, por prompts

[![Versión](https://img.shields.io/badge/versión-1.0.0-3CB7EA?style=for-the-badge)](CHANGELOG.md)
[![Licencia](https://img.shields.io/badge/licencia-comercial-ff4d6d?style=for-the-badge)](LICENSE)
[![Agentes](https://img.shields.io/badge/agentes-119-3CB7EA?style=for-the-badge)](.claude/agents/README.md)
[![Herramientas](https://img.shields.io/badge/herramientas-404-7dffb0?style=for-the-badge)](tools/mantenimiento/herramientas.py)
[![Skills](https://img.shields.io/badge/skills-15-F6B40E?style=for-the-badge)](.claude/skills)

[![Hecho por Underc0de](https://img.shields.io/badge/hecho%20por-Underc0de-212349?style=flat-square)](https://underc0de.org)
[![Python](https://img.shields.io/badge/python-3.10+-3DA4DD?style=flat-square)](requirements.txt)
[![Prompt-first](https://img.shields.io/badge/uso-100%25%20por%20prompts-3CB7EA?style=flat-square)](#-uso-con-claude-100-por-prompts)
[![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20+%2050%20vulns-ff4d6d?style=flat-square)](.claude/skills/owasp-top10/SKILL.md)

**Le pedís a Claude qué querés auditar, en lenguaje natural, y un equipo de agentes hace el trabajo:
escanea, analiza y te entrega un informe profesional. Sin escribir comandos.**

[📘 Documentación](https://underc0delabs.github.io/0ctopus/) ·
[🚀 Inicio rápido](docs/INICIO-RAPIDO.md) ·
[🤖 Catálogo de agentes](.claude/agents/README.md) ·
[🧰 Herramientas](marco/HERRAMIENTAS.md) ·
[🏛️ Framework](marco/README.md)

</div>

---

> [!WARNING]
> **Uso exclusivamente autorizado.** 0ctopus es una herramienta de seguridad ofensiva de uso
> defensivo. Usala **solo** sobre sistemas propios o con **permiso por escrito**. El mal uso es
> responsabilidad de quien la opera. Ver [LICENSE](LICENSE) · [EULA.md](EULA.md) · [marco/AUTORIZACION.md](marco/AUTORIZACION.md).

> [!TIP]
> **¿Primera vez?** Empezá por la **[Guía de inicio rápido para principiantes](docs/INICIO-RAPIDO.md)**:
> te lleva de cero (instalar Python, traer el proyecto) hasta tu primera auditoría, paso a paso.

---

## 🧠 ¿Cómo funciona?

Vos hablás; Claude ejecuta. El **orquestador** te guía con preguntas, arma el equipo correcto y
los agentes corren las herramientas por detrás. Todo con lenguaje natural.

```mermaid
flowchart LR
    U["👤 Vos<br/>(un prompt)"] --> O["🧠 Orquestador<br/>te pregunta y confirma permiso"]
    O --> R["🛰️ Líder de Recon"]
    O --> W["🌐 Líder Web"]
    O --> N["🖧 Líder de Red/LAN"]
    O --> I["☁️ Líder de Infra"]
    R --> S["👥 Especialistas<br/>(119 agentes)"]
    W --> S
    N --> S
    I --> S
    S --> T["🧰 404 herramientas<br/>(nmap, nuclei, sqlmap…)"]
    T --> P["📊 Reporte de marca<br/>output/index.html"]
    style O fill:#212349,stroke:#3CB7EA,color:#fff
    style P fill:#0a0c18,stroke:#7dffb0,color:#7dffb0
    style U fill:#0a0c18,stroke:#3CB7EA,color:#fff
```

---

## ✨ Características

| | |
|---|---|
| 🗣️ **100% por prompts** | Le escribís a Claude como a una persona. Hasta la instalación se la pedís. |
| 🤝 **Agentes que colaboran** | Para una web, todo el escuadrón web trabaja junto (fingerprint, TLS, OWASP, CMS…). |
| 🧰 **Arsenal estilo Kali** | 404 herramientas (propias + externas) que se instalan y actualizan solas. |
| 🌐 **OWASP Top 10 + 50 vulns** | Inyección, XSS, IDOR, SSRF, CSRF, deserialización, JWT, GraphQL, takeover… |
| 🛒 **CMS y plataformas** | WordPress, Joomla, Drupal, Magento, PrestaShop, Shopify, Salesforce. |
| 🖥️ **Servidores y red local** | Puertos, servicios, versiones, CVE y descubrimiento de LAN. |
| 📊 **Reportes profesionales** | HTML con la estética de Underc0de, hallazgos por severidad y recomendaciones. |
| 🔒 **Autorización primero** | Un agente centinela valida el permiso antes de tocar nada. |
| 🧾 **Trazabilidad** | Cada auditoría queda registrada en `auditorias/<nombre>/`. |

---

## 🚀 Instalación

**1. Traé el proyecto** (único paso por consola, una sola vez):

```bash
git clone https://github.com/underc0delabs/0ctopus.git
cd 0ctopus
```

> ¿No tenés Python o Git? → [Guía para principiantes](docs/INICIO-RAPIDO.md).

**2. Abrí el proyecto en Claude Code y pedile que instale** (de acá en más, todo por prompts):

> 💬 *«Instalá 0ctopus y todas las herramientas de seguridad.»*

Claude ejecuta el instalador y el actualizador por vos (el `agente-entorno` se encarga).

---

## 💬 Uso con Claude (100% por prompts)

Le pedís lo que querés auditar, en palabras. El orquestador te guía — **no escribís comandos**.

```text
🔹 Auditá la seguridad de mi web https://miempresa.com (tengo autorización).
🔹 Revisá mi tienda hecha en WordPress / Shopify / PrestaShop.
🔹 Escaneá este servidor: puertos, servicios, versiones y CVE. IP 203.0.113.10 (es mío).
🔹 Chequeá la seguridad de mi red local.
🔹 Analizá dependencias y buscá secretos en este repositorio.
🔹 Instalá / actualizá todas las herramientas de seguridad.
```

El orquestador: **pregunta** el tipo de objetivo y el permiso → **deriva** al equipo correcto →
los agentes **colaboran** → **consolida** el informe en `output/index.html`.

### 🎬 Ejemplo completo (conversación real)

```text
👤 VOS     → Quiero auditar la seguridad de https://miempresa.com. Es mía, tengo autorización.
🧠 CLAUDE  → ¿Solo análisis no intrusivo o también pruebas profundas (requieren tu OK)?
             ¿Incluyo el servidor además de la web?
👤 VOS     → No intrusivo por ahora. Solo la web.
🧠 CLAUDE  → [centinela-alcance] objetivo autorizado ✓
             [agente-lider-web] fingerprint → cabeceras/TLS → crawling/fuzzing → nuclei → OWASP
             $ whatweb https://miempresa.com
             $ testssl.sh miempresa.com
             $ nuclei -u https://miempresa.com
🧠 CLAUDE  → Listo. Riesgo global: MEDIO. 4 hallazgos (1 alto, 2 medios, 1 bajo).
             Lo más urgente: una base de datos quedó accesible desde Internet.
             Abrí output/index.html para el detalle.
```

### 🧪 Qué hace Claude por cada caso

| Pedís… | Herramientas que corre | Ejemplo de hallazgos |
|--------|------------------------|----------------------|
| **Web** | whatweb · httpx · wafw00f · testssl · nuclei · ffuf · nikto | Falta HSTS/CSP · cookie insegura · versión expuesta |
| **CMS (WordPress…)** | wpscan · cmseek · nuclei | Plugin con CVE · enumeración de usuarios |
| **Servidor** | nmap -sV · naabu · searchsploit · nuclei | SSH débil · CVE explotable · BBDD expuesta |
| **Red local (LAN)** | arp-scan · lan-discovery · nmap · enum4linux-ng | Dispositivo con panel por defecto · SMB sin auth |
| **Nube** | prowler · scoutsuite · s3scanner | IAM excesivo · bucket público · logging apagado |
| **Código** | trivy · grype · semgrep · gitleaks | CVE en dependencias · secretos en el historial |

> 📘 Versión visual y ampliada de todo esto en la **[web de documentación](https://underc0delabs.github.io/0ctopus/)**.

---

## 🤖 119 agentes que trabajan en equipo

```mermaid
pie showData title Agentes por dominio
    "Web & aplicaciones" : 71
    "Nube / Config / Deps" : 14
    "Red & LAN" : 12
    "Coordinación & equipo" : 10
    "Recon & OSINT" : 7
    "Criptografía" : 3
    "Wireless" : 2
```

Un **orquestador** reparte el trabajo entre **líderes de equipo** (recon, red, web, infra), y cada
líder coordina a sus especialistas. Catálogo completo en
[`.claude/agents/README.md`](.claude/agents/README.md).

---

## 🧰 404 herramientas de seguridad

Dos capas: **propias** (en Python) y **externas** estilo Kali — **no se bundlean** (envejecerían):
se invocan del sistema y se mantienen al día solas. Las gestionás por prompt
(*«instalá las que falten»*, *«¿qué herramientas web tengo?»*).

```mermaid
pie showData title Herramientas por área
    "Web / OWASP" : 63
    "Recon / OSINT" : 72
    "Red / LAN / Sniffing" : 49
    "Acceso / Credenciales / AD" : 55
    "Nube / Código" : 46
    "Especializado (forense, RF, reversing, mobile…)" : 119
```

### Listado completo (por categoría)

<details>
<summary><b>🔎 Reconocimiento (56)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `altdns` | Permutaciones de subdominios |
| `amass` | Mapeo de superficie y subdominios (OWASP) |
| `anew` | Añade líneas nuevas (dedupe de listas) |
| `aquatone` | Capturas y triage de hosts web |
| `asnmap` | Mapeo de rangos por ASN |
| `assetfinder` | Subdominios desde fuentes públicas |
| `cariddi` | Crawler que busca endpoints, secretos y tokens |
| `cdncheck` | Detecta si un host está detrás de un CDN/WAF |
| `cero` | Dominios desde certificados TLS |
| `chaos` | Dataset de subdominios de ProjectDiscovery |
| `csprecon` | Dominios desde cabeceras CSP |
| `dmitry` | Recolección de información de hosts/dominios |
| `dnsenum` | Enumeración DNS |
| `dnsgen` | Generación de permutaciones de dominios |
| `dnsmap` | Mapeo de subdominios por fuerza bruta DNS |
| `dnsrecon` | Reconocimiento DNS y transferencia de zona |
| `dnsutils` | Utilidades DNS (dig, host, nslookup) |
| `dnsvalidator` | Valida resolvers DNS funcionales |
| `dnsx` | Resolución DNS masiva |
| `eyewitness` | Capturas de pantalla de sitios/servicios |
| `fierce` | Reconocimiento DNS y escaneo de dominios |
| `findomain` | Enumeración rápida de subdominios |
| `gau` | URLs conocidas (Wayback, CommonCrawl, OTX) |
| `getjs` | Recolecta archivos JavaScript de un objetivo |
| `gf` | Patrones de grep para hallazgos (gf-patterns) |
| `github-endpoints` | Endpoints desde código en GitHub |
| `github-subdomains` | Subdominios desde código en GitHub |
| `gospider` | Crawler web para descubrimiento |
| `gotator` | Permutaciones de subdominios |
| `gowitness` | Capturas de pantalla de sitios web |
| `hakoriginfinder` | Encuentra el origen real detrás de un CDN |
| `hakrawler` | Crawler rápido de URLs |
| `httprobe` | Prueba qué hosts responden por HTTP/HTTPS |
| `httpx` | Sonda HTTP: hosts vivos, títulos, tecnologías |
| `interactsh-client` | Detección OOB (SSRF/blind) con Interactsh |
| `katana` | Crawler web rápido |
| `knockpy` | Enumeración de subdominios |
| `mapcidr` | Manipulación de rangos CIDR |
| `massdns` | Resolución DNS masiva |
| `meg` | Busca muchas rutas en muchos hosts a la vez |
| `naabu` | Escaneo de puertos rápido |
| `notify` | Notificaciones de resultados a canales |
| `proxify` | Proxy de intercepción para pipelines |
| `puredns` | Resolución y fuerza bruta DNS con filtrado |
| `recon-ng` | Framework modular de reconocimiento web |
| `shuffledns` | Wrapper de massdns para subdominios |
| `smap` | Escaneo de puertos pasivo (datos de Shodan) |
| `subfinder` | Enumeración pasiva de subdominios |
| `subjs` | Extrae URLs de archivos JavaScript |
| `tlsx` | Recolección de datos TLS en masa |
| `uncover` | Hosts expuestos vía Shodan/Censys/Fofa |
| `unfurl` | Extrae partes de URLs |
| `urlhunter` | Búsqueda de URLs en datasets públicos |
| `uro` | Deduplica y limpia listas de URLs |
| `waybackurls` | URLs históricas desde Wayback |
| `waymore` | URLs históricas masivas (Wayback/CommonCrawl/URLScan) |

</details>

<details>
<summary><b>🕵️ OSINT (21)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `blackbird` | Búsqueda de cuentas por usuario/email |
| `censys` | CLI de Censys (hosts y certificados) |
| `dnstwist` | Dominios parecidos (typosquatting/phishing) |
| `exiftool` | Metadatos de documentos e imágenes |
| `ghunt` | OSINT de cuentas de Google |
| `gitdorker` | Dorking en GitHub para secretos |
| `gitfive` | OSINT de usuarios de GitHub |
| `h8mail` | Búsqueda de brechas por email |
| `holehe` | Chequeo de cuentas por email |
| `instaloader` | Descarga/OSINT de Instagram |
| `maigret` | Perfiles por nombre de usuario |
| `metagoofil` | Extracción de metadatos de documentos públicos |
| `phoneinfoga` | OSINT de números de teléfono |
| `photon` | Crawler OSINT de URLs, correos y secretos |
| `sherlock` | Búsqueda de usuarios en redes sociales |
| `shodan` | CLI de Shodan (dispositivos expuestos) |
| `socialscan` | Disponibilidad de usuarios/emails en plataformas |
| `spiderfoot` | Automatización de OSINT |
| `sublist3r` | Enumeración de subdominios (OSINT) |
| `theharvester` | OSINT: correos, hosts, subdominios |
| `toutatis` | OSINT de cuentas de Instagram |

</details>

<details>
<summary><b>🖧 Red / LAN (32)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `arp-scan` | Descubrimiento de hosts por ARP |
| `autorecon` | Reconocimiento multi-objetivo automatizado |
| `enum4linux-ng` | Enumeración SMB/NetBIOS |
| `fping` | Ping masivo para descubrimiento de hosts |
| `freerdp` | Cliente RDP para pruebas (xfreerdp) |
| `hping3` | Generación/pruebas de paquetes TCP/IP |
| `ike-scan` | Descubrimiento/fingerprint de VPN IPsec |
| `ldap-utils` | Cliente LDAP (ldapsearch) |
| `legion` | Framework de reconocimiento y escaneo (GUI) |
| `masscan` | Escaneo de puertos a gran escala |
| `nbtscan` | Escaneo de nombres NetBIOS |
| `ncat` | Netcat moderno (de Nmap) |
| `net-snmp` | Utilidades SNMP (snmpwalk, snmpget) |
| `netdiscover` | Descubrimiento de hosts por ARP en LAN |
| `netexec` | Post-explotación y enumeración de red (ex CME) |
| `nmap` | Escaneo de puertos/servicios con scripts NSE |
| `onesixtyone` | Fuerza de community strings SNMP |
| `redis-tools` | Cliente Redis (redis-cli) para pruebas |
| `rpcclient` | Cliente MS-RPC para enumeración |
| `rustscan` | Escaneo de puertos ultrarrápido |
| `searchsploit` | Búsqueda de exploits por servicio/versión (Exploit-DB) |
| `showmount` | Enumeración de exports NFS |
| `smbclient` | Cliente SMB (Samba) |
| `smbmap` | Enumeración de recursos SMB |
| `snmpcheck` | Enumeración detallada por SNMP |
| `socat` | Relé de datos bidireccional |
| `ssh-audit` | Auditoría de configuración SSH |
| `sshpass` | Automatización de autenticación SSH |
| `tcpdump` | Captura de paquetes por línea de comandos |
| `tshark` | Análisis de paquetes (Wireshark CLI) |
| `unicornscan` | Escaneo de puertos asíncrono |
| `zmap` | Escaneo de Internet a gran escala |

</details>

<details>
<summary><b>🌐 Web / OWASP (66)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `apidetector` | Detección de endpoints de documentación de API |
| `arachni` | Escáner de seguridad de aplicaciones web |
| `arjun` | Descubrimiento de parámetros HTTP |
| `byp4xx` | Bypass de códigos 4xx |
| `cadaver` | Cliente WebDAV de línea de comandos |
| `cewl` | Generador de wordlists desde un sitio |
| `clairvoyance` | Recupera esquema GraphQL sin introspección |
| `cmseek` | Detección y auditoría de CMS |
| `cmsmap` | Escáner de CMS (WordPress/Joomla/Drupal) |
| `commix` | Inyección de comandos |
| `corscanner` | Escáner de CORS |
| `corsy` | Detección de mala configuración CORS |
| `crlfuzz` | Detección de inyección CRLF |
| `dalfox` | Escáner de XSS |
| `davtest` | Pruebas de WebDAV |
| `dirb` | Fuerza bruta clásica de directorios web |
| `dirsearch` | Fuerza bruta de rutas web |
| `dontgo403` | Bypass de 403/401 |
| `dotdotpwn` | Fuzzer de directory traversal |
| `droopescan` | Escáner de CMS (Drupal, SilverStripe, WordPress, Joomla) |
| `feroxbuster` | Descubrimiento de contenido recursivo |
| `ffuf` | Fuzzing web (directorios, parámetros) |
| `fuxploider` | Detección de subida de archivos insegura |
| `ghauri` | Detección/explotación de SQLi (alternativa a sqlmap) |
| `git-dumper` | Descarga repos .git expuestos |
| `gobuster` | Fuerza bruta de rutas/DNS/vhosts |
| `gopherus` | Genera payloads gopher:// para SSRF |
| `graphqlmap` | Pruebas/explotación de GraphQL |
| `graphw00f` | Fingerprinting de GraphQL |
| `gxss` | Chequeo de reflejo de parámetros |
| `h2csmuggler` | HTTP/2 cleartext smuggling |
| `inql` | Introspección y pruebas de GraphQL |
| `jaeles` | Escáner web por firmas personalizables |
| `joomscan` | Escáner de seguridad de Joomla |
| `jwt-hack` | Ataques y pruebas sobre JWT |
| `jwt_tool` | Análisis y pruebas de JWT |
| `kiterunner` | Descubrimiento de rutas de API |
| `kxss` | Detección de parámetros reflejados (XSS) |
| `linkfinder` | Extrae endpoints de archivos JS |
| `nikto` | Escáner de servidores web |
| `nosqlmap` | Pruebas de inyección NoSQL |
| `nuclei` | Escaneo de vulnerabilidades por plantillas |
| `openredirex` | Fuzzing de open redirect |
| `oralyzer` | Detección de open redirect |
| `padbuster` | Ataques de padding oracle |
| `paramspider` | Descubrimiento de parámetros desde archivos |
| `qsreplace` | Reemplazo de valores en query strings |
| `secretfinder` | Busca secretos/API keys en JS |
| `skipfish` | Escáner de seguridad web activo |
| `smuggler` | Detección de HTTP request smuggling |
| `sqlmap` | Detección y explotación de inyección SQL |
| `ssrfmap` | Automatización de explotación SSRF |
| `sstimap` | Detección/explotación de SSTI |
| `subjack` | Detección de subdomain takeover |
| `subzy` | Detección de subdomain takeover |
| `tplmap` | Inyección en plantillas del servidor (SSTI) |
| `wafw00f` | Detección de WAF |
| `wapiti` | Escáner de vulnerabilidades web |
| `wfuzz` | Fuzzing web de propósito general |
| `whatwaf` | Detección y bypass de WAF |
| `whatweb` | Fingerprinting de tecnologías web |
| `wpscan` | Escáner de seguridad de WordPress |
| `x8` | Descubrimiento de parámetros ocultos |
| `xsser` | Detección y explotación de XSS |
| `xsstrike` | Detección avanzada de XSS |
| `zaproxy` | OWASP ZAP: proxy y escáner web |

</details>

<details>
<summary><b>🔑 Contraseñas / cracking (20)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `brutespray` | Fuerza bruta automática desde resultados de nmap |
| `chntpw` | Reset de contraseñas de Windows (SAM) |
| `crowbar` | Fuerza bruta (RDP, SSH key, OpenVPN) |
| `crunch` | Generador de wordlists |
| `cupp` | Generador de wordlists por perfil |
| `haiti` | Identificador de tipos de hash |
| `hash-identifier` | Identificador interactivo de hashes |
| `hashcat` | Cracking de hashes (GPU/CPU) |
| `hashid` | Identificador de tipos de hash |
| `hydra` | Fuerza bruta de servicios de red |
| `john` | John the Ripper: cracking de hashes |
| `legba` | Fuerza bruta multiprotocolo moderna |
| `maskprocessor` | Generador de candidatos por máscara |
| `medusa` | Fuerza bruta paralela de servicios |
| `name-that-hash` | Identificación moderna de hashes |
| `ncrack` | Fuerza bruta de autenticación de red |
| `patator` | Fuerza bruta multi-protocolo |
| `princeprocessor` | Generador de combinaciones (PRINCE) |
| `pydictor` | Generador avanzado de diccionarios |
| `rsmangler` | Mutación de wordlists |

</details>

<details>
<summary><b>📶 Wireless (17)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `aircrack-ng` | Suite de auditoría WiFi |
| `airgeddon` | Suite multiuso de auditoría WiFi |
| `bully` | Ataque WPS alternativo |
| `cowpatty` | Cracking de PSK WPA |
| `eaphammer` | Ataques a WPA2-Enterprise (evil twin) |
| `fluxion` | Ataques WiFi con portal cautivo (evil twin) |
| `hcxdumptool` | Captura de PMKID/handshakes WPA |
| `hcxtools` | Procesamiento de capturas WPA/PMKID |
| `hostapd-wpe` | AP malicioso para WPA-Enterprise |
| `kismet` | Detector/sniffer de redes inalámbricas |
| `mdk4` | Pruebas de estrés/ataques 802.11 |
| `pixiewps` | Ataque Pixie Dust a WPS |
| `reaver` | Ataque WPS (Pixie Dust / fuerza bruta) |
| `wash` | Detección de APs con WPS |
| `wifiphisher` | Phishing WiFi con rogue AP |
| `wifipumpkin3` | Framework de rogue AP |
| `wifite` | Automatización de ataques WiFi |

</details>

<details>
<summary><b>🎧 Sniffing / MITM (17)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `bettercap` | Framework de MITM y recon de red/WiFi/BLE |
| `driftnet` | Captura de imágenes del tráfico de red |
| `dsniff` | Herramientas de sniffing (arpspoof, etc.) |
| `ettercap` | Suite de MITM |
| `evilginx` | Phishing reverse-proxy (robo de sesión/MFA) |
| `macchanger` | Cambio de dirección MAC |
| `mitm6` | Ataque IPv6/DNS para redes Windows |
| `mitmproxy` | Proxy interactivo HTTP/HTTPS |
| `net-creds` | Extrae credenciales del tráfico en vivo |
| `netsniff-ng` | Suite de captura/análisis de alto rendimiento |
| `ngrep` | grep sobre tráfico de red |
| `p0f` | Fingerprinting pasivo de SO/red |
| `pcredz` | Extrae credenciales de pcap/tráfico |
| `responder` | Envenenamiento LLMNR/NBT-NS/MDNS |
| `sslstrip` | Degradación de HTTPS a HTTP (MITM) |
| `wireshark` | Analizador de protocolos de red (GUI) |
| `yersinia` | Ataques a protocolos de capa 2 |

</details>

<details>
<summary><b>🔌 Hardware / RF / IoT (22)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `bluez` | Stack Bluetooth (bluetoothctl, hcitool) |
| `btscanner` | Escaneo de dispositivos Bluetooth |
| `can-utils` | Herramientas de bus CAN (automotriz) |
| `crackle` | Cracking de emparejamiento BLE |
| `esptool` | Flasheo de chips ESP8266/ESP32 |
| `firmwalker` | Búsqueda de secretos en firmware extraído |
| `flashrom` | Lectura/escritura de chips flash (firmware) |
| `gnuradio` | Toolkit de radio definida por software (SDR) |
| `hackrf` | Herramientas para HackRF (SDR) |
| `libnfc` | Utilidades NFC (nfc-list) |
| `mfcuk` | Ataque dark-side a MIFARE Classic |
| `mfoc` | Ataque a MIFARE Classic (nested) |
| `minicom` | Terminal serie (UART) |
| `multimon-ng` | Decodificador de modos digitales de radio |
| `openocd` | Depuración on-chip (JTAG/SWD) |
| `picocom` | Terminal serie minimalista (UART) |
| `proxmark3` | Investigación de RFID/NFC (Proxmark3) |
| `rtl-sdr` | Recepción de radio por SDR (RTL) |
| `rtl433` | Decodificación de dispositivos ISM 433/868/915 MHz |
| `spooftooph` | Spoofing de dispositivos Bluetooth |
| `ubertooth` | Herramientas para Ubertooth (BLE sniffing) |
| `urh` | Universal Radio Hacker (análisis RF) |

</details>

<details>
<summary><b>💥 Explotación (14)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `beef-xss` | Framework de explotación de navegadores (XSS) |
| `getsploit` | Búsqueda y descarga de exploits (Vulners) |
| `metasploit` | Framework de explotación |
| `one-gadget` | Encuentra one-gadget RCE en libc |
| `pompem` | Búsqueda de exploits y vulnerabilidades |
| `powershell-empire` | Framework de post-explotación (C2) |
| `pwncat-cs` | Shell de post-explotación y pivoting |
| `pwntools` | Framework de desarrollo de exploits |
| `ropgadget` | Búsqueda de gadgets ROP |
| `ropper` | Búsqueda de gadgets y cadenas ROP |
| `routersploit` | Framework de explotación de routers/IoT |
| `set` | Social-Engineer Toolkit |
| `shellter` | Inyección dinámica de shellcode (AV evasion) |
| `sqlninja` | Explotación de SQLi en MS-SQL |

</details>

<details>
<summary><b>🪜 Post-explotación / AD (21)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `adidnsdump` | Volcado de DNS integrado en AD |
| `bloodhound-python` | Recolector de datos de AD para BloodHound |
| `certipy` | Abuso de AD Certificate Services (ADCS) |
| `certsync` | Volcado de hashes vía ADCS |
| `chisel` | Túnel TCP/UDP sobre HTTP (pivoting) |
| `coercer` | Coacción de autenticación en Windows |
| `donpapi` | Recolección masiva de secretos DPAPI |
| `enum4linux` | Enumeración SMB/NetBIOS (clásico) |
| `evil-winrm` | Shell WinRM para post-explotación |
| `impacket` | Colección de scripts de red/AD (SMB, Kerberos, etc.) |
| `kerbrute` | Enumeración/fuerza bruta de Kerberos |
| `ldapdomaindump` | Volcado de información de dominio por LDAP |
| `ligolo-ng` | Túnel/pivoting avanzado |
| `lsassy` | Volcado remoto de credenciales LSASS |
| `peass` | PEASS-ng: linpeas/winpeas (privesc) |
| `proxychains` | Encadenar tráfico por proxies |
| `pspy` | Monitoreo de procesos sin root (privesc) |
| `pypykatz` | Mimikatz en Python (credenciales) |
| `pywerview` | PowerView en Python (enumeración de AD) |
| `sshuttle` | VPN sobre SSH (pivoting) |
| `windapsearch` | Enumeración de AD por LDAP |

</details>

<details>
<summary><b>🧩 Reversing (16)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `angr` | Análisis binario y ejecución simbólica |
| `apktool` | Desensamblado/reempaquetado de APK |
| `binutils` | objdump, readelf, nm (análisis de binarios) |
| `binwalk` | Análisis y extracción de firmware |
| `cutter` | GUI de reversing basada en Rizin |
| `flare-floss` | Extracción de strings ofuscados de malware |
| `gdb` | Depurador GNU |
| `ghidra` | Suite de ingeniería inversa (NSA) |
| `jadx` | Decompilador de DEX/APK a Java |
| `ltrace` | Trazado de llamadas a librerías |
| `patchelf` | Modifica ELF (intérprete/rpath) |
| `radare2` | Framework de ingeniería inversa |
| `rizin` | Framework de reversing (fork de radare2) |
| `strace` | Trazado de syscalls |
| `uncompyle6` | Decompilador de bytecode de Python |
| `upx` | Empaquetador/desempaquetador de ejecutables |

</details>

<details>
<summary><b>🔬 Forense / DFIR (26)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `bulk-extractor` | Extracción masiva de artefactos |
| `capa` | Identifica capacidades en ejecutables |
| `chkrootkit` | Detector de rootkits |
| `dc3dd` | dd forense con hashing |
| `ddrescue` | Copia/recuperación de datos de discos |
| `ewf-tools` | Adquisición de imágenes forenses (E01) |
| `extundelete` | Recuperación de archivos en ext3/ext4 |
| `foremost` | Recuperación de archivos (file carving) |
| `hashdeep` | Hashing recursivo para integridad |
| `oletools` | Análisis de macros/OLE (olevba) |
| `outguess` | Esteganografía (detección/extracción) |
| `pdf-parser` | Análisis detallado de PDFs |
| `pdfcrack` | Recuperación de contraseñas de PDF |
| `pdfid` | Triage de PDFs (objetos sospechosos) |
| `photorec` | Recuperación de archivos por firma |
| `plaso` | Supertimeline forense (log2timeline) |
| `regripper` | Análisis de hives del registro de Windows |
| `rkhunter` | Detector de rootkits y backdoors |
| `scalpel` | File carving configurable |
| `sleuthkit` | Análisis forense de sistemas de archivos |
| `steghide` | Esteganografía en imágenes/audio |
| `stegseek` | Cracking rápido de steghide |
| `testdisk` | Recuperación de particiones y archivos |
| `volatility3` | Análisis forense de memoria |
| `yara` | Motor de reglas para identificar malware |
| `zsteg` | Detección de esteganografía en PNG/BMP |

</details>

<details>
<summary><b>📱 Mobile (12)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `androguard` | Análisis de APK/DEX en Python |
| `apkid` | Identifica packers/compiladores en APKs |
| `apkleaks` | Busca secretos/endpoints en APK |
| `apksigner` | Verificación/firma de APKs |
| `dex2jar` | Conversión de DEX a JAR |
| `drozer` | Framework de evaluación de Android |
| `frida` | Instrumentación dinámica (mobile/apps) |
| `mobsf` | Framework de análisis de apps móviles |
| `objection` | Exploración runtime de apps móviles (Frida) |
| `qark` | Análisis de seguridad de APKs |
| `r2frida` | Integración de radare2 con Frida |
| `scrcpy` | Control/espejo de pantalla Android |

</details>

<details>
<summary><b>🧪 Fuzzing (5)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `aflplusplus` | Fuzzer de cobertura (AFL++) |
| `boofuzz` | Framework de fuzzing de red/protocolos |
| `honggfuzz` | Fuzzer de cobertura multiplataforma |
| `radamsa` | Fuzzer de mutación de entradas |
| `zzuf` | Fuzzer de mutación transparente |

</details>

<details>
<summary><b>☁️ Nube / Contenedores (25)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `cartography` | Mapeo de infraestructura cloud en grafo |
| `checkov` | Análisis de seguridad de IaC |
| `cloud-enum` | Enumeración de recursos públicos multi-nube |
| `cloudbrute` | Descubrimiento de recursos multi-nube |
| `cloudfox` | Enumeración de rutas de ataque en nube |
| `cloudsplaining` | Análisis de políticas IAM de AWS |
| `dockle` | Linter de seguridad de imágenes de contenedor |
| `enumerate-iam` | Enumera permisos IAM de AWS |
| `gcpbucketbrute` | Búsqueda de buckets de GCP |
| `hadolint` | Linter de Dockerfile |
| `kics` | Escaneo de IaC (Checkmarx) |
| `kube-bench` | CIS Benchmark para Kubernetes |
| `kube-hunter` | Búsqueda de debilidades en Kubernetes |
| `kubeaudit` | Auditoría de seguridad de Kubernetes |
| `kubescape` | Postura de seguridad de Kubernetes |
| `pacu` | Framework de explotación de AWS |
| `pmapper` | Análisis de rutas de privilegios en IAM de AWS |
| `polaris` | Validación de buenas prácticas en Kubernetes |
| `popeye` | Sanitizador/linter de clústeres Kubernetes |
| `prowler` | Auditoría de seguridad en la nube (AWS/Azure/GCP) |
| `roadrecon` | Recolección/análisis de Azure AD |
| `s3scanner` | Búsqueda de buckets S3 abiertos |
| `scoutsuite` | Auditoría multi-nube |
| `terrascan` | Análisis de seguridad de IaC |
| `tfsec` | Escáner de seguridad de Terraform |

</details>

<details>
<summary><b>📦 Código / Supply chain (21)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `bandit` | SAST para Python |
| `brakeman` | SAST para Ruby on Rails |
| `cdxgen` | Generación de SBOM (CycloneDX) |
| `cppcheck` | Análisis estático de C/C++ |
| `dependency-check` | SCA de OWASP (CVE en dependencias) |
| `detect-secrets` | Detección de secretos (Yelp) |
| `flawfinder` | SAST para C/C++ |
| `gitleaks` | Detección de secretos en git |
| `gitxray` | OSINT/seguridad sobre repos y usuarios de GitHub |
| `gosec` | SAST para Go |
| `graudit` | Grep de auditoría de código fuente |
| `grype` | Escaneo de vulns sobre SBOM/imágenes |
| `njsscan` | SAST para Node.js |
| `osv-scanner` | Vulns de dependencias (OSV) |
| `pip-audit` | Vulns en dependencias de Python |
| `retire` | Detección de librerías JS vulnerables |
| `safety` | Vulns en dependencias de Python |
| `semgrep` | Análisis estático de código (SAST) |
| `snyk` | Análisis de vulnerabilidades y dependencias |
| `syft` | Generación de SBOM |
| `trufflehog` | Búsqueda de secretos en repos/FS |

</details>

<details>
<summary><b>🔐 TLS / Cripto (3)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `sslscan` | Escaneo de cifrados TLS/SSL |
| `sslyze` | Análisis profundo de configuración TLS |
| `testssl` | Auditoría de configuración TLS/SSL |

</details>

<details>
<summary><b>🧰 Utilidades (9)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `gron` | Convierte JSON en líneas grepeables |
| `httpie` | Cliente HTTP amigable para pruebas de API |
| `interlace` | Paraleliza herramientas sobre listas de objetivos |
| `jq` | Procesador de JSON por línea de comandos |
| `rlwrap` | Readline wrapper (mejora shells/REPLs) |
| `stunnel` | Túnel TLS para servicios |
| `tor` | Red de anonimato (enrutamiento cebolla) |
| `torsocks` | Enruta aplicaciones por Tor |
| `yq` | Procesador de YAML por línea de comandos |

</details>

<details>
<summary><b>⚙️ Config (1)</b></summary>

| Herramienta | Qué hace |
|-------------|----------|
| `trivy` | Escaneo de vulns en imágenes/IaC/FS |

</details>

> Manifiesto fuente: [`tools/mantenimiento/herramientas.py`](tools/mantenimiento/herramientas.py) ·
> guía: [`marco/HERRAMIENTAS.md`](marco/HERRAMIENTAS.md). Los agentes las invocan; luego
> `agente-priorizacion-hallazgos` **clasifica** todo y `agente-reporte` arma el **reporte unificado**.


## 📊 Reportes con la marca de Underc0de

Cada auditoría genera un informe HTML con la estética "acid lab" de Underc0de: panel con métricas,
hallazgos priorizados por severidad y recomendaciones.

```
output/
├── index.html      ← 📊 Dashboard (abrilo en el navegador)
├── reports.json    ← manifiesto de reportes
└── reports/        ← un HTML por reporte
```

| Severidad | Color |
|-----------|-------|
| 🔴 Alta / Crítica | rojo |
| 🟡 Media | amarillo |
| 🟢 Baja | verde |
| 🔵 Informativa | celeste |

Toda la auditoría queda trazable en `auditorias/<nombre>/` (alcance, hallazgos, reporte).

---

## 📁 Estructura del proyecto

```
0ctopus/
├─ 0ctopus.py          🔧 Motor/CLI (lo ejecutan los agentes)
├─ tools/              🧰 Herramientas propias (por tipo de testing) + mantenimiento
├─ .claude/
│  ├─ agents/          🤖 Orquestador + líderes + 119 agentes
│  └─ skills/          📚 15 habilidades por dominio
├─ marco/              🏛️ Documentación del framework
├─ auditorias/         🧾 Trazabilidad por auditoría
├─ docs/               🌐 Sitio de documentación (GitHub Pages)
├─ scripts/            ⚙️ Instaladores
└─ output/             📊 Informes HTML + dashboard (ignorado por git)
```

---

## 📚 Documentación

| Recurso | Para qué |
|---------|----------|
| 🌐 [Sitio web](https://underc0delabs.github.io/0ctopus/) | Documentación completa, con gráficos |
| 🚀 [Inicio rápido](docs/INICIO-RAPIDO.md) | Guía para principiantes, paso a paso |
| 🏛️ [marco/](marco/README.md) | Arquitectura, flujo, autorización, protocolo, trabajo en equipo |
| 🤖 [Catálogo de agentes](.claude/agents/README.md) | Los 119 agentes por dominio |
| 🧰 [Herramientas](marco/HERRAMIENTAS.md) | Arsenal propio + externo |
| 📄 [CLAUDE.md](CLAUDE.md) | Guía para Claude |
| 🤝 [CONTRIBUTING.md](CONTRIBUTING.md) | Cómo extender el framework |

---

## 📖 Referencia detallada

<details>
<summary><b>🤖 Catálogo de agentes (118)</b></summary>

- **Coordinación (8):** `orquestador-auditoria`, `centinela-alcance`, líderes `agente-lider-recon/red/web/infra`, `agente-priorizacion-hallazgos`, `agente-reporte` (+ `agente-entorno`).
- **Reconocimiento (7):** DNS, subdominios, WHOIS, wayback, geoip, OSINT, postura de email.
- **Red / LAN (12):** escaneo de puertos, nmap, descubrimiento de hosts, LAN discovery, servicios, SMB, SNMP, captura de paquetes, segmentación, vulns de LAN, auditoría de servidor, CVE.
- **Web (71):** base (tecnologías, WAF, cabeceras, TLS, crawling, fuzzing, paneles, plantillas), **OWASP A01–A10**, inyección (SQL/NoSQL/cmd/LDAP/XPath/SSTI/XXE/CRLF…), XSS y cliente, auth/acceso (IDOR, JWT, OAuth, SAML, MFA…), exposición/API/GraphQL, y **CMS** (WordPress, Joomla, Drupal, Magento, PrestaShop, Shopify, Salesforce).
- **Config / Nube / Código (14):** hardening SSH/SO, config de servidor, BBDD, postura cloud, buckets, Kubernetes, Docker, IaC, dependencias, SAST, SBOM, secretos.
- **Cripto (3) · Wireless (2).**

Catálogo completo: [`.claude/agents/README.md`](.claude/agents/README.md).
</details>

<details>
<summary><b>⌨️ Referencia de comandos (CLI — opcional)</b></summary>

> No los necesitás: es lo que Claude ejecuta por vos. Desde la raíz del proyecto.

```bash
python 0ctopus.py start            # guía de inicio
python 0ctopus.py --version        # versión
python 0ctopus.py herramientas     # estado del arsenal
python 0ctopus.py actualizar       # repo + deps + herramientas
python 0ctopus.py scan-ports --host ejemplo.org
python 0ctopus.py dns-recon ejemplo.org
python 0ctopus.py header-analyzer https://ejemplo.org
python 0ctopus.py cors-check https://ejemplo.org
python 0ctopus.py lan-discovery
python 0ctopus.py report-build auditorias/<n>/reporte/consolidado.json
```
Lista completa en [`docs/tools.md`](docs/tools.md).
</details>

<details>
<summary><b>🔒 Autorización y alcance</b></summary>

0ctopus trabaja **solo sobre objetivos autorizados**; un agente centinela valida el permiso antes de
actuar. Cada auditoría define su alcance (por prompt: *«empecemos una auditoría para X»*):

```text
# auditorias/cliente-x/ALCANCE.md
Objetivos: miempresa.com, *.miempresa.com, 203.0.113.0/24
Exclusiones: pagos.miempresa.com
Ventana: 2026-01-10 a 2026-01-20, 20:00–06:00
Técnicas: [x] pasivo  [x] activo no intrusivo  [ ] intrusivo
Autoriza: Juan Pérez (CTO)
```
Las técnicas intrusivas requieren **permiso expreso**. Detalle: [`marco/AUTORIZACION.md`](marco/AUTORIZACION.md).
</details>

<details>
<summary><b>🧩 Cómo extender (agentes, skills, herramientas)</b></summary>

- **Agente:** copiá la plantilla a `.claude/agents/` → [`marco/AGREGAR-AGENTES.md`](marco/AGREGAR-AGENTES.md).
- **Skill:** carpeta con `SKILL.md` → [`marco/AGREGAR-HABILIDADES.md`](marco/AGREGAR-HABILIDADES.md).
- **Herramienta externa:** una entrada en [`tools/mantenimiento/herramientas.py`](tools/mantenimiento/herramientas.py).
- **Tool propia:** módulo en `tools/<categoría>/` + registro en la CLI.

Ver [`CONTRIBUTING.md`](CONTRIBUTING.md) y [`marco/`](marco/README.md).
</details>

<details>
<summary><b>❓ FAQ y problemas comunes</b></summary>

- **¿Necesito la terminal?** Solo para traer el proyecto una vez; después, todo por prompts.
- **¿Sobre qué puedo usarlo?** Solo lo tuyo o con permiso por escrito.
- **¿Falta una herramienta?** Pedile a Claude «instalá las que falten».
- **`python` no se reconoce:** instalá Python 3.10+ y reabrí la terminal (en Windows, «Add Python to PATH»; a veces es `py`).
- **Windows «no se pueden ejecutar scripts»:** `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
- **¿Dónde veo resultados?** En `output/index.html`.
- **Guía para principiantes:** [`docs/INICIO-RAPIDO.md`](docs/INICIO-RAPIDO.md).
</details>

---

## 📄 Licencia

**Licencia comercial / propietaria** — uso bajo **suscripción**. No es software libre.
Ver [LICENSE](LICENSE) y [EULA.md](EULA.md). Consultas de licenciamiento: [underc0de.org](https://underc0de.org).

---

<div align="center">

**Desarrollado por [Underc0de](https://underc0de.org)** — *La casa de los informáticos* 🐙

**Créditos:** Danilo Vezzoni *(Dinno)* — Fundador de Underc0de · [info@dvezzoni.com](mailto:info@dvezzoni.com)

<sub>Usar solo sobre objetivos autorizados · <code>end of transmission</code></sub>

</div>
