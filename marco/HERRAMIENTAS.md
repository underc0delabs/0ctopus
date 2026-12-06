# Herramientas: propias y externas

El framework usa dos clases de herramientas. Entender la diferencia es clave para que las apps
**no se queden desactualizadas**.

## 1. Herramientas propias (`tools/<categoría>/*.py`)

Implementaciones de 0ctopus en Python, versionadas en el repo y organizadas por tipo de testing:

| Categoría | Carpeta | Ejemplos |
|-----------|---------|----------|
| Reconocimiento | `tools/reconocimiento/` | `dns_recon`, `subdomain_enum`, `whois_lookup`, `wayback_urls`, `ip_geolocator` |
| Redes | `tools/redes/` | `portscanner`, `arp_scan`, `packet_sniffer` |
| Web | `tools/web/` | `header_analyzer`, `dirb`, `admin_finder`, `vuln_check` |
| Wireless | `tools/wireless/` | `wifi_scanner`, `wifi_handshake`, `handshake_crack` |
| Cripto | `tools/cripto/` | `hash_identify` |
| Mantenimiento | `tools/mantenimiento/` | `actualizador` (infra, no es un tipo de testing) |

El motor de reportes `tools/report.py` es **compartido** y vive en la raíz de `tools/`.

## 2. Herramientas externas (invocadas, no bundleadas)

Las mejores herramientas del rubro (nmap, nuclei, sqlmap, …) evolucionan rápido. Si las
guardáramos dentro del repo, **envejecerían**. Por eso:

- **No se bundlean** en el repositorio.
- Los agentes las **invocan** del sistema (previa verificación de que estén instaladas).
- Un **actualizador** las instala y las mantiene en su última versión.

### Manifiesto

La lista de herramientas externas (binario, comando de versión, métodos de instalación por
plataforma) vive en `tools/mantenimiento/herramientas.py` — un **arsenal estilo Kali de 295
herramientas**. Agregar una herramienta nueva = agregar una entrada ahí. Incluye, entre otras:

- **Recon/OSINT:** `subfinder`, `amass`, `dnsx`, `httpx`, `dnsrecon`, `dnsenum`, `fierce`, `recon-ng`,
  `theHarvester`, `shodan`, `exiftool`, `metagoofil`
- **Red/LAN:** `nmap`, `masscan`, `naabu`, `netdiscover`, `arp-scan`, `enum4linux-ng`, `smbmap`,
  `netexec`, `onesixtyone`, `snmpwalk`, `searchsploit`
- **Web/OWASP:** `nuclei`, `nikto`, `sqlmap`, `wapiti`, `zaproxy`, `ffuf`, `feroxbuster`, `gobuster`,
  `dirsearch`, `wpscan`, `joomscan`, `droopescan`, `whatweb`, `wafw00f`, `dalfox`, `commix`, `xsser`
- **Passwords:** `hashcat`, `john`, `hydra`, `medusa`, `ncrack`, `patator`, `crunch`, `hashid`
- **Wireless:** `aircrack-ng`, `reaver`, `bully`, `wifite`, `kismet`, `hcxdumptool`, `mdk4`, `pixiewps`
- **Sniffing/MITM:** `wireshark`/`tshark`, `tcpdump`, `ettercap`, `bettercap`, `responder`, `mitmproxy`
- **Explotación:** `metasploit`, `beef-xss`, `set`, `routersploit`
- **Post-explotación/AD:** `impacket`, `evil-winrm`, `bloodhound-python`, `kerbrute`, `certipy`
- **Reversing:** `radare2`, `binwalk`, `apktool`, `jadx`, `gdb`, `ghidra`
- **Forense/DFIR:** `sleuthkit`, `volatility3`, `foremost`, `testdisk`, `yara`, `rkhunter`
- **Mobile:** `frida`, `objection`, `dex2jar`
- **Fuzzing:** `aflplusplus`, `radamsa`, `boofuzz`
- **TLS/Cripto:** `testssl.sh`, `sslscan`, `sslyze`
- **Cloud/Contenedores/IaC:** `trivy`, `checkov`, `tfsec`, `kubescape`, `kube-hunter`, `prowler`, `dockle`
- **Código/Supply chain:** `semgrep`, `bandit`, `trufflehog`, `gitleaks`, `syft`, `grype`, `osv-scanner`

## Comandos

```bash
# Ver estado: qué herramientas externas están instaladas y su versión
python 0ctopus.py herramientas

# Actualizar TODO: repo (git pull) + dependencias de Python + herramientas externas
python 0ctopus.py actualizar

# Actualizar selectivamente
python 0ctopus.py actualizar --repo        # solo git pull
python 0ctopus.py actualizar --python      # solo pip install -U -r requirements.txt
python 0ctopus.py actualizar --externas    # solo herramientas externas
python 0ctopus.py actualizar --solo nmap,nuclei   # herramientas puntuales
```

## Instalación al descargar el proyecto

Scripts de bootstrap en `scripts/`:

```bash
# Linux / macOS
./scripts/instalar.sh

# Windows (PowerShell)
./scripts/instalar.ps1
```

El instalador: crea el entorno virtual, instala las dependencias de Python y luego llama al
actualizador para **bajar la última versión** de las herramientas externas disponibles para tu plataforma.

## Métodos de instalación por plataforma

El actualizador elige el método disponible, priorizando los que dan la **última versión**:

1. `pipx` (herramientas Python: sqlmap, semgrep, theHarvester, dnsrecon, wafw00f…)
2. `go install` (herramientas Go: nuclei, subfinder, httpx, ffuf, gobuster, trivy…)
3. Gestores del sistema: `apt`, `brew`, `scoop`, `choco`
4. `git clone` + build (testssl.sh, enum4linux-ng…)

Si ningún método está disponible para una herramienta, el actualizador lo informa y sigue con las demás.

> ⚠️ Las herramientas externas se usan **solo sobre objetivos autorizados**
> (ver [`AUTORIZACION.md`](AUTORIZACION.md)).
