<div align="center">

<img src="docs/assets/0ctopus-logo.png" alt="Logo de Underc0de" width="520">

# 0ctopus

### 🐙 La navaja suiza de seguridad de Underc0de — auditorías con Claude, por prompts

[![Versión](https://img.shields.io/badge/versión-1.0.0-3CB7EA?style=for-the-badge)](CHANGELOG.md)
[![Licencia](https://img.shields.io/badge/licencia-comercial-ff4d6d?style=for-the-badge)](LICENSE)
[![Agentes](https://img.shields.io/badge/agentes-118-3CB7EA?style=for-the-badge)](.claude/agents/README.md)
[![Herramientas](https://img.shields.io/badge/herramientas-295-7dffb0?style=for-the-badge)](tools/mantenimiento/herramientas.py)
[![Skills](https://img.shields.io/badge/skills-14-F6B40E?style=for-the-badge)](.claude/skills)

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
    R --> S["👥 Especialistas<br/>(118 agentes)"]
    W --> S
    N --> S
    I --> S
    S --> T["🧰 295 herramientas<br/>(nmap, nuclei, sqlmap…)"]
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
| 🧰 **Arsenal estilo Kali** | 295 herramientas (propias + externas) que se instalan y actualizan solas. |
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

## 🤖 118 agentes que trabajan en equipo

```mermaid
pie showData title Agentes por dominio
    "Web & aplicaciones" : 71
    "Nube / Config / Deps" : 14
    "Red & LAN" : 12
    "Coordinación & equipo" : 9
    "Recon & OSINT" : 7
    "Criptografía" : 3
    "Wireless" : 2
```

Un **orquestador** reparte el trabajo entre **líderes de equipo** (recon, red, web, infra), y cada
líder coordina a sus especialistas. Catálogo completo en
[`.claude/agents/README.md`](.claude/agents/README.md).

---

## 🧰 295 herramientas de seguridad

Dos capas: **propias** (en Python) y **externas** estilo Kali — **no se bundlean** (envejecerían):
se invocan del sistema y se mantienen al día solas.

```mermaid
pie showData title Herramientas por área
    "Web / OWASP" : 53
    "Recon / OSINT" : 51
    "Red / LAN / Sniffing" : 37
    "Acceso / Credenciales" : 43
    "Nube / Código" : 35
    "Especializado (forense, RF, reversing…)" : 76
```

Incluye nmap, nuclei, sqlmap, metasploit, aircrack-ng, bettercap, impacket, radare2, volatility3,
frida, trivy, semgrep, trufflehog y muchas más. Manifiesto:
[`tools/mantenimiento/herramientas.py`](tools/mantenimiento/herramientas.py) ·
guía: [`marco/HERRAMIENTAS.md`](marco/HERRAMIENTAS.md).

> 💬 *«¿Qué herramientas web tengo?»* · *«Instalá las que falten.»* — Claude las gestiona por vos.

---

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
│  ├─ agents/          🤖 Orquestador + líderes + 118 agentes
│  └─ skills/          📚 14 habilidades por dominio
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
| 🤖 [Catálogo de agentes](.claude/agents/README.md) | Los 118 agentes por dominio |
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

<sub>Usar solo sobre objetivos autorizados · <code>end of transmission</code></sub>

</div>
