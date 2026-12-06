# 0ctopus

<p align="center"><img src="docs/assets/0ctopus-logo.png" alt="0ctopus — Underc0de Labs" width="340"></p>

[![GitHub Repo](https://img.shields.io/badge/Repo-0ctopus-blue)](https://github.com/underc0delabs/0ctopus)

**0ctopus** es la navaja suiza de seguridad de **Underc0de**: un **framework de agentes para Claude**
que conduce **auditorías de seguridad autorizadas** de punta a punta, apoyado en una CLI de
herramientas en Python y un arsenal de **295 herramientas** (estilo Kali) siempre al día.

> **0ctopus se maneja 100% por prompts de Claude.** No necesitás escribir comandos de consola: le
> pedís qué querés auditar en lenguaje natural, un **orquestador** te guía con preguntas y coordina
> a un equipo de **118 agentes especializados** que ejecutan las herramientas y arman un **reporte
> con la marca de Underc0de**. Hasta la instalación de herramientas se la pedís a Claude.

> ### 👉 ¿Primera vez? Empezá por la **[Guía de inicio rápido para principiantes](docs/INICIO-RAPIDO.md)**
> Te lleva de cero (instalar Python, descargar el proyecto) hasta tu primera auditoría, paso a paso.

---

## 🧠 ¿Cómo funciona? (en 1 minuto)

- **Vos** le escribís a Claude, en lenguaje natural, qué querés revisar.
- El **orquestador** (`orquestador-auditoria`) te hace preguntas (¿web? ¿servidor? ¿red local?
  ¿nube? …), confirma que el objetivo esté **autorizado**, y **delega** en los agentes correctos.
- Los **agentes** colaboran en equipo, ejecutan las herramientas (propias y externas) y dejan los
  hallazgos y los **reportes HTML** en `output/`.
- `0ctopus.py` es el **motor**: lo ejecutan los agentes por detrás (`python 0ctopus.py ...`). No
  necesitás usarlo a mano, aunque podés (ver [Uso avanzado](#-uso-avanzado-cli-el-motor)).

---

## 🚀 Puesta en marcha

### 1. Traé el proyecto (único paso por consola, una sola vez)

```bash
git clone https://github.com/underc0delabs/0ctopus.git
cd 0ctopus
```

> ¿No tenés Python o Git? Seguí la **[Guía de inicio rápido para principiantes](docs/INICIO-RAPIDO.md)**.

### 2. Abrí el proyecto en Claude Code y pedile que instale

A partir de acá, **todo por prompts**. Para instalar y actualizar las herramientas, pedíselo a Claude:

```
Instalá 0ctopus y todas las herramientas de seguridad.
```
```
¿Qué herramientas tengo instaladas? ¿Falta alguna?
```

Claude ejecuta el instalador y el actualizador por vos (el agente `agente-entorno` se encarga).

---

## 💬 Uso con Claude (100% por prompts)

Le pedís lo que querés auditar, en lenguaje natural. El orquestador se encarga del resto —
**no escribís comandos**.

**Ejemplos de prompts:**

```
Auditá la seguridad de underc0de.org (tengo autorización).
```
```
Quiero revisar una web montada en WordPress: https://cliente.com
```
```
Escaneá este servidor: puertos, servicios, versiones y CVE. IP 203.0.113.10 (autorizado).
```
```
Revisá la seguridad de mi red local.
```
```
Analizá las dependencias y busca secretos en este repositorio.
```

El orquestador va a:
1. **Preguntarte** qué tipo de proyecto es (web, servidor, red local, nube, código, WiFi…),
   el objetivo y si está autorizado.
2. **Derivarte** al equipo correcto (líderes de recon / red / web / infraestructura).
3. Coordinar a los especialistas (que **colaboran** entre sí) y **consolidar** un reporte completo.
4. Dejarte todo en `output/index.html` (dashboard) y en `auditorias/<nombre>/`.

> El equipo web, por ejemplo, cubre el **OWASP Top 10 + 50 vulnerabilidades web conocidas** y los
> CMS/plataformas más usados (WordPress, Joomla, Drupal, Magento, PrestaShop, Shopify, Salesforce).

### Preparar una auditoría trazable (opcional pero recomendado)

También por prompt:

```
Empecemos una auditoría para el cliente X. Creá la carpeta y ayudame a definir el alcance.
```

Claude crea `auditorias/<nombre>/` y te ayuda a completar el `ALCANCE.md`. Así queda **registro versionado**
de alcance, hallazgos y reporte.

---

## 🧰 El arsenal (295 herramientas, estilo Kali)

0ctopus distingue dos capas:

1. **Herramientas propias** (`tools/<categoría>/*.py`): Python, por tipo de testing.
2. **Herramientas externas** (nmap, nuclei, sqlmap, metasploit, hashcat, aircrack-ng, bettercap,
   impacket, radare2, volatility3, frida…): **no se bundlean** en el repo (envejecerían). Se
   **invocan** del sistema y las mantiene al día el **actualizador**.

Las gestionás **por prompt** (Claude ejecuta el actualizador por vos):

```
Actualizá todas las herramientas de seguridad.
Instalá solo nmap y nuclei.
¿Qué herramientas web tengo disponibles?
```

Cubre: recon/OSINT, redes y **red local (LAN)**, web/OWASP, passwords/cracking, wireless,
sniffing/MITM, explotación, post-explotación/Active Directory, reversing, forense/DFIR, mobile,
fuzzing, hardware/RF/IoT, nube/contenedores y análisis de código. Manifiesto en
[`tools/mantenimiento/herramientas.py`](tools/mantenimiento/herramientas.py).

---

## 📊 Reportes con la marca de Underc0de

Cada escaneo genera un **reporte HTML** con el estilo "acid lab" de Underc0de en `output/`:

```
output/
├── index.html       ← Dashboard general (abrir en el navegador)
├── reports.json     ← Manifiesto de reportes
└── reports/         ← Un HTML por reporte
```

El reporte **consolidado** de la auditoría (resumen ejecutivo + hallazgos priorizados por severidad)
lo arma el `agente-reporte`. Abrí **`output/index.html`** para navegar todo.

---

## 🔭 Uso avanzado: CLI (el motor, opcional)

> No lo necesitás: **es exactamente lo que Claude ejecuta por detrás** cuando le hablás. Se
> documenta para quien quiera correr algo puntual a mano.

```bash
python 0ctopus.py                      # menú interactivo
python 0ctopus.py start                # guía de inicio
python 0ctopus.py scan-ports --host ejemplo.org
python 0ctopus.py dns-recon ejemplo.org
```

| Comando | Qué hace |
|---------|----------|
| `start` | Guía de inicio paso a paso |
| `herramientas` / `actualizar` | Estado y actualización del arsenal |
| `scan-ports` · `arp-scan` · `lan-discovery` · `service-banner` · `sniff-packets` | Red / LAN |
| `dns-recon` · `enum-subdomains` · `whois` · `geoip` · `wayback-urls` | Reconocimiento |
| `vuln-check` · `header-analyzer` · `dirb` · `find-admin` | Web |
| `cors-check` · `csp-cookies` · `open-redirect` · `clickjacking` · `subdomain-takeover` | Web |
| `hash-identify` | Cripto |
| `wifi-scan` · `wifi-handshake` · `wifi-crack` | Wireless |
| `report-build` · `rebuild-index` | Reportes |

Lista completa en [`docs/tools.md`](docs/tools.md). Objetivo por defecto en `config.py`.

---

## 📁 Estructura del proyecto

```
0ctopus/
├─ 0ctopus.py          Motor/CLI (lo ejecutan los agentes)
├─ config.py           Objetivo por defecto
├─ tools/              Herramientas propias (reconocimiento/redes/web/wireless/cripto) + mantenimiento
├─ .claude/
│  ├─ agents/          Orquestador + líderes + 118 agentes
│  └─ skills/          14 habilidades por dominio
├─ marco/              Documentación del framework (arquitectura, flujo, autorización, equipo…)
├─ auditorias/         Trazabilidad por auditoría
├─ scripts/            Instaladores
├─ output/             Reportes HTML + dashboard (ignorado por git)
└─ docs/               Documentación de usuario (web, PDF, markdown)
```

---

## 📚 Documentación

- **Framework** (para entender y extender la capa de agentes): [`marco/`](marco/) — empezá por
  [`marco/README.md`](marco/README.md).
- **Usuario** (CLI, reportes, FAQ): [`docs/`](docs/) — portal web en [`docs/index.html`](docs/index.html).
- **Guía para Claude**: [`CLAUDE.md`](CLAUDE.md).
- **Cómo extender**: [`CONTRIBUTING.md`](CONTRIBUTING.md),
  [`marco/AGREGAR-AGENTES.md`](marco/AGREGAR-AGENTES.md),
  [`marco/AGREGAR-HABILIDADES.md`](marco/AGREGAR-HABILIDADES.md).

---

## ⚠️ Autorización y uso responsable

0ctopus es una herramienta de seguridad **ofensiva usada con fines defensivos**. Usala **solo sobre
objetivos autorizados** (infraestructura propia o con permiso explícito por escrito). Las técnicas
intrusivas requieren permiso expreso. Ver [`marco/AUTORIZACION.md`](marco/AUTORIZACION.md) y
[`CLAUDE.md`](CLAUDE.md).

---

## 🤝 Contribuir

Ver [`CONTRIBUTING.md`](CONTRIBUTING.md). En resumen: fork → rama → cambios probados → PR.

## 📄 Licencia

**Licencia comercial / propietaria** — uso bajo **suscripción**. No es software libre.
Ver [LICENSE](LICENSE) y [EULA.md](EULA.md). Consultas: underc0de.org

---

> Desarrollado por **Underc0de** — *La casa de los informáticos*.
