# 🐙 Guía de inicio rápido (para principiantes)

Esta guía te lleva de cero a tu primera auditoría con 0ctopus, **sin dar nada por sabido**.
Si nunca usaste una terminal, tranquilo: acá está todo explicado paso a paso.

> ⚠️ **Importante antes de empezar:** 0ctopus es una herramienta de seguridad. Usala **solo sobre
> sitios, servidores o redes que son tuyos o para los que tenés permiso por escrito**. Analizar algo
> ajeno sin autorización es ilegal. (Más abajo lo explicamos mejor.)

---

## 1. ¿Qué es 0ctopus, en simple?

Es un asistente de auditorías de seguridad. Vos le decís **qué querés revisar** (una web, un
servidor, tu red…) y un equipo de "agentes" de Claude se encarga de analizarlo y darte un
**informe** con lo que encontró y cómo arreglarlo.

Lo vas a usar de dos formas (la primera es la fácil):

1. **Hablándole a Claude** con frases normales. *(Recomendado)*
2. Escribiendo comandos en la terminal. *(Opcional, para quien quiera)*

---

## 2. Requisitos previos (instalá esto una sola vez)

Necesitás dos programas. Para ver si ya los tenés, abrí una terminal y escribí:

```bash
python --version
git --version
```

- Si ves un número de versión (ej. `Python 3.12.0`), ya lo tenés. ✅
- Si dice "command not found" o similar, instalalo:

| Programa | Para qué | Dónde se baja |
|----------|----------|---------------|
| **Python 3.10 o mayor** | Hace funcionar 0ctopus | https://www.python.org/downloads/ (en Windows, marcá *"Add Python to PATH"* durante la instalación) |
| **Git** | Descarga el proyecto | https://git-scm.com/downloads |

> **¿Cómo abro una terminal?**
> - **Windows:** menú Inicio → escribí *PowerShell* → Enter.
> - **macOS:** Spotlight (⌘+Espacio) → escribí *Terminal* → Enter.
> - **Linux:** `Ctrl+Alt+T`.

---

## 3. Descargar e instalar 0ctopus

Copiá y pegá estos comandos en la terminal, uno por uno (Enter después de cada uno):

```bash
git clone https://github.com/underc0delabs/0ctopus.git
cd 0ctopus
```

Ahora corré el instalador según tu sistema:

**Linux / macOS:**
```bash
./scripts/instalar.sh
```

**Windows (PowerShell):**
```powershell
./scripts/instalar.ps1
```

El instalador hace todo solo: prepara el entorno, instala lo que 0ctopus necesita y descarga las
herramientas de seguridad. **Puede tardar varios minutos la primera vez.** Es normal.

> Si en Windows aparece un error de permisos al ejecutar el script, abrí PowerShell y corré una vez:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` y respondé *Sí*.

---

## 4. Ver que todo esté listo

```bash
python 0ctopus.py start
```

Este comando te muestra un **tablero de inicio**: te dice qué está instalado y cuáles son los
próximos pasos. Es tu punto de partida siempre que tengas dudas.

Para ver qué herramientas de seguridad quedaron instaladas:

```bash
python 0ctopus.py herramientas
```

Y para mantener todo actualizado en el futuro (el repo y las herramientas):

```bash
python 0ctopus.py actualizar
```

---

## 5. Tu primera auditoría (la forma fácil: con Claude)

1. Abrí el proyecto en **Claude Code**.
2. Escribile, con tus palabras, qué querés revisar. Por ejemplo:

```
Quiero auditar la seguridad de mi sitio web https://miempresa.com. Tengo autorización.
```

3. Claude (el "orquestador") te va a **hacer algunas preguntas** para entender qué necesitás
   (¿es una web? ¿un servidor? ¿tu red local?) y confirmar que tenés permiso.
4. Respondé esas preguntas en lenguaje normal.
5. Claude coordina a los agentes, ejecuta las pruebas y arma un **informe**.

**Otros ejemplos de lo que podés pedir:**

```
Revisá mi web hecha en WordPress: https://mitienda.com
```
```
Escaneá este servidor y decime qué puertos y servicios tiene abiertos. IP 203.0.113.10 (es mío).
```
```
Chequeá la seguridad de mi red local (la de mi casa/oficina).
```
```
Buscá contraseñas o claves filtradas en el código de este proyecto.
```

No hace falta que sepas términos técnicos: pedilo como se lo explicarías a una persona.

---

## 6. Ver los resultados

Cuando termine, Claude te deja un **informe visual**. Abrilo en tu navegador:

```
output/index.html
```

Ahí vas a ver un panel con todos los reportes, ordenados, con colores según la gravedad
(rojo = grave, amarillo = medio, verde = ok) y recomendaciones para corregir.

---

## 7. Usar 0ctopus por la terminal (opcional)

Si preferís no usar Claude, podés correr herramientas sueltas. Lo más simple es el **menú**:

```bash
python 0ctopus.py
```

Te muestra una lista numerada; escribí el número de lo que querés y Enter. Por ejemplo, la opción de
escaneo de puertos o la de análisis de cabeceras web.

---

## 8. Sobre el permiso (leé esto)

Podés usar 0ctopus sobre:
- **Lo que es tuyo:** tu web, tu servidor, tu red.
- **Lo de un cliente/empresa** que te dio **permiso por escrito** para auditarlo.

**No** lo uses sobre sitios o sistemas de terceros sin autorización. Si tenés dudas, no lo hagas.
0ctopus está pensado para **defender**: encontrar problemas para poder arreglarlos.

Para dejar registro ordenado de una auditoría (quién autorizó, qué alcance, qué se encontró):

```bash
cp -r auditorias/_plantilla auditorias/mi-primer-auditoria
```

Y completá el archivo `auditorias/mi-primer-auditoria/ALCANCE.md`.

---

## 9. Problemas comunes

| Síntoma | Solución |
|---------|----------|
| `python: command not found` | Instalá Python (sección 2) y reabrí la terminal. En Windows a veces es `py` en lugar de `python`. |
| `git: command not found` | Instalá Git (sección 2). |
| El instalador falla al bajar una herramienta | No pasa nada: sigue con las demás. Reintentá luego con `python 0ctopus.py actualizar --externas`. |
| En Windows, "no se puede ejecutar scripts" | Corré `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` una vez. |
| Un escaneo dice que falta una herramienta | Instalala con `python 0ctopus.py actualizar --solo <nombre>` (el nombre lo dice el propio mensaje). |
| `pip`/dependencias con error | Asegurate de tener Python 3.10+ y de haber corrido el instalador. |

---

## 10. Glosario mínimo

- **Auditoría:** revisión de seguridad para encontrar problemas.
- **Agente:** un "especialista" de Claude que sabe hacer una tarea (ej. analizar una web).
- **Orquestador:** el agente jefe que te hace preguntas y reparte el trabajo.
- **Escaneo de puertos:** mirar qué "puertas" (servicios) tiene abiertas un servidor.
- **Vulnerabilidad:** una falla de seguridad que alguien podría aprovechar.
- **Reporte:** el informe con lo encontrado y cómo arreglarlo (`output/index.html`).
- **Alcance / autorización:** qué tenés permitido revisar.

---

## ¿Y ahora?

- ¿Querés entender cómo está armado por dentro? Mirá [`../marco/README.md`](../marco/README.md).
- ¿Lista de comandos? [`tools.md`](tools.md).
- ¿Preguntas frecuentes? [`faq.md`](faq.md).

> Desarrollado por **Underc0de** — *La casa de los informáticos*.
