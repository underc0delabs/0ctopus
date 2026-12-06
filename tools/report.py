# Archivo: tools/report.py
# ---------------------------------------------------------------------------
# Motor de reportes HTML de 0ctopus con el estilo visual de Underc0de.
#
# Genera:
#   - output/reports/<tool>-<target>-<ts>.html   (un HTML por reporte)
#   - output/reports.json                         (manifiesto de reportes)
#   - output/index.html                           (dashboard general)
#
# Uso típico desde una herramienta:
#   from tools.report import save, table, keyvalue, listing, text, stat
#   save(
#       tool='scan-ports',
#       title='Escaneo de puertos',
#       target='underc0de.org',
#       stats=[stat('Abiertos', 5, 'ok'), stat('Filtrados', 2, 'warn')],
#       sections=[table('Puertos', ['Puerto','Estado','Servicio'], rows)],
#   )
# ---------------------------------------------------------------------------

import os
import re
import json
import html
import base64
from datetime import datetime

# --- Rutas -----------------------------------------------------------------
OUTPUT_DIR = 'output'
REPORTS_DIR = os.path.join(OUTPUT_DIR, 'reports')
MANIFEST = os.path.join(OUTPUT_DIR, 'reports.json')
INDEX = os.path.join(OUTPUT_DIR, 'index.html')

# --- Marca Underc0de -------------------------------------------------------
# Logo oficial de 0ctopus embebido (data URI) para reportes autónomos.
_LOGO_FILE = os.path.join(os.path.dirname(__file__), 'assets', '0ctopus-logo-sm.png')
_LOGO_FALLBACK = 'https://underc0de.org/assets/img/pulpo-blanco.png'
_logo_cache = None


def _logo_src():
    """Devuelve el logo como data URI (cacheado); si falta, usa la URL remota."""
    global _logo_cache
    if _logo_cache is None:
        try:
            with open(_LOGO_FILE, 'rb') as f:
                b64 = base64.b64encode(f.read()).decode('ascii')
            _logo_cache = f'data:image/png;base64,{b64}'
        except OSError:
            _logo_cache = _LOGO_FALLBACK
    return _logo_cache


LOGO_URL = _logo_src()
BRAND = 'Underc0de'

# Paleta oficial (manual de marca Underc0de "acid lab")
PALETTE = {
    'azul': '#212349',
    'celeste': '#3CB7EA',
    'azul2': '#3DA4DD',
    'azul3': '#4594D1',
    'rosa': '#ff4d6d',
    'verde': '#7dffb0',
    'amarillo': '#F6B40E',
}

# Mapa de estado -> color de acento para badges/tiles
ACCENTS = {
    'ok': PALETTE['verde'],
    'warn': PALETTE['amarillo'],
    'bad': PALETTE['rosa'],
    'info': PALETTE['celeste'],
    'muted': '#7f8bb0',
}


# ===========================================================================
# Helpers para construir secciones (API pública)
# ===========================================================================
def stat(label, value, accent='info'):
    """Una tarjeta de métrica para la fila superior del reporte."""
    return {'label': str(label), 'value': str(value), 'accent': accent}


def table(title, headers, rows, status_col=None):
    """
    Sección de tabla.
      headers:    lista de encabezados
      rows:       lista de filas (cada fila es lista de celdas)
      status_col: índice de columna que colorea la fila (opcional)
    """
    return {'type': 'table', 'title': title, 'headers': list(headers),
            'rows': [list(r) for r in rows], 'status_col': status_col}


def keyvalue(title, data):
    """Sección clave-valor. data: dict o lista de tuplas (clave, valor)."""
    items = list(data.items()) if isinstance(data, dict) else list(data)
    return {'type': 'keyvalue', 'title': title, 'items': items}


def listing(title, items):
    """Sección de lista simple."""
    return {'type': 'list', 'title': title, 'items': list(items)}


def text(title, body):
    """Sección de texto preformateado (bloque tipo terminal)."""
    return {'type': 'text', 'title': title, 'body': str(body)}


# ===========================================================================
# CSS compartido (dashboard + reportes)
# ===========================================================================
def _css():
    return """
:root{
  --marca:#212349; --acento:#2b8fc9; --acento2:#3CB7EA;
  --ok:#1f9d57; --warn:#e08a00; --bad:#d4333f; --info:#2b8fc9; --muted:#64748b;
  --bg:#eef2f7; --surface:#ffffff; --surface2:#f8fafc; --border:#e2e8f0;
  --text:#1f2a44; --text2:#475569;
  --shadow:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.08);
  --radius:12px;
  --f:"Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  --mono:ui-monospace,"JetBrains Mono","Cascadia Mono",Consolas,monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--f);font-size:15px;line-height:1.6;-webkit-font-smoothing:antialiased}
a{color:var(--acento);text-decoration:none}
a:hover{text-decoration:underline}
.mono{font-family:var(--mono)}
.hud{display:none}
.cursor,.key{display:none}

header.top{background:var(--surface);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:30;box-shadow:var(--shadow)}
header.top::before{content:"";display:block;height:4px;background:linear-gradient(90deg,var(--marca),var(--acento2))}
.top-inner{max-width:1120px;margin:0 auto;display:flex;align-items:center;gap:14px;padding:11px 22px}
.logo{width:40px;height:40px;object-fit:contain}
.brand{font-weight:700;font-size:19px;color:var(--marca);line-height:1.1}
.brand b{color:var(--acento)}
.brand .sub{display:block;font-weight:500;font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.spacer{flex:1}
.actions{display:flex;gap:10px;align-items:center}
.pill{font-size:13px;color:var(--text2);border:1px solid var(--border);border-radius:999px;padding:7px 13px;background:var(--surface2)}
.btn-pdf{font-family:var(--f);font-size:13px;font-weight:600;cursor:pointer;border:1px solid var(--acento);background:var(--acento);color:#fff;border-radius:8px;padding:8px 15px}
.btn-pdf:hover{background:#1f7bb0}

.wrap{max-width:1120px;margin:0 auto;padding:26px 22px 50px}
.layout{display:grid;grid-template-columns:230px 1fr;gap:32px;align-items:start}
.toc{position:sticky;top:92px;font-size:13.5px}
.toc .toc-t{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin:0 0 10px;font-weight:600}
.toc a{display:block;color:var(--text2);padding:7px 11px;border-left:2px solid var(--border);border-radius:0 6px 6px 0;margin-bottom:2px}
.toc a:hover{background:var(--surface);text-decoration:none}
.toc a.active{color:var(--marca);font-weight:600;border-left-color:var(--acento);background:var(--surface)}

h1.title{font-size:28px;font-weight:700;color:var(--marca);margin:0 0 8px;letter-spacing:-.01em}
.tipo-badge{display:inline-block;font-size:12px;font-weight:600;color:var(--acento);background:rgba(43,143,201,.1);border:1px solid rgba(43,143,201,.3);border-radius:999px;padding:3px 12px;margin-bottom:12px}
.meta{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 22px;color:var(--text2);font-size:13.5px}
.meta span{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:6px 12px}
.meta b{color:var(--text)}

.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin:0 0 26px}
.tile{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;box-shadow:var(--shadow);border-top:3px solid var(--acc,var(--acento))}
.tile .v{font-size:25px;font-weight:700;color:var(--marca);line-height:1.15;word-break:break-word}
.tile .l{font-size:11.5px;color:var(--muted);margin-top:7px;text-transform:uppercase;letter-spacing:.05em}

.section{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);margin:0 0 20px;overflow:hidden;scroll-margin-top:92px}
.section>h2{font-size:16px;font-weight:600;color:var(--marca);margin:0;padding:15px 20px;border-bottom:1px solid var(--border);background:var(--surface2)}
.section .body{padding:18px 20px}

table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);padding:9px 12px;border-bottom:2px solid var(--border)}
td{padding:10px 12px;border-bottom:1px solid var(--border);color:var(--text);vertical-align:top}
tbody tr:nth-child(even){background:var(--surface2)}
tbody tr:hover{background:#eff6fd}
tr.row-bad td:first-child{box-shadow:inset 3px 0 var(--bad)}
tr.row-warn td:first-child{box-shadow:inset 3px 0 var(--warn)}
tr.row-ok td:first-child{box-shadow:inset 3px 0 var(--ok)}

.badge{display:inline-block;font-size:12px;font-weight:600;padding:2px 10px;border-radius:999px;border:1px solid var(--border);color:var(--text2);background:var(--surface2)}
.badge.ok{color:#0f7a43;background:rgba(31,157,87,.12);border-color:rgba(31,157,87,.3)}
.badge.warn{color:#a35b00;background:rgba(224,138,0,.12);border-color:rgba(224,138,0,.3)}
.badge.bad{color:#b11d28;background:rgba(212,51,63,.12);border-color:rgba(212,51,63,.3)}

[data-tip]{position:relative;cursor:help;border-bottom:1px dotted var(--muted)}
[data-tip]:hover::after{content:attr(data-tip);position:absolute;left:50%;bottom:calc(100% + 9px);transform:translateX(-50%);background:var(--marca);color:#fff;font-size:12px;font-weight:400;line-height:1.4;width:max-content;max-width:240px;padding:8px 11px;border-radius:7px;box-shadow:0 8px 24px rgba(0,0,0,.2);z-index:50}
[data-tip]:hover::before{content:"";position:absolute;left:50%;bottom:calc(100% + 3px);transform:translateX(-50%);border:6px solid transparent;border-top-color:var(--marca);z-index:50}

.kv{display:grid;grid-template-columns:auto 1fr;gap:1px;background:var(--border);border:1px solid var(--border);border-radius:8px;overflow:hidden}
.kv .k{background:var(--surface2);padding:9px 14px;font-weight:600;color:var(--text2);font-size:13.5px}
.kv .v{background:var(--surface);padding:9px 14px;font-size:13.5px}

ul.clean{margin:0;padding:0;list-style:none}
ul.clean li{padding:9px 0 9px 26px;position:relative;border-bottom:1px solid var(--border)}
ul.clean li:last-child{border-bottom:none}
ul.clean li::before{content:"\\25B8";position:absolute;left:4px;color:var(--acento)}

.note{background:var(--surface2);border:1px solid var(--border);border-left:3px solid var(--acento);border-radius:8px;padding:14px 16px;white-space:pre-wrap;color:var(--text);font-size:14.5px;line-height:1.7}
.termwrap{margin:0}.termbar{display:none}.term{margin:0}

.search{width:100%;font-family:var(--f);font-size:14px;padding:11px 14px;border:1px solid var(--border);border-radius:9px;background:var(--surface);color:var(--text);margin:0 0 14px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 18px}
.chip{font-size:13px;color:var(--text2);border:1px solid var(--border);border-radius:999px;padding:6px 13px;cursor:pointer;background:var(--surface)}
.chip.active{background:var(--marca);color:#fff;border-color:var(--marca)}
.btn{display:inline-block;font-size:13px;font-weight:600;color:var(--acento);border:1px solid var(--border);border-radius:7px;padding:6px 12px;background:var(--surface)}
.btn:hover{background:var(--surface2);text-decoration:none}
.empty{text-align:center;color:var(--muted);padding:30px}

footer{text-align:center;color:var(--muted);font-size:12.5px;margin-top:34px;padding:18px 0 0;border-top:1px solid var(--border)}
footer b{color:var(--marca)}

@media(max-width:860px){.layout{grid-template-columns:1fr}.toc{display:none}}
@media print{
  @page{margin:14mm}
  body{background:#fff;font-size:12px}
  header.top{position:static;box-shadow:none}
  .actions,.btn-pdf,.toc,.search,.toolbar,.btn{display:none !important}
  .layout{grid-template-columns:1fr;gap:0}
  .section,.tile{box-shadow:none;break-inside:avoid}
  a{color:var(--text);text-decoration:none}
  tbody tr:hover{background:transparent}
}
"""


def _fonts_link():
    return ('<link rel="preconnect" href="https://fonts.googleapis.com">'
            '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
            '<link href="https://fonts.googleapis.com/css2?'
            'family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">')


def _header(subtitle, back_link=False):
    back = '<a class="pill" href="../index.html">&larr; Dashboard</a>' if back_link else ''
    return (
        '<header class="top"><div class="top-inner">'
        f'<img class="logo" src="{LOGO_URL}" alt="Underc0de" onerror="this.style.display=\'none\'">'
        f'<div class="brand">Underc<b>0</b>de<span class="sub">{html.escape(subtitle)}</span></div>'
        '<div class="spacer"></div>'
        f'<div class="actions">{back}'
        '<button class="btn-pdf" onclick="window.print()">&#x2B07; Exportar PDF</button>'
        '</div></div></header>'
    )


def _footer():
    year = datetime.now().year
    return (f'<footer>Generado por <b>0ctopus</b> &middot; Underc0de Security Toolkit &middot; {year} '
            f'&middot; <a href="https://underc0de.org" target="_blank" rel="noopener">underc0de.org</a></footer>')


def _badge_for(value):
    v = str(value).lower()
    if 'vulnerable' in v:
        return 'bad'
    if any(w in v for w in ('abierto', 'open', 'success', 'presente', 'ok', '200',
                            'encontrado', 'found', 'activo')):
        return 'ok'
    if any(w in v for w in ('filtrado', 'filtered', 'warn', '403', '401', 'redirect', '301', '302')):
        return 'warn'
    if any(w in v for w in ('ausente', 'cerrado', 'closed', 'error', 'fail', '500', '404', 'missing')):
        return 'bad'
    return ''


_TIP = {'ok': 'Correcto / sin problema detectado',
        'warn': 'Requiere atención',
        'bad': 'Problema o vulnerabilidad detectada'}


def _anchor(title):
    a = re.sub(r'[^a-z0-9]+', '-', str(title).lower()).strip('-')
    return a[:40] or 'sec'


def _render_section(s, sid=''):
    t = s['type']
    title = html.escape(s['title'])
    out = [f'<section class="section" id="{sid}"><h2>{title}</h2><div class="body">']

    if t == 'table':
        out.append('<table><thead><tr>')
        for h in s['headers']:
            out.append(f'<th>{html.escape(str(h))}</th>')
        out.append('</tr></thead><tbody>')
        sc = s.get('status_col')
        for row in s['rows']:
            cls = ''
            if sc is not None and sc < len(row):
                b = _badge_for(row[sc])
                cls = {'ok': 'row-ok', 'bad': 'row-bad', 'warn': 'row-warn'}.get(b, '')
            out.append(f'<tr class="{cls}">' if cls else '<tr>')
            for i, cell in enumerate(row):
                val = html.escape(str(cell))
                if sc is not None and i == sc:
                    b = _badge_for(cell)
                    tip = f' data-tip="{_TIP[b]}"' if b in _TIP else ''
                    val = f'<span class="badge {b}"{tip}>{val}</span>'
                out.append(f'<td>{val}</td>')
            out.append('</tr>')
        out.append('</tbody></table>')

    elif t == 'keyvalue':
        out.append('<div class="kv">')
        for k, v in s['items']:
            out.append(f'<div class="k">{html.escape(str(k))}</div>'
                       f'<div class="v">{html.escape(str(v))}</div>')
        out.append('</div>')

    elif t == 'list':
        out.append('<ul class="clean">')
        for it in s['items']:
            out.append(f'<li>{html.escape(str(it))}</li>')
        out.append('</ul>')
        if not s['items']:
            out.append('<div class="empty">Sin resultados</div>')

    elif t == 'text':
        out.append(f'<div class="note">{html.escape(s["body"])}</div>')

    out.append('</div></section>')
    return ''.join(out)


_SCRIPT_REPORT = """
<script>
(function(){
  var links=[].slice.call(document.querySelectorAll('.toc a'));
  if(!links.length)return;
  var secs=links.map(function(a){return document.querySelector(a.getAttribute('href'));});
  function spy(){
    var idx=0;
    for(var j=0;j<secs.length;j++){ if(secs[j]&&secs[j].getBoundingClientRect().top<140) idx=j; }
    links.forEach(function(a,j){ a.classList.toggle('active', j===idx); });
  }
  document.addEventListener('scroll',spy,{passive:true});
  window.addEventListener('resize',spy);spy();
})();
</script>
"""


def _render_report(tool, title, target, stats, sections, dt, tipo=None):
    tiles = ''.join(
        f'<div class="tile" style="--acc:{ACCENTS.get(s.get("accent", "info"), ACCENTS["info"])}">'
        f'<div class="v">{html.escape(str(s["value"]))}</div>'
        f'<div class="l">{html.escape(str(s["label"]))}</div></div>'
        for s in stats
    )
    ids = [f's{i}' for i in range(len(sections))]
    body = ''.join(_render_section(s, ids[i]) for i, s in enumerate(sections))
    toc_links = ''.join(
        f'<a href="#{ids[i]}">{html.escape(s["title"])}</a>' for i, s in enumerate(sections)
    )
    toc = f'<nav class="toc"><div class="toc-t">Contenido</div>{toc_links}</nav>' if sections else '<div></div>'
    tipo_badge = f'<div class="tipo-badge">{html.escape(tipo)}</div>' if tipo else ''
    return f"""<!doctype html>
<html lang="es"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} · {html.escape(target)} · 0ctopus</title>
{_fonts_link()}
<style>{_css()}</style>
</head><body>
{_header('Reporte de seguridad', back_link=True)}
<div class="wrap"><div class="layout">
{toc}
<div class="content">
  {tipo_badge}
  <h1 class="title">{html.escape(title)}</h1>
  <div class="meta">
    <span>Objetivo: <b>{html.escape(target)}</b></span>
    <span>Herramienta: <b>{html.escape(tool)}</b></span>
    <span>Fecha: <b>{html.escape(dt)}</b></span>
  </div>
  <div class="stats">{tiles}</div>
  {body}
  {_footer()}
</div>
</div></div>
{_SCRIPT_REPORT}
</body></html>"""


_SCRIPT_DASH = """
<script>
(function(){
  var q=document.getElementById('q');
  var rows=[].slice.call(document.querySelectorAll('#tbl tbody tr'));
  var tool='*';
  function apply(){
    var term=(q&&q.value||'').toLowerCase();
    rows.forEach(function(r){
      var okT=tool==='*'||r.dataset.tool===tool;
      var okS=!term||(r.dataset.search||'').indexOf(term)>-1;
      r.style.display=(okT&&okS)?'':'none';
    });
  }
  q&&q.addEventListener('input',apply);
  var chips=document.getElementById('chips');
  chips&&chips.addEventListener('click',function(e){
    var c=e.target.closest('.chip'); if(!c)return;
    document.querySelectorAll('.chip').forEach(function(x){x.classList.remove('active');});
    c.classList.add('active'); tool=c.dataset.tool; apply();
  });
})();
</script>
"""


def _render_dashboard(entries):
    total = len(entries)
    tools = sorted({e['tool'] for e in entries})
    last = entries[0]['datetime'] if entries else '—'
    targets = {}
    for e in entries:
        targets[e['target']] = targets.get(e['target'], 0) + 1
    main_target = max(targets, key=targets.get) if targets else '—'

    kpis = [
        ('Reportes totales', total, 'info'),
        ('Herramientas usadas', len(tools), 'ok'),
        ('Objetivo principal', main_target, 'warn'),
        ('Último escaneo', last, 'muted'),
    ]
    tiles = ''.join(
        f'<div class="tile" style="--acc:{ACCENTS[a]}"><div class="v">{html.escape(str(v))}</div>'
        f'<div class="l">{html.escape(l)}</div></div>'
        for l, v, a in kpis
    )
    chips = '<span class="chip active" data-tool="*">Todos</span>' + ''.join(
        f'<span class="chip" data-tool="{html.escape(t)}">{html.escape(t)}</span>' for t in tools
    )
    rows = []
    for e in entries:
        statbits = ' · '.join(f'{html.escape(str(s["label"]))}: {html.escape(str(s["value"]))}'
                              for s in e.get('stats', [])[:3])
        rel = e['file'].replace('\\', '/')
        rel = rel[len(OUTPUT_DIR) + 1:] if rel.startswith(OUTPUT_DIR + '/') else rel
        rows.append(
            f'<tr data-tool="{html.escape(e["tool"])}" '
            f'data-search="{html.escape((e["tool"]+" "+e["target"]+" "+e["title"]).lower())}">'
            f'<td>{html.escape(e["datetime"])}</td>'
            f'<td><span class="badge">{html.escape(e["tool"])}</span></td>'
            f'<td>{html.escape(e["target"])}</td>'
            f'<td style="color:var(--muted)">{statbits}</td>'
            f'<td><a class="btn" href="{html.escape(rel)}">Ver &rarr;</a></td>'
            f'</tr>'
        )
    tbody = ''.join(rows) if rows else \
        '<tr><td colspan="5"><div class="empty">Aún no hay reportes. Ejecutá una herramienta de 0ctopus.</div></td></tr>'

    return f"""<!doctype html>
<html lang="es"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>0ctopus · Panel de Reportes · Underc0de</title>
{_fonts_link()}
<style>{_css()}</style>
</head><body>
{_header('Panel de reportes', back_link=False)}
<div class="wrap">
  <h1 class="title">Panel de Reportes</h1>
  <div class="meta"><span>Dashboard central de 0ctopus — resultados de todas las herramientas.</span></div>
  <div class="stats">{tiles}</div>
  <input id="q" class="search" type="search" placeholder="Buscar por objetivo, herramienta o título...">
  <div class="toolbar" id="chips">{chips}</div>
  <section class="section"><h2>Reportes generados ({total})</h2><div class="body">
    <table id="tbl"><thead><tr>
      <th>Fecha</th><th>Herramienta</th><th>Objetivo</th><th>Resumen</th><th></th>
    </tr></thead><tbody>{tbody}</tbody></table>
  </div></section>
  {_footer()}
</div>
{_SCRIPT_DASH}
</body></html>"""


def _slug(s):
    s = re.sub(r'^https?://', '', str(s))
    s = re.sub(r'[^a-zA-Z0-9._-]+', '_', s).strip('_')
    return s[:60] or 'target'


def _load_manifest():
    try:
        with open(MANIFEST, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except (FileNotFoundError, json.JSONDecodeError, ValueError):
        return []


def save(tool, title, target, sections, stats=None, raw=None, tipo=None):
    """
    Guarda un reporte HTML, actualiza el manifiesto y regenera el dashboard.

    Parámetros:
      tool:     nombre del comando (ej. 'scan-ports')
      title:    título legible del reporte
      target:   objetivo (dominio/IP/URL)
      sections: lista de secciones (usar table()/keyvalue()/listing()/text())
      stats:    lista de métricas (usar stat()); opcional
      raw:      texto plano a adjuntar como bloque terminal; opcional

    Retorna la ruta del HTML generado.
    """
    stats = stats or []
    sections = list(sections)
    if raw:
        sections.append(text('Salida en crudo', raw))

    os.makedirs(REPORTS_DIR, exist_ok=True)
    now = datetime.now()
    ts = now.strftime('%Y%m%d_%H%M%S')
    dt_human = now.strftime('%d/%m/%Y %H:%M:%S')

    filename = f'{tool}-{_slug(target)}-{ts}.html'
    filepath = os.path.join(REPORTS_DIR, filename)

    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(_render_report(tool, title, target, stats, sections, dt_human, tipo))

    # Actualizar manifiesto (mas reciente primero)
    entries = _load_manifest()
    entries.insert(0, {
        'id': ts,
        'tool': tool,
        'title': title,
        'target': target,
        'datetime': dt_human,
        'timestamp': now.isoformat(timespec='seconds'),
        'file': os.path.join(REPORTS_DIR, filename),
        'stats': stats,
    })
    with open(MANIFEST, 'w', encoding='utf-8') as f:
        json.dump(entries, f, ensure_ascii=False, indent=2)

    # Regenerar dashboard
    with open(INDEX, 'w', encoding='utf-8') as f:
        f.write(_render_dashboard(entries))

    return filepath


def rebuild_index():
    """Regenera el dashboard desde el manifiesto (útil tras borrar reportes)."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    entries = _load_manifest()
    with open(INDEX, 'w', encoding='utf-8') as f:
        f.write(_render_dashboard(entries))
    return INDEX


def build_from_json(path):
    """
    Construye un reporte a partir de un archivo JSON. Pensado para que un
    agente (p. ej. el 'agente-reporte') escriba un documento estructurado y
    lo convierta en HTML sin pasar contenido por la línea de comandos.

    Esquema esperado:
      {
        "tool": "engagement",
        "title": "Reporte consolidado ...",
        "target": "underc0de.org",
        "stats": [{"label": "...", "value": "...", "accent": "ok|warn|bad|info|muted"}],
        "sections": [
          {"type": "table", "title": "...", "headers": [...], "rows": [[...]], "status_col": 1},
          {"type": "keyvalue", "title": "...", "items": [["clave", "valor"], ...]},
          {"type": "list", "title": "...", "items": [...]},
          {"type": "text", "title": "...", "body": "..."}
        ]
      }
    """
    with open(path, 'r', encoding='utf-8') as f:
        doc = json.load(f)

    return save(
        tool=doc.get('tool', 'report'),
        title=doc.get('title', 'Reporte'),
        target=doc.get('target', '—'),
        sections=doc.get('sections', []),
        stats=doc.get('stats', []),
        raw=doc.get('raw'),
        tipo=doc.get('tipo'),
    )
