"""Reusable presentation helpers for the PhishGuard Streamlit interface.

Security rule for this module: every string that could contain email content is passed through
html.escape() before it is placed in HTML. Only static markup is written directly.
"""

import html

from analyzer.risk_scorer import CLASS_HIGH_RISK, CLASS_PHISHING, CLASS_SAFE, CLASS_SUSPICIOUS

# ---------- Tones (one colour vocabulary used everywhere) ----------

CLASS_TONE = {CLASS_SAFE: "green", CLASS_SUSPICIOUS: "amber", CLASS_PHISHING: "red",
              CLASS_HIGH_RISK: "crimson"}
CLASS_ICON = {CLASS_SAFE: "✅", CLASS_SUSPICIOUS: "⚠️", CLASS_PHISHING: "🎣", CLASS_HIGH_RISK: "☣️"}
LEVEL_TONE = {"Low": "green", "Moderate": "amber", "High": "orange", "Critical": "red"}
SEVERITY_TONE = {"Low": "green", "Medium": "amber", "High": "orange", "Critical": "red"}
RISK_STATUS_TONE = {"Low": "green", "Suspicious": "amber", "High-Risk": "red"}
AUTH_TONE = {"Pass": "green", "Fail": "red", "Not available": "grey", "Unknown": "amber"}

CSS = """
<style>
:root {
  --pg-bg: #070d1c; --pg-surface: #0e1830; --pg-surface-2: #13203d; --pg-border: #22345a;
  --pg-text: #e8eef9; --pg-muted: #93a4c3; --pg-accent: #3b82f6; --pg-cyan: #22d3ee;
  --pg-red: #ef4444; --pg-crimson: #dc2626; --pg-orange: #f97316; --pg-amber: #f59e0b;
  --pg-green: #22c55e; --pg-grey: #94a3b8;
}
.stApp {
  background: radial-gradient(1200px 600px at 10% -10%, rgba(59,130,246,.14), transparent 60%),
              radial-gradient(900px 500px at 100% 0%, rgba(34,211,238,.08), transparent 55%),
              var(--pg-bg);
  color: var(--pg-text);
}
.block-container { padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1280px; }
[data-testid="stSidebar"] { background: linear-gradient(180deg, #0a1326 0%, #070d1c 100%);
  border-right: 1px solid var(--pg-border); }
h1, h2, h3, h4 { color: var(--pg-text) !important; letter-spacing: .2px; }
h2 { font-size: 1.45rem !important; margin-top: .4rem; }
h3 { font-size: 1.1rem !important; }
p, li, label, .stMarkdown { color: var(--pg-text); }
.stCaptionContainer, [data-testid="stCaptionContainer"] p { color: var(--pg-muted) !important; }
hr { border-color: var(--pg-border) !important; }

/* Brand header */
.pg-brand { display:flex; align-items:center; justify-content:space-between; gap:16px; flex-wrap:wrap;
  padding: 18px 22px; border-radius: 16px; margin-bottom: 18px;
  background: linear-gradient(135deg, #0f1f3d 0%, #0b1530 60%, #0a1a2e 100%);
  border: 1px solid var(--pg-border); box-shadow: 0 10px 30px rgba(0,0,0,.35); }
.pg-brand-left { display:flex; align-items:center; gap:14px; }
.pg-logo { width:52px; height:52px; border-radius:14px; display:flex; align-items:center; justify-content:center;
  font-size:28px; background: linear-gradient(135deg, #2563eb, #22d3ee); box-shadow: 0 6px 20px rgba(34,211,238,.35); }
.pg-brand-title { font-size: 1.55rem; font-weight: 800; letter-spacing: .3px; margin: 0; color: #fff; }
.pg-brand-sub { color: var(--pg-muted); font-size: .92rem; margin-top: 2px; }
.pg-live { font-size: .72rem; font-weight: 700; letter-spacing: 1.2px; padding: 6px 12px; border-radius: 999px;
  color: #86efac; background: rgba(34,197,94,.12); border: 1px solid rgba(34,197,94,.45); }
.pg-live::before { content: "●"; margin-right: 6px; color: var(--pg-green); }

/* Section headers */
.pg-section { margin: 22px 0 10px 0; }
.pg-section-title { font-size: 1.12rem; font-weight: 700; color: var(--pg-text); margin: 0; }
.pg-section-sub { color: var(--pg-muted); font-size: .88rem; margin-top: 2px; }

/* Cards */
.pg-card { background: var(--pg-surface); border: 1px solid var(--pg-border); border-radius: 14px;
  padding: 16px 18px; margin-bottom: 12px; transition: border-color .2s ease, transform .2s ease; }
.pg-card:hover { border-color: #33507f; }
.pg-card-title { font-weight: 700; color: #fff; font-size: .98rem; }
.pg-card-meta { color: var(--pg-muted); font-size: .85rem; }

/* Stat cards */
.pg-stat { background: linear-gradient(180deg, var(--pg-surface-2), var(--pg-surface)); border: 1px solid var(--pg-border);
  border-radius: 14px; padding: 14px 16px; height: 100%; position: relative; overflow: hidden; }
.pg-stat::before { content:""; position:absolute; left:0; top:0; bottom:0; width:3px; background: var(--stat-accent, var(--pg-accent)); }
.pg-stat-label { color: var(--pg-muted); font-size: .78rem; text-transform: uppercase; letter-spacing: 1px; font-weight: 600; }
.pg-stat-value { font-size: 1.9rem; font-weight: 800; color: #fff; line-height: 1.15; margin-top: 4px; }
.pg-stat-hint { color: var(--pg-muted); font-size: .8rem; margin-top: 2px; }

/* Verdict banner */
.pg-verdict { border-radius: 18px; padding: 22px 24px; margin: 8px 0 16px 0; position: relative; overflow: hidden;
  border: 1px solid var(--tone); background: linear-gradient(135deg, color-mix(in srgb, var(--tone) 18%, #0b1426) 0%, #0b1426 70%);
  box-shadow: 0 0 0 1px color-mix(in srgb, var(--tone) 25%, transparent), 0 16px 40px rgba(0,0,0,.35); }
.pg-verdict-kicker { font-size: .72rem; letter-spacing: 1.6px; font-weight: 700; color: var(--pg-muted); text-transform: uppercase; }
.pg-verdict-title { font-size: 2rem; font-weight: 900; color: #fff; margin: 6px 0 4px 0; letter-spacing: .3px; }
.pg-verdict-reason { color: #cdd8ea; font-size: 1rem; max-width: 900px; }
.pg-verdict-score { position:absolute; right: 24px; top: 20px; text-align:right; }
.pg-verdict-score .n { font-size: 2.6rem; font-weight: 900; color: #fff; line-height: 1; }
.pg-verdict-score .d { color: var(--pg-muted); font-size: .85rem; }

/* Risk meter */
.pg-meter { position: relative; margin: 10px 0 34px 0; }
.pg-meter-bar { display:flex; height: 14px; border-radius: 999px; overflow: visible; }
.pg-meter-seg { height: 100%; }
.pg-meter-seg:first-child { border-radius: 999px 0 0 999px; }
.pg-meter-seg:last-child { border-radius: 0 999px 999px 0; }
.pg-meter-marker { position:absolute; top:-7px; width: 26px; height: 26px; margin-left: -13px; border-radius: 50%;
  background: #fff; box-shadow: 0 0 0 4px rgba(255,255,255,.18), 0 4px 14px rgba(0,0,0,.5); }
.pg-meter-labels { display:flex; margin-top: 8px; font-size: .78rem; color: var(--pg-muted); }
.pg-meter-labels div { text-align:center; }
.pg-meter-value { position:absolute; top: -34px; transform: translateX(-50%); font-weight:800; color:#fff; font-size:.9rem; }

/* Chips and badges */
.pg-badge, .pg-chip { display:inline-flex; align-items:center; gap:4px; padding: 3px 10px; border-radius: 999px;
  font-size: .76rem; font-weight: 700; margin: 2px 6px 2px 0; white-space: nowrap; border: 1px solid; }
.pg-green  { background: rgba(34,197,94,.14);  color:#86efac; border-color: rgba(34,197,94,.5); }
.pg-amber  { background: rgba(245,158,11,.14); color:#fcd34d; border-color: rgba(245,158,11,.5); }
.pg-orange { background: rgba(249,115,22,.14); color:#fdba74; border-color: rgba(249,115,22,.5); }
.pg-red    { background: rgba(239,68,68,.14);  color:#fca5a5; border-color: rgba(239,68,68,.55); }
.pg-crimson{ background: rgba(220,38,38,.28);  color:#fff;    border-color: rgba(248,113,113,.8); }
.pg-blue   { background: rgba(59,130,246,.14); color:#93c5fd; border-color: rgba(59,130,246,.5); }
.pg-grey   { background: rgba(148,163,184,.14); color:#cbd5e1; border-color: rgba(148,163,184,.45); }

/* Investigation summary counters */
.pg-counter { border-radius: 14px; padding: 12px 14px; background: var(--pg-surface); border: 1px solid var(--pg-border);
  border-top: 3px solid var(--tone, var(--pg-accent)); }
.pg-counter .k { color: var(--pg-muted); font-size: .76rem; text-transform: uppercase; letter-spacing: .9px; font-weight: 700; }
.pg-counter .v { font-size: 1.5rem; font-weight: 800; color:#fff; }
.pg-counter .s { color: var(--pg-muted); font-size: .78rem; }

/* Body highlight */
.pg-body { background: #091223; border: 1px solid var(--pg-border); border-radius: 12px; padding: 16px;
  line-height: 1.8; font-family: ui-monospace, Consolas, 'Cascadia Mono', monospace; font-size: .9rem; color: #dbe5f5; }
mark.pg-hl { background: rgba(249,115,22,.38); color:#fff; border-radius: 4px; padding: 0 3px;
  box-shadow: inset 0 -2px 0 #f97316; }

/* Link (plain text, never clickable) */
.pg-url { font-family: ui-monospace, Consolas, monospace; background:#091223; border:1px dashed var(--pg-border);
  border-radius: 10px; padding: 10px 12px; color:#cbd5e1; word-break: break-all; user-select: all; }

/* Guided steps */
.pg-steps { display:flex; gap:10px; flex-wrap: wrap; margin: 6px 0 16px 0; }
.pg-step { flex:1; min-width: 180px; padding: 12px 14px; border-radius: 14px; background: var(--pg-surface);
  border: 1px solid var(--pg-border); }
.pg-step-num { width: 26px; height: 26px; border-radius: 50%; display:inline-flex; align-items:center; justify-content:center;
  font-weight: 800; font-size: .85rem; background: #1e293b; color: var(--pg-muted); margin-right: 8px; }
.pg-step.active { border-color: var(--pg-accent); box-shadow: 0 0 0 1px rgba(59,130,246,.35); }
.pg-step.active .pg-step-num { background: var(--pg-accent); color:#fff; }
.pg-step.done .pg-step-num { background: var(--pg-green); color:#052e16; }
.pg-step-title { font-weight: 700; color:#fff; font-size: .92rem; }
.pg-step-sub { color: var(--pg-muted); font-size: .78rem; margin-top: 2px; }

/* Empty states */
.pg-empty { text-align:center; padding: 34px 20px; border-radius: 16px; border: 1px dashed #33507f;
  background: linear-gradient(180deg, rgba(19,32,61,.6), rgba(14,24,48,.6)); }
.pg-empty-icon { font-size: 2.2rem; }
.pg-empty-title { font-size: 1.1rem; font-weight: 700; color:#fff; margin-top: 6px; }
.pg-empty-text { color: var(--pg-muted); max-width: 620px; margin: 6px auto 0 auto; }

/* Edu note */
.pg-note { border-left: 4px solid var(--pg-accent); background: rgba(59,130,246,.08); padding: 10px 14px;
  border-radius: 8px; margin: 8px 0; color: #cfe0ff; font-size: .9rem; }
.pg-note.warn { border-left-color: var(--pg-amber); background: rgba(245,158,11,.08); color:#fde68a; }

/* Streamlit widgets: consistent radius, focus states, tabs, buttons */
[data-testid="stMetric"] { background: var(--pg-surface); border: 1px solid var(--pg-border); border-radius: 14px; padding: 12px 16px; }
[data-testid="stMetricLabel"] p { color: var(--pg-muted) !important; }
[data-testid="stTabs"] button[role="tab"] { font-weight: 600; color: var(--pg-muted); }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { color: #fff; }
[data-testid="stTabs"] [data-baseweb="tab-highlight"] { background: linear-gradient(90deg, #3b82f6, #22d3ee) !important; height: 3px; }
[data-testid="stExpander"] { border: 1px solid var(--pg-border) !important; border-radius: 12px !important;
  background: var(--pg-surface); }
[data-testid="stExpander"] summary { font-weight: 600; }
.stButton > button, .stDownloadButton > button { border-radius: 10px; font-weight: 600; border: 1px solid var(--pg-border);
  transition: transform .15s ease, box-shadow .15s ease, background .15s ease; }
.stButton > button:hover, .stDownloadButton > button:hover { transform: translateY(-1px); }
.stButton > button[kind="primary"] { background: linear-gradient(135deg, #2563eb, #0ea5e9); border: none; color:#fff;
  box-shadow: 0 6px 18px rgba(37,99,235,.35); }
button:focus-visible, input:focus-visible, textarea:focus-visible { outline: 2px solid var(--pg-cyan) !important; outline-offset: 2px; }
[data-baseweb="input"], [data-baseweb="textarea"], [data-baseweb="select"] > div { border-radius: 10px !important; }
[data-testid="stDataFrame"] { border-radius: 12px; overflow: hidden; border: 1px solid var(--pg-border); }
[data-testid="stAlert"] { border-radius: 12px; }
[data-testid="stSidebar"] [data-testid="stRadio"] label { padding: 8px 10px; border-radius: 10px; }
[data-testid="stSidebar"] [data-testid="stRadio"] label:hover { background: rgba(59,130,246,.10); }
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) { background: linear-gradient(90deg, rgba(37,99,235,.35), rgba(14,165,233,.12));
  box-shadow: inset 3px 0 0 #22d3ee; font-weight: 700; color: #fff; }
@media (max-width: 760px) {
  .pg-verdict-score { position: static; text-align:left; margin-top: 10px; }
  .pg-verdict-title { font-size: 1.5rem; }
}
</style>
"""


def esc(value):
    return html.escape("" if value is None else str(value))


def badge(text, tone="blue"):
    return f'<span class="pg-badge pg-{tone}">{esc(text)}</span>'


def chip(text, tone="blue"):
    return f'<span class="pg-chip pg-{tone}">{esc(text)}</span>'


def header_bar():
    return ("<div class='pg-brand'><div class='pg-brand-left'>"
            "<div class='pg-logo'>🛡️</div><div>"
            "<div class='pg-brand-title'>PhishGuard</div>"
            "<div class='pg-brand-sub'>Intelligent Phishing Email Detection &amp; Analysis</div>"
            "</div></div><div class='pg-live'>LOCAL ANALYSIS</div></div>")


def section(title, subtitle=""):
    sub = f"<div class='pg-section-sub'>{esc(subtitle)}</div>" if subtitle else ""
    return f"<div class='pg-section'><div class='pg-section-title'>{esc(title)}</div>{sub}</div>"


def stat_card(label, value, hint="", accent="#3b82f6"):
    return (f"<div class='pg-stat' style='--stat-accent:{accent}'>"
            f"<div class='pg-stat-label'>{esc(label)}</div>"
            f"<div class='pg-stat-value'>{esc(value)}</div>"
            f"<div class='pg-stat-hint'>{esc(hint)}</div></div>")


def counter(label, value, sub="", tone_color="#3b82f6"):
    return (f"<div class='pg-counter' style='--tone:{tone_color}'>"
            f"<div class='k'>{esc(label)}</div><div class='v'>{esc(value)}</div>"
            f"<div class='s'>{esc(sub)}</div></div>")


_TONE_HEX = {"green": "#22c55e", "amber": "#f59e0b", "orange": "#f97316", "red": "#ef4444",
             "crimson": "#dc2626", "blue": "#3b82f6", "grey": "#94a3b8"}


def verdict_banner(classification, score, level, reason):
    tone = CLASS_TONE.get(classification, "blue")
    color = _TONE_HEX[tone]
    icon = CLASS_ICON.get(classification, "")
    return (f"<div class='pg-verdict' style='--tone:{color}'>"
            f"<div class='pg-verdict-kicker'>Verdict</div>"
            f"<div class='pg-verdict-title'>{icon} {esc(classification)}</div>"
            f"<div class='pg-verdict-reason'>{esc(reason)}</div>"
            f"<div class='pg-verdict-score'><div class='n'>{int(score)}</div>"
            f"<div class='d'>risk score · {esc(level)}</div></div></div>")


def risk_meter(score):
    """Horizontal meter with labelled Low / Moderate / High / Critical ranges.
    Segment widths match the score ranges (0-20, 21-40, 41-70, 71-100) so the marker position is exact."""
    score = max(0, min(100, int(score)))
    segments = [("Low", 20, "#22c55e"), ("Moderate", 20, "#f59e0b"),
                ("High", 30, "#f97316"), ("Critical", 30, "#dc2626")]
    bar = "".join(f"<div class='pg-meter-seg' style='width:{w}%;background:{c}'></div>"
                  for _, w, c in segments)
    labels = "".join(f"<div style='width:{w}%'>{name} ({lo}-{hi})</div>"
                     for (name, w, _), (lo, hi) in zip(segments, [(0, 20), (21, 40), (41, 70), (71, 100)]))
    return (f"<div class='pg-meter'>"
            f"<div class='pg-meter-value' style='left:{score}%'>{score}</div>"
            f"<div class='pg-meter-bar'>{bar}</div>"
            f"<div class='pg-meter-marker' style='left:{score}%'></div>"
            f"<div class='pg-meter-labels'>{labels}</div></div>")


def steps(current):
    """Three-step guide. current is 1, 2 or 3; earlier steps are marked done."""
    items = [("Choose input", "Paste, upload or pick an example"),
             ("Review details", "Check what was extracted"),
             ("Run analysis", "Score, explain and save")]
    out = ["<div class='pg-steps'>"]
    for i, (title, sub) in enumerate(items, 1):
        state = "done" if i < current else "active" if i == current else ""
        mark = "✓" if i < current else str(i)
        out.append(f"<div class='pg-step {state}'><span class='pg-step-num'>{mark}</span>"
                   f"<span class='pg-step-title'>{esc(title)}</span>"
                   f"<div class='pg-step-sub'>{esc(sub)}</div></div>")
    out.append("</div>")
    return "".join(out)


def empty_state(icon, title, text):
    return (f"<div class='pg-empty'><div class='pg-empty-icon'>{icon}</div>"
            f"<div class='pg-empty-title'>{esc(title)}</div>"
            f"<div class='pg-empty-text'>{esc(text)}</div></div>")


def note(text, warn=False):
    cls = "pg-note warn" if warn else "pg-note"
    return f"<div class='{cls}'>{esc(text)}</div>"
