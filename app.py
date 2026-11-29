import html
import sqlite3
from datetime import datetime, timedelta
from email.utils import parseaddr

import pandas as pd
import streamlit as st

from analyzer.email_analyzer import analyze_email
from analyzer.risk_scorer import CLASSIFICATIONS
from database import db
from samples.sample_emails import EDUCATIONAL_NOTE, SAMPLE_EMAILS, get_sample, get_sample_bytes
from utils import ui
from utils.email_parser import EmlParseError, paste_to_email, parse_eml
from utils.helpers import (DISCLAIMER, MAX_BODY_CHARS, MAX_EML_BYTES, SEVERITY_ORDER, report_json,
                           report_text)

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

PAGES = {
    "Dashboard": ("📊", "Threat overview from your saved analyses"),
    "Analyze Email": ("🔍", "Paste, upload or try an example in three steps"),
    "Analysis Results": ("🧾", "Full investigation report for one email"),
    "Analysis History": ("🗂️", "Search, sort and manage past analyses"),
    "Security Guide": ("📘", "Learn to spot and respond to phishing"),
}
INPUT_MODES = ["📝 Paste email", "📎 Upload .eml", "🧪 Load example"]
PERIODS = {"All time": None, "Last 24 hours": 1, "Last 7 days": 7, "Last 30 days": 30}
SENDER_CATEGORIES = {"Sender Impersonation", "Sender Analysis"}
HEADER_CATEGORIES = {"Email Authentication"}
CONTENT_CATEGORIES = {"Urgency", "Credential Requests", "Financial Fraud", "Social Engineering",
                      "Suspicious Language"}
URL_CATEGORIES = {"URL Analysis"}
ATTACHMENT_CATEGORIES = {"Attachment Analysis"}


# ---------- Small helpers ----------

def highlight_html(text, spans):
    """Escape the whole body, then wrap only matched phrases in <mark>. Nothing from the email is rendered as HTML."""
    out, pos = [], 0
    for span in sorted(spans, key=lambda s: s["start"]):
        if span["start"] < pos:  # skip overlapping matches
            continue
        out.append(html.escape(text[pos:span["start"]]))
        out.append(f'<mark class="pg-hl" title="{html.escape(span["category"])}">'
                   f'{html.escape(text[span["start"]:span["end"]])}</mark>')
        pos = span["end"]
    out.append(html.escape(text[pos:]))
    return "".join(out).replace("\n", "<br>")


def since_timestamp(period):
    days = PERIODS.get(period)
    if days is None:
        return None
    return (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def short_time(stamp):
    return stamp[:16] if stamp else ""


def one_sentence_reason(result):
    indicators = result["indicators"]
    if not indicators:
        return "No phishing indicators were found by the automated checks. This does not guarantee the email is safe."
    contributing = sorted((i for i in indicators if i.get("contribution", 0) > 0),
                          key=lambda i: (i.get("contribution", 0), -SEVERITY_ORDER.get(i["severity"], 0)),
                          reverse=True)
    if not contributing:
        return f"{indicators[0]['name']} was found, but it adds no new points."
    top = contributing[0]
    others = len(contributing) - 1
    text = f"{top['name']} found in {top['location'].lower()}"
    if others > 0:
        text += f", plus {others} other signal{'s' if others > 1 else ''}"
    return text + "."


def top_reasons(result, n=3):
    contributing = [i for i in result["indicators"] if i.get("contribution", 0) > 0]
    return sorted(contributing, key=lambda i: (i["contribution"], SEVERITY_ORDER.get(i["severity"], 0)),
                  reverse=True)[:n]


def in_categories(result, categories):
    return [i for i in result["indicators"] if i["category"] in categories]


# ---------- Session and navigation ----------

def go_to(page, analysis_id=None):
    """Request navigation. Applied at the top of the next run, before the sidebar radio is created."""
    st.session_state["pending_nav"] = page
    if analysis_id:
        st.session_state["selected_id"] = analysis_id


def start_sample(sample_id):
    st.session_state["sample_id"] = sample_id
    st.session_state["input_mode"] = INPUT_MODES[2]
    st.session_state["pending_nav"] = "Analyze Email"


def new_analysis():
    st.session_state["input_mode"] = INPUT_MODES[0]
    go_to("Analyze Email")


def delete_record(analysis_id):
    db.delete_analysis(analysis_id)
    st.session_state.pop("pending_delete", None)
    st.session_state.pop("hist_selected", None)
    if st.session_state.get("selected_id") == analysis_id:
        st.session_state.pop("selected_id", None)
        st.session_state.pop("current_result", None)
    st.session_state["flash"] = ("success", "Record deleted.")


def clear_all_history():
    db.clear_history()
    for key in ("selected_id", "current_result", "pending_delete", "hist_selected"):
        st.session_state.pop(key, None)
    st.session_state["flash"] = ("success", "All analysis history was cleared.")


def run_analysis(data, store_body):
    with st.status("Analysing email…", expanded=True) as status:
        st.write("✓ Input parsed")
        st.write("Checking sender, authentication, wording, links and attachments…")
        try:
            result = analyze_email(data)
        except Exception as exc:  # never crash the page on unexpected input
            status.update(label="Analysis failed", state="error", expanded=True)
            st.error(f"Something went wrong while analysing this email: {exc}")
            return
        st.write("Scoring and classifying…")
        saved = True
        try:
            db.save_analysis(result, store_body=store_body)
        except sqlite3.Error as exc:
            saved = False
            st.warning(f"The analysis finished but could not be saved to history: {exc}")
        status.update(label="Analysis complete" if saved else "Analysis complete – not saved",
                      state="complete", expanded=False)
    st.session_state["current_result"] = result
    st.session_state["flash"] = ("success" if saved else "warning",
                                 f"Verdict: {result['classification']} · Risk {result['risk_score']}/100")
    go_to("Analysis Results", result["id"])
    st.rerun()


def show_flash():
    flash = st.session_state.pop("flash", None)
    if flash:
        kind, message = flash
        getattr(st, kind)(message)


# ---------- Shared report components ----------

def finding_cards(indicators, empty_title, empty_text):
    if not indicators:
        st.markdown(ui.empty_state("✅", empty_title, empty_text), unsafe_allow_html=True)
        return
    for idx, ind in enumerate(indicators):
        points = ind.get("contribution", 0)
        pts_label = f"+{points} pts" if points else "already counted"
        label = f"{ind['name']}  ·  {ind['severity']}  ·  {pts_label}"
        with st.expander(label, expanded=(idx == 0 and ind["severity"] in ("Critical", "High"))):
            st.markdown(
                ui.chip(ind["severity"], ui.SEVERITY_TONE.get(ind["severity"], "blue"))
                + ui.chip(ind["category"], "blue")
                + ui.chip(f"Found in: {ind['location']}", "grey"),
                unsafe_allow_html=True)
            st.markdown("**Evidence**")
            for item in ind["evidence"]:
                st.text(f"• {item}")
            st.markdown(f"**Why it matters:** {ind['explanation']}")
            st.markdown(f"**Risk contribution:** {ind.get('contribution_note', '')}")


def review_panel(data):
    body_len = len(data.get("body_text") or "")
    links = data.get("links") or []
    atts = data.get("attachments") or []
    sender_line = data.get("sender") or "(not provided)"
    if data.get("display_name"):
        sender_line = f"{data['display_name']} <{data['sender']}>"
    counters = [
        ui.counter("Sender", sender_line, "Address shown as the sender", "#3b82f6"),
        ui.counter("Subject", data.get("subject") or "(none)", "Email subject line", "#22d3ee"),
        ui.counter("Body characters", f"{body_len:,}", "Text available to analyse", "#22c55e"),
        ui.counter("Links found", len(links), "Shown as plain text, never opened", "#f59e0b"),
        ui.counter("Attachments", len(atts), "Inspected by metadata only", "#f97316"),
    ]
    st.markdown("<div class='pg-section-sub' style='margin-bottom:8px'>Review what PhishGuard extracted "
                "before you run the analysis.</div>", unsafe_allow_html=True)
    cols = st.columns(5)
    for col, card in zip(cols, counters):
        col.markdown(card, unsafe_allow_html=True)

    if body_len == 0:
        st.markdown(ui.note("No body text was found. Analysis will rely on the sender and headers only.", warn=True),
                    unsafe_allow_html=True)
    if data.get("source") == "paste" and not atts:
        st.caption("Pasted text cannot contain attachments. Upload a .eml file to inspect attachments.")
    with st.expander("Preview extracted body text"):
        st.text((data.get("body_text") or "(empty)")[:2000])
    if links:
        with st.expander(f"Links found ({len(links)}) – plain text, not opened"):
            for link in links:
                st.code(link["href"], language=None)
    if atts:
        with st.expander(f"Attachments ({len(atts)}) – metadata only"):
            for att in atts:
                st.text(f"• {att['filename']}  ({att['mime_type']}, {att['size']} bytes)")


# ---------- Pages ----------

def page_dashboard():
    st.markdown(ui.section("Dashboard", "Live figures from your local analysis history"), unsafe_allow_html=True)
    if db.dashboard_stats()["total"] == 0:
        st.markdown(ui.empty_state(
            "📭", "No analyses yet",
            "Analyse your first email to see threat statistics, charts and recent activity here. "
            "Nothing is shown until real analyses exist."), unsafe_allow_html=True)
        st.button("🔍 Analyze an email", type="primary", key="dash_cta",
                  on_click=go_to, args=("Analyze Email",))
        return

    f1, f2, _ = st.columns([2, 2, 3])
    period = f1.selectbox("Date range", list(PERIODS), key="dash_period")
    classification_choice = f2.selectbox("Classification", ["All classifications"] + CLASSIFICATIONS,
                                         key="dash_class")
    classification = None if classification_choice.startswith("All") else classification_choice
    since = since_timestamp(period)
    stats = db.dashboard_stats(classification, since)

    if stats["total"] == 0:
        st.markdown(ui.empty_state("🔎", "No analyses match these filters",
                                   "Try a wider date range or another classification."), unsafe_allow_html=True)
        return

    total = stats["total"]
    row1 = st.columns(3)
    row1[0].markdown(ui.stat_card("Emails analysed", total, f"{period.lower()}", "#3b82f6"), unsafe_allow_html=True)
    row1[1].markdown(ui.stat_card("Phishing detected", stats["phishing"],
                                  f"{stats['phishing'] * 100 // total}% of analyses", "#ef4444"), unsafe_allow_html=True)
    row1[2].markdown(ui.stat_card("Suspicious", stats["suspicious"],
                                  f"{stats['suspicious'] * 100 // total}% of analyses", "#f59e0b"), unsafe_allow_html=True)
    row2 = st.columns(3)
    row2[0].markdown(ui.stat_card("Likely safe", stats["safe"],
                                  "No major indicators (not a guarantee)", "#22c55e"), unsafe_allow_html=True)
    row2[1].markdown(ui.stat_card("Critical risk", stats["critical"],
                                  "Scores of 71 or above", "#dc2626"), unsafe_allow_html=True)
    avg = "—" if stats["avg_score"] is None else f"{stats['avg_score']}/100"
    row2[2].markdown(ui.stat_card("Average risk score", avg, "Across the filtered analyses", "#22d3ee"),
                     unsafe_allow_html=True)

    st.write("")
    left, right = st.columns(2)
    with left:
        st.markdown(ui.section("Threat distribution", "How analyses were classified"), unsafe_allow_html=True)
        counts = db.classification_counts(classification, since)
        chart = pd.DataFrame({"Classification": list(counts.keys()), "Count": list(counts.values())})
        st.bar_chart(chart.set_index("Classification"))
        st.caption("Each bar counts analyses per verdict. Likely Safe does not mean guaranteed safe.")
    with right:
        st.markdown(ui.section("Risk distribution", "How severe the scores were"), unsafe_allow_html=True)
        levels = db.risk_level_counts(classification, since)
        st.bar_chart(pd.DataFrame({"Risk level": list(levels.keys()), "Count": list(levels.values())})
                     .set_index("Risk level"))
        st.caption("Low 0–20 · Moderate 21–40 · High 41–70 · Critical 71–100. Scores are capped at 100.")

    left2, right2 = st.columns([3, 2])
    with left2:
        st.markdown(ui.section("Recent analyses", "Open any analysis to see its full report"),
                    unsafe_allow_html=True)
        recent = db.list_analyses(classification=classification, since=since, limit=8)
        head = st.columns([4, 3, 2, 1, 2])
        for col, title in zip(head, ["Subject", "Sender", "Verdict", "Score", ""]):
            col.markdown(f"<span class='pg-stat-label'>{title}</span>", unsafe_allow_html=True)
        for r in recent:
            cols = st.columns([4, 3, 2, 1, 2])
            cols[0].markdown(f"<div class='pg-card-title'>{html.escape(r['subject'] or '(no subject)')}</div>"
                             f"<div class='pg-card-meta'>{short_time(r['analyzed_at'])}</div>",
                             unsafe_allow_html=True)
            cols[1].markdown(f"<span class='pg-card-meta'>{html.escape(r['sender'] or '(none)')}</span>",
                             unsafe_allow_html=True)
            cols[2].markdown(ui.badge(r["classification"], ui.CLASS_TONE.get(r["classification"], "blue")),
                             unsafe_allow_html=True)
            cols[3].markdown(f"**{r['risk_score']}**")
            cols[4].button("View →", key=f"dash_view_{r['id']}", on_click=go_to,
                           args=("Analysis Results", r["id"]))
    with right2:
        st.markdown(ui.section("Top indicators", "In how many analyses each signal appeared"),
                    unsafe_allow_html=True)
        insights = [(label, n) for label, n in db.threat_insights(classification, since) if n > 0]
        if not insights:
            st.caption("No indicators were recorded for these filters.")
        for label, n in insights[:6]:
            st.progress(n / total, text=f"{label} — {n} of {total}")
        st.caption("Counts are per analysis. One email can show several signal types.")


def _validate_paste(sender, body, reply_to):
    """Validation messages sit beside each field. Returns True when the paste form is usable."""
    _, addr = parseaddr(sender or "")
    ok = True
    if sender and "@" not in addr:
        st.error("Enter a valid sender, for example `security@example.com` or `Name <name@example.com>`.")
        ok = False
    if not (sender or "").strip():
        st.caption("Sender address is required.")
        ok = False
    if reply_to and "@" not in parseaddr(reply_to)[1]:
        st.error("Reply-To must be an email address.")
        ok = False
    if not (body or "").strip():
        st.caption("Paste the email body to analyse.")
        ok = False
    elif len(body) > MAX_BODY_CHARS:
        st.error(f"The email body is too long. The limit is {MAX_BODY_CHARS:,} characters.")
        ok = False
    return ok


def page_analyze():
    st.markdown(ui.section("Analyze an email", "Three steps: choose the input, review what was extracted, "
                                               "then run the analysis."), unsafe_allow_html=True)
    mode = st.radio("Input method", INPUT_MODES, key="input_mode", horizontal=True,
                    label_visibility="collapsed")

    data = None
    ready = False
    if mode == INPUT_MODES[0]:
        c1, c2 = st.columns(2)
        sender = c1.text_input("Sender *", key="p_sender", placeholder="Display Name <name@example.com>")
        subject = c2.text_input("Subject", key="p_subject")
        body = st.text_area("Email body *", key="p_body", height=240,
                            placeholder="Paste the full email text here…")
        with st.expander("Optional: recipient and Reply-To"):
            recipient = st.text_input("Recipient", key="p_recipient")
            reply_to = st.text_input("Reply-To address", key="p_reply_to")
        if _validate_paste(sender, body, reply_to):
            data = paste_to_email(sender, recipient, reply_to, subject, body)
    elif mode == INPUT_MODES[1]:
        upload = st.file_uploader("Drop a .eml file here (max 5 MB)", type=["eml"], key="eml_upload")
        if upload is not None:
            raw = upload.getvalue()
            if len(raw) > MAX_EML_BYTES:
                st.error("This file is larger than the 5 MB limit.")
            else:
                try:
                    data = parse_eml(raw)
                    st.caption(f"Parsed {upload.name} ({len(raw) / 1024:.1f} KB).")
                except EmlParseError as exc:
                    st.error(str(exc))
        else:
            st.caption("Upload an exported .eml file. Attachments are inspected by metadata only.")
    else:
        ids = [s["id"] for s in SAMPLE_EMAILS]
        current = st.session_state.get("sample_id", ids[0])
        index = ids.index(current) if current in ids else 0
        sid = st.selectbox("Choose an example", ids, index=index,
                           format_func=lambda k: f"[Test data] {get_sample(k)['title']}", key="sample_pick")
        st.session_state["sample_id"] = sid
        sample = get_sample(sid)
        st.markdown(ui.note(EDUCATIONAL_NOTE, warn=False), unsafe_allow_html=True)
        st.markdown(f"**Learning objective:** {sample['objective']}")
        st.caption(sample["description"])
        data = parse_eml(get_sample_bytes(sid))

    ready = data is not None
    st.markdown(ui.steps(2 if ready else 1), unsafe_allow_html=True)
    if not ready:
        st.caption("Complete the input above to continue to the review step.")
        return

    st.markdown(ui.section("Step 2 · Review extracted details"), unsafe_allow_html=True)
    review_panel(data)

    st.markdown(ui.section("Step 3 · Run analysis"), unsafe_allow_html=True)
    store_body = st.checkbox("Store the email body in history", key="store_body", value=False)
    st.caption("Always saved: subject, sender, date, verdict, score, findings and short evidence snippets. "
               "The full body is saved only when the box above is ticked. It is off by default.")
    if st.button("🚀 Run analysis", type="primary", key="run_btn"):
        run_analysis(data, store_body)


def render_report(result):
    st.markdown(ui.verdict_banner(result["classification"], result["risk_score"], result["risk_level"],
                                  one_sentence_reason(result)), unsafe_allow_html=True)

    sender_f = in_categories(result, SENDER_CATEGORIES)
    header_f = in_categories(result, HEADER_CATEGORIES)
    content_f = in_categories(result, CONTENT_CATEGORIES)
    url_flagged = sum(1 for u in result["urls"] if u["status"] != "Low")
    att_flagged = sum(1 for a in result["attachments"] if a["status"] != "Low")

    def tone_for(n):
        return "#22c55e" if n == 0 else "#f59e0b" if n <= 2 else "#ef4444"

    counters = st.columns(5)
    counters[0].markdown(ui.counter("Sender findings", len(sender_f), "impersonation / domain", tone_for(len(sender_f))),
                         unsafe_allow_html=True)
    counters[1].markdown(ui.counter("Header & auth", len(header_f), "authentication / Return-Path",
                                    tone_for(len(header_f))), unsafe_allow_html=True)
    counters[2].markdown(ui.counter("Content findings", len(content_f), "wording and pressure",
                                    tone_for(len(content_f))), unsafe_allow_html=True)
    counters[3].markdown(ui.counter("Links flagged", url_flagged, f"of {len(result['urls'])} links",
                                    tone_for(url_flagged)), unsafe_allow_html=True)
    counters[4].markdown(ui.counter("Attachments flagged", att_flagged, f"of {len(result['attachments'])} files",
                                    tone_for(att_flagged)), unsafe_allow_html=True)

    st.write("")
    st.markdown(ui.risk_meter(result["risk_score"]), unsafe_allow_html=True)
    reasons = top_reasons(result)
    if reasons:
        st.markdown(ui.section("Top reasons behind this result"), unsafe_allow_html=True)
        cols = st.columns(3)
        for col, ind in zip(cols, reasons):
            col.markdown(
                f"<div class='pg-card'>{ui.chip(ind['severity'], ui.SEVERITY_TONE.get(ind['severity'], 'blue'))}"
                f"<div class='pg-card-title' style='margin-top:6px'>{html.escape(ind['name'])}</div>"
                f"<div class='pg-card-meta'>+{ind['contribution']} points · found in {html.escape(ind['location'].lower())}</div>"
                f"</div>", unsafe_allow_html=True)

    tabs = st.tabs(["Overview", "Sender & Headers", "Content", "URLs", "Attachments", "Actions"])

    with tabs[0]:
        st.markdown(f"<div class='pg-card'><div class='pg-card-title'>Summary</div>"
                    f"<div style='margin-top:6px'>{html.escape(result['summary'])}</div></div>",
                    unsafe_allow_html=True)
        left, right = st.columns([3, 2])
        with left:
            st.markdown(ui.section("Email details"), unsafe_allow_html=True)
            st.dataframe(pd.DataFrame([
                {"Field": "Subject", "Value": result["subject"] or "(none)"},
                {"Field": "Sender", "Value": result["sender"] or "(none)"},
                {"Field": "Recipient", "Value": result["recipient"] or "(not provided)"},
                {"Field": "Reply-To", "Value": result["reply_to"] or "(not provided)"},
                {"Field": "Date header", "Value": result["date"] or "(not available)"},
                {"Field": "Source", "Value": "Uploaded .eml" if result["source"] == "eml" else "Pasted text"},
            ]), hide_index=True)
            st.markdown(ui.section("How the score was built",
                                   "Each unique signal adds points once. Repeats are not counted again."),
                        unsafe_allow_html=True)
            if result["indicators"]:
                st.dataframe(pd.DataFrame([{
                    "Indicator": i["name"], "Severity": i["severity"],
                    "Points counted": i.get("contribution", 0),
                    "Status": "Counted" if i.get("contribution", 0) else "Not counted again",
                } for i in result["indicators"]]), hide_index=True)
            st.caption(f"Raw total {result['raw_score']} points. The displayed score is capped at 100.")
        with right:
            st.markdown(ui.section("Confidence", "How much evidence was available. Not the chance of phishing."),
                        unsafe_allow_html=True)
            conf_tone = {"High": "green", "Medium": "amber", "Low": "grey"}.get(result["confidence"], "blue")
            st.markdown(ui.chip(f"{result['confidence']} confidence", conf_tone), unsafe_allow_html=True)
            for reason in result["confidence_reasons"]:
                st.markdown(f"- {reason}")
            st.markdown(ui.section("Limits of this analysis"), unsafe_allow_html=True)
            st.markdown(ui.note("Automated analysis cannot guarantee that an email is safe. Links were not opened, "
                                "attachments were not executed, and no threat-intelligence lookup was made.",
                                warn=True), unsafe_allow_html=True)
            for note_text in result["notes"]:
                st.info(note_text)

    with tabs[1]:
        info = result["sender_info"]
        left, right = st.columns([3, 2])
        with left:
            st.markdown(ui.section("Sender investigation"), unsafe_allow_html=True)
            st.dataframe(pd.DataFrame([
                {"Field": "Sender", "Value": info["sender"]},
                {"Field": "Display name", "Value": info["display_name"]},
                {"Field": "Domain", "Value": info["domain"]},
                {"Field": "Registered domain", "Value": info["registered_domain"]},
                {"Field": "Reply-To", "Value": info["reply_to"]},
                {"Field": "Return-Path", "Value": result["header_info"]["return_path"]},
            ]), hide_index=True)
            finding_cards(sender_f, "No sender impersonation or domain warnings",
                          "The sender name, address and domain look consistent with each other.")
        with right:
            st.markdown(ui.section("Email authentication", "SPF, DKIM and DMARC"), unsafe_allow_html=True)
            for mech in ("spf", "dkim", "dmarc"):
                status = result["auth"].get(mech, "Not available")
                caption = ("Not available: cannot be verified from the provided email. This is not a failure."
                           if status == "Not available" else
                           "The receiving server reported this result." if status != "Unknown" else
                           "The server reported an inconclusive result.")
                st.markdown(f"<div class='pg-card'><div class='pg-card-title'>{mech.upper()}</div>"
                            f"<div style='margin:6px 0'>{ui.chip(status, ui.AUTH_TONE.get(status, 'blue'))}</div>"
                            f"<div class='pg-card-meta'>{html.escape(caption)}</div></div>",
                            unsafe_allow_html=True)
            st.caption("A Pass does not prove the email is safe.")
        st.markdown(ui.section("Header findings"), unsafe_allow_html=True)
        finding_cards(header_f, "No header inconsistencies found",
                      "Return-Path and authentication checks did not raise concerns, or the data was unavailable.")
        if result["headers"]:
            with st.expander(f"All headers ({len(result['headers'])})"):
                st.dataframe(pd.DataFrame(result["headers"], columns=["Header", "Value"]), hide_index=True)

    with tabs[2]:
        body = result.get("body_text")
        st.markdown(ui.section("Highlighted body", "Orange highlights are phrases that matched a risk category."),
                    unsafe_allow_html=True)
        if body:
            st.markdown(f"<div class='pg-body'>{highlight_html(body, result['highlights'])}</div>",
                        unsafe_allow_html=True)
        else:
            st.markdown(ui.note("The body was not stored in history (the option was off). Highlighting is available "
                                "for analyses run in this session.", warn=True), unsafe_allow_html=True)
        st.markdown(ui.section("Content findings"), unsafe_allow_html=True)
        finding_cards(content_f, "No suspicious wording detected",
                      "No urgency, credential, payment or secrecy phrases matched. This does not guarantee safety.")
        if result["matched_phrases"]:
            with st.expander(f"Matched phrases ({len(result['matched_phrases'])})"):
                st.dataframe(pd.DataFrame(result["matched_phrases"]).rename(
                    columns={"category": "Category", "phrase": "Phrase", "location": "Location"}),
                    hide_index=True)

    with tabs[3]:
        if not result["urls"]:
            st.markdown(ui.empty_state("🔗", "No links found", "This email contains no links to inspect."),
                        unsafe_allow_html=True)
        for idx, u in enumerate(result["urls"], 1):
            with st.container(border=True):
                st.markdown(f"{ui.chip(u['status'], ui.RISK_STATUS_TONE.get(u['status'], 'blue'))}"
                            f"<span class='pg-card-meta'>Link {idx} · domain "
                            f"<b>{html.escape(u['domain'])}</b></span>", unsafe_allow_html=True)
                st.code(u["url"], language=None)  # plain text: not clickable, never opened
                if u["display_text"]:
                    st.caption(f"Link text shown to the reader: {u['display_text']}")
                if u["flags"]:
                    for f in u["flags"]:
                        st.text(f"• {f['detail']}")
                st.caption(u["explanation"])
        if result["urls"]:
            st.caption("Links are displayed as plain text. PhishGuard never visits them and does not check "
                       "threat-intelligence databases.")
        st.markdown(ui.section("URL findings"), unsafe_allow_html=True)
        finding_cards(in_categories(result, URL_CATEGORIES), "No suspicious link structure",
                      "The links did not show structural red flags. This does not confirm they are safe.")

    with tabs[4]:
        if not result["attachments"]:
            st.markdown(ui.empty_state("📎", "No attachments",
                                       "No attachments were found. Pasted text cannot include attachments."),
                        unsafe_allow_html=True)
        for att in result["attachments"]:
            with st.container(border=True):
                st.markdown(f"{ui.chip(att['status'], ui.RISK_STATUS_TONE.get(att['status'], 'blue'))}"
                            f"<span class='pg-card-title'>{html.escape(att['filename'])}</span>",
                            unsafe_allow_html=True)
                st.caption(f"Extension {att['extension']} · MIME {att['mime_type']} · "
                           f"{att['size'] if att['size'] is not None else '?'} bytes")
                for reason in att["reasons"]:
                    st.text(f"• {reason}")
        st.markdown(ui.section("Attachment findings"), unsafe_allow_html=True)
        finding_cards(in_categories(result, ATTACHMENT_CATEGORIES), "No risky attachment patterns",
                      "Attachment metadata did not match known risky types.")
        st.caption("Attachments were inspected by metadata only. They were not opened, executed or malware-scanned.")

    with tabs[5]:
        st.markdown(ui.section("What to do next", "Specific to what was found in this email"),
                    unsafe_allow_html=True)
        for rec in result["recommendations"]:
            st.markdown(f"<div class='pg-card'>✔️ &nbsp;{html.escape(rec)}</div>", unsafe_allow_html=True)

    st.divider()
    st.markdown(ui.section("Next steps"), unsafe_allow_html=True)
    a, b, c, d = st.columns(4)
    a.download_button("⬇️ JSON report", data=report_json(result),
                      file_name=f"phishguard_{result['id']}.json", mime="application/json",
                      key=f"dl_json_{result['id']}", use_container_width=True)
    b.download_button("⬇️ Text report", data=report_text(result),
                      file_name=f"phishguard_{result['id']}.txt", mime="text/plain",
                      key=f"dl_txt_{result['id']}", use_container_width=True)
    c.button("🔍 Analyze another email", key="again", on_click=go_to, args=("Analyze Email",),
             use_container_width=True)
    d.button("🏠 Back to dashboard", key="back_dash", on_click=go_to, args=("Dashboard",),
             use_container_width=True)
    st.caption(DISCLAIMER)


def page_results():
    st.markdown(ui.section("Analysis results", "A guided investigation report for one email"),
                unsafe_allow_html=True)
    history = db.list_analyses()
    current = st.session_state.get("current_result")
    options, labels = [], {}
    for row in history:
        options.append(row["id"])
        labels[row["id"]] = f"{short_time(row['analyzed_at'])}  ·  {row['subject'] or '(no subject)'}  ·  {row['classification']}"
    if current and current["id"] not in labels:
        options.insert(0, current["id"])
        labels[current["id"]] = f"{short_time(current['analyzed_at'])}  ·  {current['subject'] or '(no subject)'}  ·  (not saved)"
    if not options:
        st.markdown(ui.empty_state("🧾", "No report yet",
                                   "Run an analysis and the full report will open here automatically."),
                    unsafe_allow_html=True)
        st.button("🔍 Analyze an email", type="primary", key="res_cta", on_click=go_to,
                  args=("Analyze Email",))
        return

    selected = st.session_state.get("selected_id")
    index = options.index(selected) if selected in options else 0
    chosen = st.selectbox("Report", options, index=index, format_func=lambda k: labels.get(k, k))
    st.session_state["selected_id"] = chosen

    result = current if current and current["id"] == chosen else db.get_analysis(chosen)
    if result is None:
        st.error("This analysis could not be found. It may have been deleted.")
        return
    render_report(result)


def page_history():
    st.markdown(ui.section("Analysis history", "Select a record to view or delete it"), unsafe_allow_html=True)
    c1, c2, c3 = st.columns([3, 2, 2])
    search = c1.text_input("Search", key="hist_search", placeholder="Sender or subject")
    class_filter = c2.selectbox("Classification", ["All"] + CLASSIFICATIONS, key="hist_class")
    order = c3.selectbox("Sort by", list(db.SORT_ORDERS), key="hist_sort")

    rows = db.list_analyses(search=search.strip(),
                            classification=None if class_filter == "All" else class_filter, order=order)
    if not rows:
        if db.dashboard_stats()["total"] == 0:
            st.markdown(ui.empty_state("🗂️", "History is empty",
                                       "Analyses you run are saved here so you can revisit them."),
                        unsafe_allow_html=True)
            st.button("🔍 Analyze an email", type="primary", key="hist_cta", on_click=go_to,
                      args=("Analyze Email",))
        else:
            st.markdown(ui.empty_state("🔎", "No matching records", "Change the search or filter."),
                        unsafe_allow_html=True)
        return

    st.caption(f"{len(rows)} record{'s' if len(rows) != 1 else ''} · {order.lower()}")
    selected = st.session_state.get("hist_selected")
    shown = rows[:100]
    for r in shown:
        is_sel = r["id"] == selected
        with st.container(border=True):
            cols = st.columns([5, 2, 2, 2])
            cols[0].markdown(f"<div class='pg-card-title'>{html.escape(r['subject'] or '(no subject)')}</div>"
                             f"<div class='pg-card-meta'>{html.escape(r['sender'] or '(none)')} · "
                             f"{short_time(r['analyzed_at'])}</div>", unsafe_allow_html=True)
            cols[1].markdown(ui.badge(r["classification"], ui.CLASS_TONE.get(r["classification"], "blue")),
                             unsafe_allow_html=True)
            cols[2].markdown(f"**{r['risk_score']}/100** {ui.chip(r['risk_level'], ui.LEVEL_TONE.get(r['risk_level'], 'blue'))}",
                             unsafe_allow_html=True)
            if is_sel:
                cols[3].markdown(ui.chip("Selected", "blue"), unsafe_allow_html=True)
            else:
                cols[3].button("Select", key=f"sel_{r['id']}", on_click=lambda i=r["id"]: st.session_state.update(
                    hist_selected=i, pending_delete=None))
    if len(rows) > len(shown):
        st.caption(f"Showing the first {len(shown)} records. Narrow the search to see more.")

    selected = st.session_state.get("hist_selected")
    if selected and any(r["id"] == selected for r in rows):
        record = next(r for r in rows if r["id"] == selected)
        st.markdown(ui.section("Selected record"), unsafe_allow_html=True)
        d1, d2 = st.columns([3, 2])
        with d1:
            st.markdown(f"<div class='pg-card'><div class='pg-card-title'>{html.escape(record['subject'] or '(no subject)')}</div>"
                        f"<div class='pg-card-meta'>From {html.escape(record['sender'] or '(none)')} · "
                        f"{html.escape(record['analyzed_at'])}</div>"
                        f"<div style='margin-top:10px'>{ui.badge(record['classification'], ui.CLASS_TONE.get(record['classification'], 'blue'))}"
                        f"{ui.chip('Risk ' + str(record['risk_score']) + '/100', ui.LEVEL_TONE.get(record['risk_level'], 'blue'))}"
                        f"</div><div style='margin-top:10px'>{html.escape(record['summary'] or '')}</div></div>",
                        unsafe_allow_html=True)
        with d2:
            stored = db.get_analysis(selected)
            body_saved = bool(stored and stored.get("body_text"))
            st.markdown(f"<div class='pg-card'><div class='pg-card-meta'>Email body saved</div>"
                        f"<div>{ui.chip('Yes' if body_saved else 'No', 'blue' if body_saved else 'grey')}</div>"
                        f"<div class='pg-card-meta' style='margin-top:8px'>Confidence: {html.escape(record['confidence'] or '–')}"
                        f"</div></div>", unsafe_allow_html=True)
            v1, v2 = st.columns(2)
            v1.button("📄 View analysis", type="primary", key="hist_view", on_click=go_to,
                      args=("Analysis Results", selected), use_container_width=True)
            v2.button("🗑️ Delete", key="hist_delete_req", use_container_width=True,
                      on_click=lambda: st.session_state.update(pending_delete=selected))
        if st.session_state.get("pending_delete") == selected:
            st.warning("Delete this record permanently? This cannot be undone.")
            y, n = st.columns(2)
            y.button("Yes, delete it", type="primary", key="hist_delete_yes",
                     on_click=delete_record, args=(selected,))
            n.button("Cancel", key="hist_delete_no",
                     on_click=lambda: st.session_state.update(pending_delete=None))

    with st.expander("Clear all analysis history"):
        st.caption(f"This permanently removes all {db.dashboard_stats()['total']} saved analyses.")
        confirm = st.checkbox("I understand this permanently deletes every stored analysis.", key="clear_confirm")
        st.button("Clear all history", disabled=not confirm, key="clear_all", on_click=clear_all_history)


def page_guide():
    st.markdown(ui.section("Security guide", "Each topic shows what to look for, what to do, and a safe example "
                                             "you can try in the analyzer."), unsafe_allow_html=True)

    def topic(icon, title, look, do, example_text, sample_id=None):
        with st.container(border=True):
            st.markdown(f"<div class='pg-card-title' style='font-size:1.05rem'>{icon} {html.escape(title)}</div>",
                        unsafe_allow_html=True)
            left, right = st.columns(2)
            with left:
                st.markdown("**What to look for**")
                for item in look:
                    st.markdown(f"- {item}")
            with right:
                st.markdown("**What to do**")
                for item in do:
                    st.markdown(f"- {item}")
            st.markdown(ui.note(f"Example: {example_text}"), unsafe_allow_html=True)
            if sample_id:
                st.button("🧪 Try this example in the analyzer", key=f"try_{sample_id}",
                          on_click=start_sample, args=(sample_id,))

    topic("🎭", "Sender mismatch and brand impersonation",
          ["The display name names a bank or brand but the address is a different domain.",
           "The domain looks almost right, with a digit or extra word (`hdfc-account-verify.net`).",
           "Reply-To points to a different address than the sender."],
          ["Check the full sender address, not just the name.",
           "Reply to nobody; call the organisation on a number you already trust."],
          "a bank alert from `hdfc-account-verify.net` with Reply-To on a free mailbox.",
          sample_id="fake_bank_suspension")
    topic("🔗", "Suspicious links",
          ["Link text shows one address but the link goes elsewhere.",
           "A raw IP address, a shortened link, or a brand name in an unrelated domain.",
           "Long encoded strings or several subdomains in front of a domain you don't recognise."],
          ["Do not click. Hover (computer) or long-press (phone) to inspect the real address.",
           "Type the official website yourself instead."],
          "`http://dhl-parcel-fee.top/pay?ref=%4B%39…` asks for a small fee for a parcel.",
          sample_id="delivery_scam")
    topic("📎", "Risky attachments",
          ["Double extensions such as `invoice.pdf.exe`.",
           "Scripts (`.js`, `.vbs`, `.ps1`), macro-enabled Office files (`.docm`, `.xlsm`) or archives.",
           "A lure to 'enable content' or 'open as soon as possible'."],
          ["Do not open, run or enable macros.",
           "Report it to your security team and delete it after they confirm."],
          "`Payroll_Nov_2026.pdf.exe` disguised as a PDF.",
          sample_id="suspicious_attachment")
    topic("🔐", "Credential requests",
          ["Requests to verify your password, confirm your login or enter an OTP.",
           "Fear of account suspension that pushes you to act within hours."],
          ["Never enter passwords or OTPs after following an email link.",
           "Go to the service directly and check the account there."],
          "a 'Microsoft account verification' with failed SPF and DMARC checks.",
          sample_id="fake_microsoft")
    topic("💸", "Payment and bank-detail pressure",
          ["Overdue invoices, changed bank details or 'transfer funds today' requests.",
           "Requests to pay a fee to receive a job, prize or parcel."],
          ["Confirm every payment or bank change by phone using a number you already hold.",
           "Escalate to finance before any transfer."],
          "a supplier invoice asking for a new bank account.",
          sample_id="invoice_scam")
    topic("🕵️", "Executive impersonation (business email compromise)",
          ["An executive title on a personal mailbox.",
           "Secrecy, urgency and requests for gift cards or wire transfers."],
          ["Verify any unusual request through a separate, trusted channel.",
           "Follow your company's payment approval process, even for 'the CEO'."],
          "a 'CEO' asking for gift cards from a Gmail address.",
          sample_id="ceo_impersonation")

    st.markdown(ui.section("Good habits after any suspicious email"), unsafe_allow_html=True)
    a, b = st.columns(2)
    with a:
        with st.container(border=True):
            st.markdown("**If you received a phishing email**")
            st.markdown("1. Do not reply, click or open attachments.\n2. Report it to IT or security with the original message.\n"
                        "3. Delete it once your security team no longer needs it.")
    with b:
        with st.container(border=True):
            st.markdown("**If you clicked a suspicious link or entered details**")
            st.markdown("1. Close the page and do not enter anything else.\n2. Change the password from the official site.\n"
                        "3. Turn on multi-factor authentication and review recent sign-ins.\n4. Tell IT or security immediately. "
                        "If money moved, call your bank now.")
    st.caption(DISCLAIMER)


# ---------- App shell ----------

db.init_db()
st.markdown(ui.CSS, unsafe_allow_html=True)
if "pending_nav" in st.session_state:
    st.session_state["nav"] = st.session_state.pop("pending_nav")

with st.sidebar:
    st.markdown("<div class='pg-brand-title' style='font-size:1.2rem'>🛡️ PhishGuard</div>",
                unsafe_allow_html=True)
    st.caption("Local phishing analysis workbench")
    st.button("➕ New analysis", type="primary", key="sb_new", use_container_width=True,
              on_click=new_analysis)
    page = st.radio("Navigation", list(PAGES), key="nav", label_visibility="collapsed",
                    format_func=lambda p: f"{PAGES[p][0]}  {p}")
    st.caption(PAGES[page][1])
    st.divider()
    total = db.dashboard_stats()["total"]
    st.markdown(ui.chip(f"{total} saved analyses", "blue"), unsafe_allow_html=True)
    st.caption("Analysis runs entirely on this computer. Links are never opened.")

st.markdown(ui.header_bar(), unsafe_allow_html=True)
show_flash()

PAGE_FUNCS = {
    "Dashboard": page_dashboard,
    "Analyze Email": page_analyze,
    "Analysis Results": page_results,
    "Analysis History": page_history,
    "Security Guide": page_guide,
}
PAGE_FUNCS[page]()
