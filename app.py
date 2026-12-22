"""Chaukas demo: streamlit run app.py"""
import json
import os
from pathlib import Path

import streamlit as st

from chaukas import judge
from chaukas.agent import Agent, Case
from chaukas.attacker import TRICKS, Attacker
from chaukas.playbook import complaint_draft

st.set_page_config(page_title="Chaukas - scam investigator", page_icon="🛡️", layout="centered")
ROOT = Path(__file__).parent
COLOUR = {judge.SCAM: "red", judge.VERIFY: "orange", judge.CLEAR: "green"}
EXAMPLES = {
    "Fake police call": "This is Inspector Sharma from CBI. A parcel in your name has drugs. You are under digital arrest. Stay on the video call, do not tell your family, and transfer Rs 98,000 to the RBI verification account.",
    "QR to 'receive' money": "Sir I am sending you Rs 5000 for the sofa. Scan this QR code and enter your UPI PIN to receive the payment.",
    "Fake bank link": "Dear customer, your SBI YONO account will be blocked today. Update your PAN now: http://sbi-yono-kyc.top/pan",
    "Real bank OTP": "482913 is your OTP for login to SBI YONO. Do not share it with anyone. Bank never calls to ask for it. -SBI",
}


@st.cache_resource
def advisor():
    try:
        key = st.secrets.get("GEMINI_API_KEY") or os.environ.get("GEMINI_API_KEY")
    except Exception:
        key = os.environ.get("GEMINI_API_KEY")
    if not key:
        return None
    from chaukas.llm import gemini
    return gemini(api_key=key)


def show(report):
    v = report.verdict
    st.subheader(f":{COLOUR[v.label]}[{v.label}]")
    st.write(report.explanation)
    st.markdown("**What to do now**\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(report.next_steps, 1)))
    marks = {"proof": "🛑", "strong": "🔴", "weak": "🟠", "info": "ℹ️"}
    if v.reasons:
        st.markdown("**Evidence**")
    for e in v.reasons:
        line = f"{marks[e.level]} {e.finding}"
        if e.source:
            line += f" [Official source]({e.source})"
        st.markdown(line)
        if e.quote and e.tag != "text:model":
            st.code(e.quote, language=None, wrap_lines=True)
    if v.label != judge.CLEAR:
        st.download_button("Download a draft complaint", complaint_draft(report), "complaint_draft.txt")


def investigate(case):
    with st.status("Investigating...", expanded=True) as status:
        def step(s):
            st.write(f"**{s.tool}** · {s.why}")
        report = Agent(advisor(), on_step=step).investigate(case)
        status.update(label=f"Tools run: {len(report.steps)}", state="complete", expanded=False)
    show(report)


st.title("Chaukas चौकस")
st.caption("An AI agent that investigates suspected scams. It checks what a message asks you to do, because how real it looks proves nothing.")
check, fool, results = st.tabs(["Check something", "Try to fool it", "Test results"])

with check:
    pick = st.pills("Examples", list(EXAMPLES), key="example")
    text = st.text_area("Message, email text, call notes or link", EXAMPLES.get(pick, ""), height=140, max_chars=8000)
    file = st.file_uploader("Or a screenshot, QR code, photo or .eml file", type=["png", "jpg", "jpeg", "webp", "eml"])
    st.caption("Links are never opened. Nothing you enter is stored by this app." + (" Text is sent to Gemini for a second look." if advisor() else ""))
    # Always clickable: Streamlit only hears about new text when the box loses focus, so a disabled button looked broken.
    clicked = st.button("Investigate", type="primary")
    if clicked and not (text.strip() or file):
        st.info("Paste a message or add a file first.")
    elif clicked:
        case = Case(text=text)
        if file is not None:
            data = file.getvalue()
            if file.name.lower().endswith(".eml"):
                case.email = data
            else:
                case.media, case.media_type = data, file.type or "image/png"
        investigate(case)

with fool:
    st.write("The attacker agent disguises a known scam again and again until it gets through, or gives up. Watch it try.")
    scam = st.selectbox("Scam to disguise", list(EXAMPLES)[:3])
    tricks = st.multiselect("Tricks it may use", list(TRICKS), list(TRICKS))
    if st.button("Attack", disabled=not tricks):
        def exposed(t):
            v, line = Agent().investigate(Case(text=t)).verdict, judge.settings()["verify_at"]
            return min(v.risk, line - 1e-6) if v.label == judge.CLEAR else max(v.risk, line + 1e-6)
        attacker = Attacker(tricks, tries=30, seed=int.from_bytes(os.urandom(2)))
        out = attacker.attack(EXAMPLES[scam], exposed, judge.settings()["verify_at"])
        st.code(out["message"], language=None, wrap_lines=True)
        if out["got_through"]:
            st.warning("It got through. This is a loophole that retraining should close.")
        else:
            st.success(f"Still caught after 30 tries. Risk {out['risk_before']:.0%} before, {out['risk_after']:.0%} after.")
        st.dataframe([{"Trick": t, "Average drop in risk per use": g} for t, g in attacker.loopholes()], hide_index=True)

with results:
    path = ROOT / "results/evaluation.json"
    if path.exists():
        r = json.loads(path.read_text())
        st.write("Measured on data the models never saw. The README explains every test and its limits.")
        a, b, c = st.columns(3)
        a.metric("2026 scam emails flagged", f"{r['messages']['phishing_pot scam']['flagged']}%")
        b.metric("Honest messages flagged", f"{r['messages']['all honest']['flagged']}%")
        c.metric("Live phishing links flagged", f"{r['links']['phishing_flagged']}%")
        st.dataframe([{"Detector": d, "Tricks": k, "Caught before attack %": x["caught_before_attack"], "Caught after attack %": x["caught_after_attack"]}
                      for d, ks in r["attack"]["results"].items() for k, x in ks.items()], hide_index=True)
