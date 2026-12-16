import streamlit as st
import joblib
import re
import email
import html
from email import policy
from datetime import datetime
import pandas as pd

# Page Configuration
st.set_page_config(
    page_title="AI Phishing Threat Analyzer",
    page_icon="🛡️",
    layout="wide"
)

# =====================================================
# NAVY BLUE + WHITE + ORANGE COLOR THEME
# =====================================================

st.markdown("""
<style>

/* Main Background */
.stApp {
    background-color: #F5F7FA;
    color: #10233F;
}

/* Main Headings */
h1, h2, h3, h4 {
    color: #10233F !important;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background-color: #10233F;
}

[data-testid="stSidebar"] * {
    color: #FFFFFF !important;
}

/* Buttons */
.stButton > button {
    background-color: #F28C28;
    color: #FFFFFF;
    border: 1px solid #F28C28;
    border-radius: 6px;
}

.stButton > button:hover {
    background-color: #D87516;
    color: #FFFFFF;
    border-color: #D87516;
}

/* Primary Analyze Button */
.stButton > button[kind="primary"] {
    background-color: #F28C28;
    color: #FFFFFF;
    border: none;
}

/* Metric Cards */
[data-testid="stMetric"] {
    background-color: #FFFFFF;
    border: 1px solid #DCE3ED;
    border-top: 3px solid #F28C28;
    border-radius: 8px;
    padding: 12px;
}

[data-testid="stMetricLabel"] {
    color: #52647C !important;
}

[data-testid="stMetricValue"] {
    color: #10233F !important;
}

/* Tabs */
.stTabs [data-baseweb="tab"] {
    color: #10233F;
}

.stTabs [aria-selected="true"] {
    color: #F28C28 !important;
    border-bottom-color: #F28C28 !important;
}

/* Input Fields */
.stTextArea textarea,
.stTextInput input {
    background-color: #FFFFFF;
    color: #10233F;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
}

/* File Uploader */
[data-testid="stFileUploader"] {
    background-color: #FFFFFF;
    border: 1px dashed #F28C28;
    border-radius: 8px;
    padding: 8px;
}

/* Expanders */
[data-testid="stExpander"] {
    background-color: #FFFFFF;
    border: 1px solid #DCE3ED;
    border-radius: 8px;
}

/* Dataframes */
[data-testid="stDataFrame"] {
    border: 1px solid #DCE3ED;
    border-radius: 8px;
}

/* Progress Bar */
.stProgress > div > div > div {
    background-color: #F28C28;
}

/* Links and Accents */
a {
    color: #F28C28 !important;
}

/* Dividers */
hr {
    border-color: #DCE3ED;
}

/* Download Button */
.stDownloadButton > button {
    background-color: #10233F;
    color: #FFFFFF;
    border: 1px solid #10233F;
}

.stDownloadButton > button:hover {
    background-color: #F28C28;
    color: #FFFFFF;
    border-color: #F28C28;
}

</style>
""", unsafe_allow_html=True)


# Load the Saved Model and Vectorizer
@st.cache_resource
def load_models():
    model = joblib.load('AI_Models/phishing_model.joblib')
    vectorizer = joblib.load('AI_Models/vectorizer.joblib')
    return model, vectorizer


try:
    model, vectorizer = load_models()
except FileNotFoundError:
    st.error("Model files not found in 'AI_Models/' folder. Please verify the directory.")
    st.stop()


# Initialize Session State for Scan History
if 'scan_history' not in st.session_state:
    st.session_state['scan_history'] = []


# Helper Function 1: Extract URLs & Analyze Risk
def analyze_urls(text):

    url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
    urls = re.findall(url_pattern, text)

    results = []

    shorteners = [
        'bit.ly', 'tinyurl.com', 'goo.gl',
        't.co', 'ow.ly', 'is.gd', 'buff.ly'
    ]

    for u in urls:

        risks = []

        if u.lower().startswith("http://"):
            risks.append("Unencrypted HTTP")

        if re.search(r'https?://\d+\.\d+\.\d+\.\d+', u):
            risks.append("Raw IP Address")

        if any(s in u.lower() for s in shorteners):
            risks.append("URL Shortener")

        if "@" in u:
            risks.append("Obfuscated '@' Redirect")

        status = "High Risk" if risks else "Standard HTTPS"

        details = ", ".join(risks) if risks else "No obvious URL anomalies"

        results.append({
            "URL": u,
            "Status": status,
            "Findings": details
        })

    return results


# Helper Function 2: Detect Social Engineering & Phishing Keywords
def detect_trigger_words(text):

    phishing_triggers = [
        "urgent", "immediately", "verify", "suspended",
        "account", "password", "login", "update",
        "security alert", "unauthorized", "click here",
        "winner", "lottery", "prize", "bank",
        "credit card", "ssn", "confirm", "expire",
        "limited time", "act now", "invoice",
        "wire transfer"
    ]

    text_lower = text.lower()

    found = [
        word for word in phishing_triggers
        if re.search(r'\b' + re.escape(word) + r'\b', text_lower)
    ]

    return found


# Helper Function 3: Parse .eml or .txt files
def parse_uploaded_file(uploaded_file):

    raw_bytes = uploaded_file.read()

    if uploaded_file.name.endswith(".eml"):

        msg = email.message_from_bytes(
            raw_bytes,
            policy=policy.default
        )

        sender = msg.get("From", "Unknown")
        subject = msg.get("Subject", "No Subject")

        body = ""

        if msg.is_multipart():

            for part in msg.walk():

                if part.get_content_type() == "text/plain":
                    body += part.get_content()

        else:
            body = msg.get_content()

        return sender, subject, body

    else:

        return (
            "N/A (Text File)",
            "N/A",
            raw_bytes.decode("utf-8", errors="ignore")
        )


# Helper Function 4: Highlight Suspicious Email Content
def highlight_email(text, triggers):

    highlighted = html.escape(text)

    # Highlight suspicious keywords
    for word in sorted(triggers, key=len, reverse=True):

        pattern = re.compile(
            r'\b' + re.escape(word) + r'\b',
            re.IGNORECASE
        )

        highlighted = pattern.sub(
            lambda m: (
                '<mark style="background-color:#ffb3b3;'
                'color:#8b0000;padding:2px;border-radius:3px;">'
                + m.group(0) +
                '</mark>'
            ),
            highlighted
        )

    # Highlight extracted URLs
    url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'

    highlighted = re.sub(
        url_pattern,
        lambda m: (
            '<span style="background-color:#ffe0a3;'
            'color:#805000;padding:2px;border-radius:3px;">'
            + m.group(0) +
            '</span>'
        ),
        highlighted
    )

    return highlighted


# Header Section
st.title("🛡️ AI Phishing Email & Threat Analyzer")

st.write(
    "Multi-layered Machine Learning & Heuristic Forensics engine "
    "to detect social engineering, malicious URLs, and phishing attacks."
)


# Sidebar: Demo Samples & Info
with st.sidebar:

    st.header("⚡ Quick Test Samples")

    st.write("Load sample emails for instant demonstration:")

    if st.button("Load Phishing Sample 🚨"):

        st.session_state['sample_text'] = (
            "URGENT: Your bank account has been temporarily suspended "
            "due to unauthorized login attempts. "
            "Please verify your password and account details immediately "
            "to avoid permanent closure: "
            "http://192.168.1 or visit http://bit.ly"
        )

    if st.button("Load Safe Sample ✅"):

        st.session_state['sample_text'] = (
            "Hi Team, Just a reminder that our weekly project sync "
            "is scheduled for tomorrow at 10:00 AM. "
            "Please review the attached agenda before the meeting. "
            "Best regards, Sarah."
        )

    st.divider()

    st.caption(
        "Engine: TF-IDF + Supervised ML + Heuristic URL/Keyword Scanner"
    )


# Input Tabs: Paste Text OR Upload File
tab1, tab2 = st.tabs([
    "📝 Paste Email Text",
    "📂 Upload Email File (.eml / .txt)"
])

email_text = ""
sender_info = "Manual Input"
subject_info = "Manual Input"

with tab1:

    default_val = st.session_state.get('sample_text', '')

    email_text = st.text_area(
        "Paste raw email content here:",
        value=default_val,
        height=200
    )


with tab2:

    uploaded_file = st.file_uploader(
        "Upload an .eml or .txt email file",
        type=["eml", "txt"]
    )

    if uploaded_file is not None:

        sender_info, subject_info, email_text = parse_uploaded_file(
            uploaded_file
        )

        st.info(
            f"**From:** {sender_info} | **Subject:** {subject_info}"
        )

        st.text_area(
            "Extracted Email Body:",
            value=email_text,
            height=150,
            disabled=True
        )


# Analyze Button
if st.button("🔍 Run Deep Threat Analysis", type="primary"):

    if email_text.strip():

        # 1. ML Model Prediction
        text_tfidf = vectorizer.transform([email_text])

        prediction = model.predict(text_tfidf)[0]

        proba = model.predict_proba(text_tfidf)[0]

        # Determine Phishing Probability Based on Model Classes
        classes = list(model.classes_)

        phish_idx = (
            classes.index("Phishing Email")
            if "Phishing Email" in classes
            else 0
        )

        phish_score = float(proba[phish_idx])

        # 2. Heuristic Scans
        url_findings = analyze_urls(email_text)

        trigger_words = detect_trigger_words(email_text)

        # 3. Calculate URL Risk
        high_risk_urls = [
            u for u in url_findings
            if u["Status"] == "High Risk"
        ]

        # 4. Threat Score Breakdown (NEW FEATURE)
        ml_risk = phish_score * 100

        url_risk = min(
            len(high_risk_urls) * 25,
            100
        )

        keyword_risk = min(
            len(trigger_words) * 10,
            100
        )

        combined_risk = (
            ml_risk * 0.60 +
            url_risk * 0.25 +
            keyword_risk * 0.15
        )

        combined_risk = round(combined_risk, 1)

        st.divider()

        st.subheader("📊 Threat Assessment Report")

        # Metrics Row
        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "AI Verdict",
            "PHISHING" if prediction == "Phishing Email"
            else "LIKELY LEGITIMATE"
        )

        col2.metric(
            "Phishing Probability",
            f"{phish_score:.1%}"
        )

        col3.metric(
            "Suspicious Links",
            f"{len(high_risk_urls)} / {len(url_findings)}"
        )

        col4.metric(
            "Trigger Keywords",
            len(trigger_words)
        )

        # Threat Level & Actionable Advice
        if (
            phish_score >= 0.70
            or (
                prediction == "Phishing Email"
                and len(high_risk_urls) > 0
            )
        ):

            st.error(
                "🚨 **HIGH THREAT DETECTED:** "
                "This email exhibits strong phishing indicators."
            )

            st.write(
                "**Recommended Action:** Do NOT click any links, "
                "do NOT reply, and report this email to your "
                "security administrator immediately."
            )

            threat_level = "High Risk"

        elif (
            phish_score >= 0.40
            or len(high_risk_urls) > 0
            or len(trigger_words) >= 3
        ):

            st.warning(
                "⚠️ **SUSPICIOUS EMAIL:** "
                "Moderate risk indicators found. Exercise caution."
            )

            st.write(
                "**Recommended Action:** Verify the sender's identity "
                "through an official secondary channel before taking any action."
            )

            threat_level = "Suspicious"

        else:

            st.success(
                "✅ **LOW RISK:** "
                "No significant phishing patterns detected."
            )

            st.write(
                "**Recommended Action:** Email appears likely legitimate, "
                "though standard caution with attachments is always advised."
            )

            threat_level = "Likely Legitimate"


        # NEW FEATURE 1: Threat Score Breakdown
        st.divider()

        st.subheader("📈 Threat Score Breakdown")

        st.caption(
            "A weighted indicator score combining ML predictions "
            "and heuristic findings. This is not a calibrated probability."
        )

        score_col1, score_col2, score_col3 = st.columns(3)

        score_col1.metric(
            "Machine Learning Risk",
            f"{ml_risk:.1f}%"
        )

        score_col2.metric(
            "URL Indicator Risk",
            f"{url_risk:.1f}%"
        )

        score_col3.metric(
            "Keyword Indicator Risk",
            f"{keyword_risk:.1f}%"
        )

        st.write("Combined Threat Indicator Score")

        st.progress(
            int(combined_risk)
        )

        st.caption(
            f"Combined indicator score: {combined_risk:.1f}%"
        )


        # Detailed Forensics Breakdown
        f_col1, f_col2 = st.columns(2)

        with f_col1:

            st.markdown(
                "#### 🧠 Explainable AI: Trigger Keywords"
            )

            if trigger_words:

                st.write(
                    "The following high-risk social engineering terms were detected:"
                )

                st.write(
                    ", ".join([f"`{w}`" for w in trigger_words])
                )

            else:

                st.write(
                    "No common urgency or credential-harvesting keywords detected."
                )


        with f_col2:

            st.markdown(
                "#### 🔗 URL & Link Forensics"
            )

            if url_findings:

                st.dataframe(
                    pd.DataFrame(url_findings),
                    use_container_width=True,
                    hide_index=True
                )

            else:

                st.write(
                    "No embedded URLs or web links found in this email."
                )


        # NEW FEATURE 2: Email Content Forensics
        st.divider()

        st.subheader("🔬 Email Content Forensics")

        st.caption(
            "Highlighted indicators found inside the submitted email."
        )

        highlighted_email = highlight_email(
            email_text,
            trigger_words
        )

        st.markdown(
            f"""
            <div style="
                background-color:#172033;
                color:#ffffff;
                padding:20px;
                border-radius:10px;
                border:1px solid #34445c;
                line-height:1.8;
                white-space:pre-wrap;
                overflow-wrap:anywhere;
            ">
                {highlighted_email}
            </div>
            """,
            unsafe_allow_html=True
        )

        st.caption(
            "🔴 Red = Suspicious keyword | 🟡 Yellow = Extracted URL"
        )


        # Save to Session History
        st.session_state['scan_history'].insert(
            0,
            {
                "Timestamp": datetime.now().strftime("%H:%M:%S"),
                "Snippet": email_text[:50].replace("\n", " ") + "...",
                "Threat Level": threat_level,
                "Phishing Score": f"{phish_score:.1%}",
                "Combined Risk": f"{combined_risk:.1f}%",
                "Suspicious URLs": len(high_risk_urls),
                "Triggers Found": len(trigger_words)
            }
        )

    else:

        st.warning(
            "Please paste email text or upload an email file first."
        )


# Audit Log & CSV Export Section
if st.session_state['scan_history']:

    st.divider()

    st.subheader("🗂️ Live Session Scan History & Audit Log")

    history_df = pd.DataFrame(
        st.session_state['scan_history']
    )

    st.dataframe(
        history_df,
        use_container_width=True,
        hide_index=True
    )

    csv_data = history_df.to_csv(
        index=False
    ).encode('utf-8')

    st.download_button(
        label="📥 Download Security Audit Report (CSV)",
        data=csv_data,
        file_name="phishing_scan_audit_report.csv",
        mime="text/csv"
    )
