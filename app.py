import streamlit as st
import pandas as pd
from datetime import datetime
from rules_engine import evaluate_rules, extract_hostname
from ai_analyzer import enrich_with_ai

st.set_page_config(
    page_title="NetAudit AI | Multi-Vendor Compliance Auditor",
    page_icon="🛡️",
    layout="wide"
)

SAMPLE_CONFIGS = {
    "Cisco IOS": """!
hostname CORE-RTR-01
!
enable password cisco123
!
service password-encryption
ip http server
!
line vty 0 4
 transport input telnet ssh
 login local
!
snmp-server community public RO
!
logging buffered 4096
end""",
    "Juniper Junos": """system {
    host-name EDGE-FW-02;
    services {
        ssh {
            root-login allow;
        }
        telnet;
    }
}""",
    "Palo Alto PAN-OS": """<config>
  <devices><entry><deviceconfig><system>
    <hostname>PA-VM-DC1</hostname>
    <service><http>yes</http><telnet>yes</telnet></service>
  </system></deviceconfig></entry></devices>
</config>"""
}

# --- SIDEBAR ---
with st.sidebar:
    st.header("⚙️ Audit Configuration")
    vendor = st.selectbox("Target Network Vendor", ["Cisco IOS", "Juniper Junos", "Palo Alto PAN-OS"])
    framework = st.selectbox("Compliance Baseline", ["CIS Benchmark v4.0", "NIST SP 800-53", "ISO/IEC 27001"])
    enable_ai = st.toggle("Enable Live AI Context Analysis", value=True, help="Requires GEMINI_API_KEY in .env")
    st.divider()
    st.caption("SIH26155 Working Model • Multi-Vendor Batch & AI Remediation")

# --- MAIN HEADER ---
st.title("🛡️ NetAudit AI: Network Security Compliance Auditor")
st.markdown(f"**Active Profile:** `{vendor}` | **Baseline:** `{framework}`")

tab_batch, tab_paste = st.tabs(["📂 Upload Config File(s) (Batch Mode)", "📝 Paste / Sample Config"])

configs_to_audit = []

with tab_batch:
    uploaded_files = st.file_uploader(
        "Upload one or more device configuration files",
        type=["cfg", "txt", "conf", "xml"],
        accept_multiple_files=True
    )
    if uploaded_files:
        for f in uploaded_files:
            raw_text = f.read().decode("utf-8", errors="ignore")
            dev_name = extract_hostname(raw_text, default_name=f.name)
            configs_to_audit.append((dev_name, raw_text))
        st.success(f"Loaded {len(configs_to_audit)} device configuration(s) ready for audit.")

with tab_paste:
    use_sample = st.checkbox(f"Load Sample Vulnerable {vendor} Config", value=True)
    default_text = SAMPLE_CONFIGS.get(vendor, "") if use_sample else ""
    pasted_text = st.text_area("Raw Configuration", value=default_text, height=220)
    if not uploaded_files and pasted_text.strip():
        dev_name = extract_hostname(pasted_text, default_name="Pasted-Device")
        configs_to_audit.append((dev_name, pasted_text))

# --- RUN AUDIT ---
if st.button("🚀 Run Compliance Audit", type="primary", width="stretch"):
    if not configs_to_audit:
        st.warning("Please upload at least one config file or enter raw configuration text.")
    else:
        all_results = []
        ai_used_any = False
        ai_error_msg = None

        with st.spinner("Auditing device configurations & generating AI remediation..."):
            for dev_name, cfg_text in configs_to_audit:
                df_dev = evaluate_rules(cfg_text, vendor, dev_name)
                if enable_ai:
                    df_dev, ai_active, err = enrich_with_ai(df_dev, cfg_text, vendor, framework)
                    ai_used_any = ai_used_any or ai_active
                    if err:
                        ai_error_msg = err
                all_results.append(df_dev)

        final_df = pd.concat(all_results, ignore_index=True)

        # --- EXECUTIVE METRICS ---
        total = len(final_df)
        failed = len(final_df[final_df["Status"] == "FAIL"])
        passed = total - failed
        score = int((passed / total) * 100) if total > 0 else 0

        if enable_ai:
            if ai_used_any:
                st.success("✨ Live Gemini AI Risk & Context Remediation applied.")
            elif failed == 0:
                st.success("✅ 100% Compliant — No violations found requiring AI remediation.")
            elif ai_error_msg:
                st.warning(f"⚠️ Offline Rule-Engine Fallback active ({ai_error_msg})")
            else:
                st.info("ℹ️ Running in Offline Rule-Engine Mode (add `GEMINI_API_KEY` in `.env` for dynamic LLM remediation).")

        st.divider()
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Fleet Compliance Score", f"{score}%")
        m2.metric("Devices Audited", len(configs_to_audit))
        m3.metric("Passed Controls", passed)
        m4.metric("Violations Found", failed, delta=f"-{failed}" if failed else "0", delta_color="inverse")

        # --- FINDINGS TABLE ---
        st.subheader("📋 Detailed Audit Findings")
        st.dataframe(final_df, width="stretch", hide_index=True)

        # --- REMEDIATION PLAYBOOKS PER DEVICE ---
        failed_df = final_df[final_df["Status"] == "FAIL"]
        if not failed_df.empty:
            st.subheader("🔧 Auto-Generated Remediation Playbooks")
            for dev_name, group in failed_df.groupby("Device"):
                with st.expander(f"Playbook for {dev_name} ({len(group)} violations)", expanded=True):
                    playbook = f"! Remediation Playbook for {dev_name} ({vendor}) - {datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
                    for _, row in group.iterrows():
                        playbook += f"\n! [{row['Rule ID']}] {row['Control']} ({row['Severity']})\n{row['Remediation CLI']}\n"
                    st.code(playbook, language="bash")

        # --- EXPORT ---
        csv_data = final_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="📥 Download Full Audit Report (CSV)",
            data=csv_data,
            file_name=f"netaudit_{vendor.lower().replace(' ', '_')}_{datetime.now().strftime('%Y%m%d')}.csv",
            mime="text/csv"
        )