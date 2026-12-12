import pandas as pd
import plotly.express as px
import streamlit as st

from database import (
    get_event_records,
    get_detection_results,
    get_statistics,
    insert_event,
    insert_alert,
    insert_detection_result,
    load_demo_data
)

st.set_page_config(
    page_title="Sentinel | Ransomware Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"] { font-family: Inter, sans-serif; }
.stApp { background: linear-gradient(135deg,#080D1A 0%,#10182B 100%); color:#F1F5F9; }
[data-testid="stSidebar"] { background:#0B1220; border-right:1px solid #202B40; }
.main-title {font-size:34px;font-weight:800;color:#F8FAFC;margin-bottom:3px;}
.subtitle {color:#94A3B8;font-size:14px;margin-bottom:24px;}
.metric-card {background:linear-gradient(145deg,#17243A,#111B2E);border:1px solid #273750;border-radius:18px;padding:19px;min-height:120px;}
.metric-label {color:#94A3B8;font-size:12px;font-weight:700;}
.metric-value {color:#F8FAFC;font-size:30px;font-weight:800;margin-top:9px;}
.panel {background:#111B2E;border:1px solid #273750;border-radius:16px;padding:16px;}
.stButton>button {background:linear-gradient(90deg,#2563EB,#7C3AED);color:white;border:0;border-radius:10px;font-weight:700;min-height:40px;}
div[data-testid="stForm"] {background:#111B2E;border:1px solid #273750;border-radius:16px;padding:18px;}
hr {border-color:#273750;}
</style>
""", unsafe_allow_html=True)


def metric_card(icon, label, value):
    st.markdown(f"""
    <div class="metric-card">
      <div style="font-size:21px">{icon}</div>
      <div class="metric-label">{label}</div>
      <div class="metric-value">{value:,}</div>
    </div>
    """, unsafe_allow_html=True)


def styled_chart(fig):
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter", color="#CBD5E1"),
        margin=dict(l=10, r=10, t=35, b=10)
    )
    return fig


def event_frame(source=None):
    return pd.DataFrame(get_event_records(source=source))


def alert_frame(source=None):
    return pd.DataFrame(get_detection_results(source=source))


st.sidebar.markdown("""
<div style="padding:12px 0 20px">
  <div style="font-size:30px">🛡️</div>
  <div style="font-size:22px;font-weight:800;color:white">SENTINEL</div>
  <div style="font-size:10px;color:#94A3B8;letter-spacing:1px">RANSOMWARE SECURITY</div>
</div>
""", unsafe_allow_html=True)

page = st.sidebar.radio(
    "NAVIGATION",
    ["Overview", "Events", "Security Alerts", "Add Event", "Add Alert"]
)
st.sidebar.divider()
st.sidebar.caption("Data sources are labelled separately.")
if st.sidebar.button("Load Demo Data", use_container_width=True):
    added = load_demo_data()
    if added:
        st.sidebar.success("Demo data added and labelled as demo.")
    else:
        st.sidebar.info("Demo data already exists.")
    st.rerun()

real_stats = get_statistics("real")
demo_stats = get_statistics("demo")
legacy_stats = get_statistics("legacy")

if page == "Overview":
    st.markdown('<div class="main-title">Security Overview</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="subtitle">Live database statistics. Main metrics include REAL records only.</div>',
        unsafe_allow_html=True
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        metric_card("📁", "REAL EVENTS", real_stats["total_events"])
    with c2:
        metric_card("🚨", "REAL DETECTION RESULTS", real_stats["total_alerts"])
    with c3:
        metric_card("🔴", "REAL HIGH / CRITICAL", real_stats["high_risk_alerts"])
    with c4:
        metric_card("⚡", "REAL EVENTS · 24H", real_stats["events_last_24h"])

    st.caption(
        f"Separate records — Demo: {demo_stats['total_events']} events / "
        f"{demo_stats['total_alerts']} alerts · "
        f"Legacy: {legacy_stats['total_events']} events / "
        f"{legacy_stats['total_alerts']} alerts"
    )

    real_events = event_frame("real")
    real_alerts = alert_frame("real")
    left, right = st.columns(2)

    with left:
        st.markdown("#### Real Event Types")
        if not real_events.empty:
            counts = real_events["event_type"].value_counts().rename_axis("Event Type").reset_index(name="Count")
            fig = px.pie(counts, names="Event Type", values="Count", hole=0.66,
                         color_discrete_sequence=["#3B82F6", "#8B5CF6", "#06B6D4", "#F59E0B", "#EC4899"])
            st.plotly_chart(styled_chart(fig), use_container_width=True)
        else:
            st.info("No real monitoring events have been received yet.")

    with right:
        st.markdown("#### Real Alert Severity")
        if not real_alerts.empty:
            severity = real_alerts["risk_level"].fillna("Unspecified").value_counts().rename_axis("Risk Level").reset_index(name="Count")
            fig = px.bar(severity, x="Risk Level", y="Count", color="Risk Level",
                         color_discrete_map={"Low": "#10B981", "Medium": "#F59E0B",
                                             "High": "#F97316", "Critical": "#EF4444",
                                             "Unspecified": "#64748B"})
            fig.update_layout(showlegend=False)
            st.plotly_chart(styled_chart(fig), use_container_width=True)
        else:
            st.info("No real detection results have been received yet.")

    st.markdown("#### Latest Real Events")
    if not real_events.empty:
        st.dataframe(real_events.head(8), use_container_width=True, hide_index=True)
    else:
        st.info("Real events will appear here after Member 1 / Member 2 integration.")

    st.markdown("#### Latest Real Detection Results")
    if not real_alerts.empty:
        st.dataframe(real_alerts.head(5), use_container_width=True, hide_index=True)
    else:
        st.info("Real detection results will appear here after Member 2 integration.")


elif page == "Events":
    st.markdown('<div class="main-title">System Events</div>', unsafe_allow_html=True)
    st.markdown('<div class="subtitle">All six event fields, with data sources kept separate.</div>', unsafe_allow_html=True)

    source_choice = st.selectbox("Data source", ["Real", "Demo", "Legacy", "All"])
    source_map = {"Real": "real", "Demo": "demo", "Legacy": "legacy", "All": None}
    data = event_frame(source_map[source_choice])

    if not data.empty:
        search = st.text_input("Search events")
        if search:
            mask = data.astype(str).apply(
                lambda col: col.str.contains(search, case=False, na=False)
            ).any(axis=1)
            data = data[mask]
        st.dataframe(data, use_container_width=True, hide_index=True)
        st.caption(f"{len(data)} records displayed.")
    else:
        st.info(f"No {source_choice.lower()} events found.")

elif page == "Security Alerts":
    st.markdown('<div class="main-title">Security Alerts</div>', unsafe_allow_html=True)
    st.markdown('<div class="subtitle">Detection scores, triggered rules, reasons, and severity.</div>', unsafe_allow_html=True)

    source_choice = st.selectbox("Data source", ["Real", "Demo", "Legacy", "All"])
    source_map = {"Real": "real", "Demo": "demo", "Legacy": "legacy", "All": None}
    data = alert_frame(source_map[source_choice])

    if not data.empty:
        display_columns = [
            "id", "timestamp", "alert_type", "total_events",
            "triggered_rules", "total_score", "risk_level", "reasons", "source"
        ]
        st.dataframe(data[display_columns], use_container_width=True, hide_index=True)
        st.caption("Older legacy alerts may have blank detection-result fields because those fields did not exist when they were created.")
    else:
        st.info(f"No {source_choice.lower()} alerts found.")

elif page == "Add Event":
    st.markdown('<div class="main-title">Record Event</div>', unsafe_allow_html=True)
    st.markdown('<div class="subtitle">Manual test entry. New entries are tagged as real.</div>', unsafe_allow_html=True)

    with st.form("event_form"):
        event_type = st.selectbox("Event Type", [
            "file_created", "file_modified", "file_deleted",
            "file_renamed", "suspicious_activity"
        ])
        file_path = st.text_input("File Path")
        old_path = st.text_input("Old Path (optional)")
        process_name = st.text_input("Process Name (optional)")
        cpu_percent = st.number_input("CPU Percent", min_value=0.0, max_value=100.0, value=0.0)
        submitted = st.form_submit_button("Save Event", use_container_width=True)

        if submitted:
            if not file_path.strip():
                st.error("File Path is required.")
            else:
                insert_event({
                    "event_type": event_type,
                    "file_path": file_path.strip(),
                    "old_path": old_path.strip() or None,
                    "process_name": process_name.strip() or None,
                    "cpu_percent": cpu_percent
                })
                st.success("Event saved as a real record.")
                st.rerun()

elif page == "Add Alert":
    st.markdown('<div class="main-title">Add Detection Result</div>', unsafe_allow_html=True)
    st.markdown('<div class="subtitle">Test the same detection-result structure expected from Member 2.</div>', unsafe_allow_html=True)

    with st.form("detection_form"):
        total_events = st.number_input("Total Events", min_value=0, step=1)
        triggered_rules = st.text_area("Triggered Rules", placeholder="['mass_modification', 'high_write_rate']")
        total_score = st.number_input("Total Score", min_value=0.0, step=1.0)
        risk_level = st.selectbox("Risk Level", ["Low", "Medium", "High", "Critical"])
        reasons = st.text_area("Reasons", placeholder="['Unusual file modification rate detected']")
        submitted = st.form_submit_button("Save Detection Result", use_container_width=True)

        if submitted:
            if not triggered_rules.strip() or not reasons.strip():
                st.error("Please enter Triggered Rules and Reasons.")
            else:
                insert_detection_result({
                    "total_events": int(total_events),
                    "triggered_rules": triggered_rules,
                    "total_score": float(total_score),
                    "risk_level": risk_level,
                    "reasons": reasons
                })
                st.success("Detection result saved as a real record.")
                st.rerun()
