
import streamlit as st
import pandas as pd
import plotly.express as px

from database import (
    insert_event,
    insert_alert,
    get_events,
    get_alerts,
    get_statistics,
    load_demo_data
)


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Sentinel | Ransomware Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# --------------------------------------------------
# CUSTOM DESIGN
# --------------------------------------------------

st.markdown("""
<style>

@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background: linear-gradient(135deg, #080D1A 0%, #10182B 100%);
    color: #F1F5F9;
}

[data-testid="stSidebar"] {
    background: #0B1220;
    border-right: 1px solid #202B40;
}

[data-testid="stSidebar"] * {
    color: #E2E8F0;
}

.main-title {
    font-size: 34px;
    font-weight: 800;
    color: #F8FAFC;
    margin-bottom: 3px;
}

.subtitle {
    color: #94A3B8;
    font-size: 14px;
    margin-bottom: 25px;
}

.section-title {
    font-size: 19px;
    font-weight: 700;
    color: #F8FAFC;
    margin-top: 18px;
    margin-bottom: 12px;
}

.metric-card {
    background: linear-gradient(145deg, #17243A, #111B2E);
    border: 1px solid #273750;
    border-radius: 18px;
    padding: 21px;
    min-height: 125px;
    box-shadow: 0 8px 25px rgba(0,0,0,0.18);
}

.metric-label {
    color: #94A3B8;
    font-size: 13px;
    font-weight: 600;
}

.metric-value {
    color: #F8FAFC;
    font-size: 30px;
    font-weight: 800;
    margin-top: 10px;
}

.metric-icon {
    font-size: 21px;
    margin-bottom: 9px;
}

.panel {
    background: #111B2E;
    border: 1px solid #273750;
    border-radius: 16px;
    padding: 18px;
}

.status-online {
    color: #34D399;
    font-weight: 700;
}

div[data-testid="stForm"] {
    background: #111B2E;
    border: 1px solid #273750;
    border-radius: 16px;
    padding: 20px;
}

.stButton > button {
    background: linear-gradient(90deg, #2563EB, #7C3AED);
    color: white;
    border: none;
    border-radius: 10px;
    font-weight: 700;
    min-height: 42px;
}

.stButton > button:hover {
    border: 1px solid #60A5FA;
    color: white;
}

[data-testid="stDataFrame"] {
    border: 1px solid #273750;
    border-radius: 12px;
}

hr {
    border-color: #273750;
}

</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# DATA PREPARATION
# --------------------------------------------------

def events_dataframe():
    rows = get_events()

    return pd.DataFrame(
        rows,
        columns=[
            "ID",
            "Timestamp",
            "Event Type",
            "File Path",
            "Process Name"
        ]
    )


def alerts_dataframe():
    rows = get_alerts()

    return pd.DataFrame(
        rows,
        columns=[
            "ID",
            "Timestamp",
            "Alert Type",
            "Description",
            "Risk Level"
        ]
    )


def metric_card(icon, label, value):
    st.markdown(f"""
        <div class="metric-card">
            <div class="metric-icon">{icon}</div>
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value:,}</div>
        </div>
    """, unsafe_allow_html=True)


def chart_layout(fig):
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter", color="#CBD5E1"),
        margin=dict(l=10, r=10, t=35, b=10),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            orientation="h",
            y=-0.2
        )
    )

    return fig


# --------------------------------------------------
# SIDEBAR NAVIGATION
# --------------------------------------------------

st.sidebar.markdown("""
<div style="padding: 12px 0 22px 0;">
    <div style="font-size: 29px;">🛡️</div>
    <div style="font-size: 21px; font-weight: 800; color: white;">
        SENTINEL
    </div>
    <div style="font-size: 11px; color: #94A3B8;">
        RANSOMWARE SECURITY SYSTEM
    </div>
</div>
""", unsafe_allow_html=True)

page = st.sidebar.radio(
    "MAIN MENU",
    [
        "Overview",
        "Events",
        "Security Alerts",
        "Add Event",
        "Add Alert"
    ]
)

st.sidebar.divider()

st.sidebar.markdown(
    '<p class="status-online">● System Interface Online</p>',
    unsafe_allow_html=True
)

st.sidebar.caption("Sentinel Security Dashboard")


if st.sidebar.button("Load Demo Data", use_container_width=True):
    added = load_demo_data()

    if added:
        st.sidebar.success("Demo data loaded!")
    else:
        st.sidebar.warning("Database already contains records.")

    st.rerun()


# --------------------------------------------------
# GET CURRENT STATISTICS
# --------------------------------------------------

total_events, total_alerts, high_risk, recent_events = get_statistics()


# --------------------------------------------------
# OVERVIEW PAGE
# --------------------------------------------------

if page == "Overview":

    st.markdown(
        '<div class="main-title">Security Overview</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">Monitor system activity and ransomware-related alerts.</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<p class="status-online">● Dashboard active</p>',
        unsafe_allow_html=True
    )

    # Metric cards
    c1, c2, c3, c4 = st.columns(4)

    with c1:
        metric_card("📁", "TOTAL EVENTS", total_events)

    with c2:
        metric_card("🚨", "TOTAL ALERTS", total_alerts)

    with c3:
        metric_card("🔴", "HIGH / CRITICAL", high_risk)

    with c4:
        metric_card("⚡", "EVENTS LAST 24H", recent_events)

    st.markdown(
        '<div class="section-title">Security Analytics</div>',
        unsafe_allow_html=True
    )

    events = events_dataframe()
    alerts = alerts_dataframe()

    chart1, chart2 = st.columns(2)

    # Event distribution
    with chart1:

        st.markdown("#### Event Distribution")

        if not events.empty:

            event_counts = (
                events["Event Type"]
                .value_counts()
                .reset_index()
            )

            event_counts.columns = ["Event Type", "Count"]

            fig = px.pie(
                event_counts,
                names="Event Type",
                values="Count",
                hole=0.68,
                color_discrete_sequence=[
                    "#3B82F6",
                    "#8B5CF6",
                    "#06B6D4",
                    "#F59E0B",
                    "#EC4899"
                ]
            )

            fig.update_traces(
                textposition="inside",
                textinfo="percent"
            )

            st.plotly_chart(
                chart_layout(fig),
                use_container_width=True
            )

        else:
            st.info("No event data available. Load demo data to preview the chart.")

    # Alert severity
    with chart2:

        st.markdown("#### Alert Severity")

        if not alerts.empty:

            severity_order = ["Low", "Medium", "High", "Critical"]

            severity_counts = (
                alerts["Risk Level"]
                .value_counts()
                .reindex(severity_order, fill_value=0)
                .reset_index()
            )

            severity_counts.columns = ["Risk Level", "Count"]

            fig = px.bar(
                severity_counts,
                x="Risk Level",
                y="Count",
                color="Risk Level",
                color_discrete_map={
                    "Low": "#10B981",
                    "Medium": "#F59E0B",
                    "High": "#F97316",
                    "Critical": "#EF4444"
                }
            )

            fig.update_layout(showlegend=False)

            st.plotly_chart(
                chart_layout(fig),
                use_container_width=True
            )

        else:
            st.info("No alert data available. Load demo data to preview the chart.")

    st.markdown(
        '<div class="section-title">Recent System Activity</div>',
        unsafe_allow_html=True
    )

    if not events.empty:

        recent = events.head(6)

        st.dataframe(
            recent,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No events have been recorded yet.")

    st.markdown(
        '<div class="section-title">Latest Security Alerts</div>',
        unsafe_allow_html=True
    )

    if not alerts.empty:

        st.dataframe(
            alerts.head(5),
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No alerts have been recorded yet.")


# --------------------------------------------------
# EVENTS PAGE
# --------------------------------------------------

elif page == "Events":

    st.markdown(
        '<div class="main-title">System Events</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">A complete record of monitored file activity.</div>',
        unsafe_allow_html=True
    )

    events = events_dataframe()

    if not events.empty:

        search = st.text_input("🔎 Search events")

        if search:
            mask = events.astype(str).apply(
                lambda column: column.str.contains(
                    search, case=False, na=False
                )
            ).any(axis=1)

            events = events[mask]

        st.dataframe(
            events,
            use_container_width=True,
            hide_index=True
        )

        st.caption(f"{len(events)} event records displayed.")

    else:
        st.info("No events found.")


# --------------------------------------------------
# ALERTS PAGE
# --------------------------------------------------

elif page == "Security Alerts":

    st.markdown(
        '<div class="main-title">Security Alerts</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">Review suspicious activity and risk levels.</div>',
        unsafe_allow_html=True
    )

    alerts = alerts_dataframe()

    if not alerts.empty:

        selected_risk = st.selectbox(
            "Filter by severity",
            ["All", "Low", "Medium", "High", "Critical"]
        )

        if selected_risk != "All":
            alerts = alerts[
                alerts["Risk Level"] == selected_risk
            ]

        st.dataframe(
            alerts,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No security alerts found.")


# --------------------------------------------------
# ADD EVENT PAGE
# --------------------------------------------------

elif page == "Add Event":

    st.markdown(
        '<div class="main-title">Record New Event</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">Add a system activity record to the database.</div>',
        unsafe_allow_html=True
    )

    with st.form("event_form"):

        event_type = st.selectbox(
            "Event Type",
            [
                "file_created",
                "file_modified",
                "file_deleted",
                "file_renamed",
                "suspicious_activity"
            ]
        )

        file_path = st.text_input(
            "File Path",
            placeholder="C:/Users/Admin/Documents/file.txt"
        )

        process_name = st.text_input(
            "Process Name",
            placeholder="example.exe"
        )

        submitted = st.form_submit_button(
            "Save Event",
            use_container_width=True
        )

        if submitted:

            if file_path.strip() and process_name.strip():

                insert_event(
                    event_type,
                    file_path.strip(),
                    process_name.strip()
                )

                st.success("Event successfully saved!")
                st.rerun()

            else:
                st.error("Please complete all fields.")


# --------------------------------------------------
# ADD ALERT PAGE
# --------------------------------------------------

elif page == "Add Alert":

    st.markdown(
        '<div class="main-title">Create Security Alert</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">Record a suspicious activity alert.</div>',
        unsafe_allow_html=True
    )

    with st.form("alert_form"):

        alert_type = st.selectbox(
            "Alert Type",
            [
                "Mass File Modification",
                "Suspicious Process",
                "File Encryption Pattern",
                "Unusual File Deletion",
                "Unauthorized File Access"
            ]
        )

        description = st.text_area(
            "Description",
            placeholder="Describe the suspicious activity..."
        )

        risk_level = st.selectbox(
            "Risk Level",
            ["Low", "Medium", "High", "Critical"]
        )

        submitted = st.form_submit_button(
            "Create Alert",
            use_container_width=True
        )

        if submitted:

            if description.strip():

                insert_alert(
                    alert_type,
                    description.strip(),
                    risk_level
                )

                st.success("Security alert successfully created!")
                st.rerun()

            else:
                st.error("Please enter an alert description.")
