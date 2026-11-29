import sys
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st

from database.models import (
    get_incidents,
    get_event_count,
    get_alerts,
    initialize_db,
    get_incident_alerts,
    get_alert_evidence_events,
    update_incident_status,
    add_incident_note,
    get_incident_notes,
    get_incident_timeline,
)

from reporting.report_generator import (
    generate_json_report,
    generate_pdf_report,
)
from intelligence.scoring import calculate_incident_score


st.set_page_config(
    page_title="ThreatLens",
    page_icon="🛡️",
    layout="wide"
)

# --------------------------------------------------
# THREATLENS VISUAL THEME
# --------------------------------------------------

st.markdown("""
<style>
    :root {
        --rose: #D98BAA;
        --rose-light: #E9A9C1;
        --rose-muted: #A87991;
        --background: #17151B;
        --surface: #26212A;
        --surface-light: #302832;
        --border: #493541;
        --text: #F5EAF0;
        --muted: #BDAAB4;
    }

    /* Main application */
    .stApp {
        background-color: var(--background);
        color: var(--text);
    }

    [data-testid="stHeader"] {
        background-color: rgba(23, 21, 27, 0.95);
    }

    [data-testid="stMainBlockContainer"] {
        padding-top: 2rem;
        padding-bottom: 3rem;
        max-width: 1450px;
    }

    /* Typography */
    h1, h2, h3, h4 {
        color: var(--text) !important;
        letter-spacing: -0.4px;
    }

    p, label, .stMarkdown {
        color: var(--text);
    }

    [data-testid="stCaptionContainer"] {
        color: var(--muted);
    }

    /* Metric cards */
    [data-testid="stMetric"] {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 18px 20px;
    }

    [data-testid="stMetricLabel"] {
        color: var(--muted) !important;
        font-size: 0.85rem;
    }

    [data-testid="stMetricValue"] {
        color: var(--rose-light) !important;
        font-weight: 700;
    }

    /* Containers and cards */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background-color: var(--surface);
        border-color: var(--border) !important;
        border-radius: 12px;
    }

    /* Expanders */
    [data-testid="stExpander"] {
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: 10px;
    }

    [data-testid="stExpander"] summary {
        color: var(--text);
        font-weight: 600;
    }

    /* Buttons */
    .stButton > button,
    .stDownloadButton > button,
    [data-testid="stFormSubmitButton"] > button {
        background-color: var(--rose);
        color: #241820;
        border: 1px solid var(--rose);
        border-radius: 8px;
        font-weight: 650;
        transition: all 0.2s ease;
    }

    .stButton > button:hover,
    .stDownloadButton > button:hover,
    [data-testid="stFormSubmitButton"] > button:hover {
        background-color: var(--rose-light);
        color: #241820;
        border-color: var(--rose-light);
    }

    /* Inputs */
    .stTextInput input,
    .stTextArea textarea,
    [data-baseweb="select"] > div {
        background-color: var(--surface-light);
        color: var(--text);
        border-color: var(--border);
        border-radius: 8px;
    }

    /* Dataframes */
    [data-testid="stDataFrame"] {
        border: 1px solid var(--border);
        border-radius: 10px;
        overflow: hidden;
    }

    /* Dividers */
    hr {
        border-color: var(--border);
    }

    /* Links and interactive accents */
    a {
        color: var(--rose-light) !important;
    }

    /* Code blocks */
    [data-testid="stCode"] {
        border: 1px solid var(--border);
        border-radius: 8px;
    }

    /* Sidebar */
    [data-testid="stSidebar"] {
        background-color: #201B23;
        border-right: 1px solid var(--border);
    }

    /* Selection and focus */
    *:focus-visible {
        outline-color: var(--rose) !important;
    }
</style>
""", unsafe_allow_html=True)


def display_json(value):
    """Display JSON whether the database returned a string or object."""

    if value is None:
        st.info("No data available.")
        return

    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            st.code(value)
            return

    st.json(value)


def display_evidence_event(event):
    """Display the original security event behind an alert."""

    st.markdown(
        f"**Event #{event['id']} — {event['event_type']}**"
    )

    fields = [
        ("Timestamp", event.get("timestamp")),
        ("Source", event.get("source")),
        ("Hostname", event.get("host")),
        ("Username", event.get("username")),
        ("Source IP", event.get("source_ip")),
        ("Destination IP", event.get("destination_ip")),
        ("Process", event.get("process")),
        ("Command Line", event.get("command_line")),
        ("Status", event.get("status")),
    ]

    available_fields = [
        {"Field": name, "Observed Value": value}
        for name, value in fields
        if value not in (None, "")
    ]

    if available_fields:
        st.dataframe(
            available_fields,
            use_container_width=True,
            hide_index=True
        )

    with st.expander("View original raw event"):
        display_json(event.get("raw_event"))


def main():
    initialize_db()

    st.markdown(
        """
        <div style="padding: 8px 0 22px 0;">
            <div style="
                color: #E9A9C1;
                font-size: 12px;
                font-weight: 700;
                letter-spacing: 3px;
                margin-bottom: 8px;
            ">
                SECURITY OPERATIONS PLATFORM
            </div>
            <div style="
                color: #F5EAF0;
                font-size: 38px;
                font-weight: 750;
                letter-spacing: -1.5px;
            ">
                ThreatLens<span style="color:#D98BAA;">.</span>
            </div>
            <div style="
                color: #BDAAB4;
                font-size: 15px;
                margin-top: 5px;
            ">
                Automated Threat Detection & Intelligence
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    
    # --------------------------------------------------
    # SECURITY OVERVIEW
    # --------------------------------------------------

    incidents = get_incidents()
    all_alerts = get_alerts()
    total_events = get_event_count()

    total_incidents = len(incidents)
    total_alerts = len(all_alerts)

    critical = sum(
        incident["priority"] == "critical"
        for incident in incidents
    )

    high = sum(
        incident["priority"] == "high"
        for incident in incidents
    )

    open_incidents = sum(
        incident["status"] == "open"
        for incident in incidents
    )

    st.subheader("Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Events Stored", total_events)
    col2.metric("Total Alerts", total_alerts)
    col3.metric("Open Incidents", open_incidents)
    col4.metric("Critical Incidents", critical)

    st.divider()

    # --------------------------------------------------
    # DETECTION OVERVIEW
    # --------------------------------------------------

    st.subheader("Detection Overview")

    if all_alerts:

        import pandas as pd
        import plotly.express as px

        alerts_df = pd.DataFrame(all_alerts)

        col1, col2 = st.columns(2)

        # Alerts by severity
        with col1:
            st.markdown("#### Alerts by Severity")

            severity_counts = (
                alerts_df["severity"]
                .str.lower()
                .value_counts()
                .rename_axis("Severity")
                .reset_index(name="Alert Count")
            )

            severity_order = [
                "critical", "high", "medium", "low"
            ]

            severity_counts["Severity"] = pd.Categorical(
                severity_counts["Severity"],
                categories=severity_order,
                ordered=True,
            )

            severity_counts = severity_counts.sort_values("Severity")

            severity_colors = {
                "critical": "#D96B78",
                "high": "#D98BAA",
                "medium": "#D9B17C",
                "low": "#83B8A4",
            }

            fig_severity = px.bar(
                severity_counts,
                x="Severity",
                y="Alert Count",
                color="Severity",
                title="Distribution of Detection Alerts",
                color_discrete_map=severity_colors,
                template="plotly_dark",
            )

            fig_severity.update_layout(
                paper_bgcolor="#26212A",
                plot_bgcolor="#26212A",
                font_color="#F5EAF0",
                title_font_color="#E9A9C1",
                margin=dict(l=15, r=15, t=55, b=15),
            )

            st.plotly_chart(
                fig_severity,
                use_container_width=True,
            )

        # Most frequently triggered rules
        with col2:
            st.markdown("#### Top Detection Rules")

            rule_counts = (
                alerts_df["rule_name"]
                .value_counts()
                .reset_index()
            )

            rule_counts.columns = ["Detection Rule", "Alert Count"]

            fig_rules = px.bar(
                rule_counts,
                x="Alert Count",
                y="Detection Rule",
                orientation="h",
                title="Most Frequently Triggered Rules",
                color_discrete_sequence=["#D98BAA"],
                template="plotly_dark",
            )

            fig_rules.update_layout(
                paper_bgcolor="#26212A",
                plot_bgcolor="#26212A",
                font_color="#F5EAF0",
                title_font_color="#E9A9C1",
                margin=dict(l=15, r=15, t=55, b=15),
            )

            st.plotly_chart(
                fig_rules,
                use_container_width=True,
            )

        # MITRE ATT&CK distribution
        st.markdown("#### MITRE ATT&CK Techniques")

        mitre_alerts = alerts_df[
            alerts_df["mitre_technique_id"].notna()
            & (alerts_df["mitre_technique_id"] != "")
        ]

        if not mitre_alerts.empty:

            technique_counts = (
                mitre_alerts.groupby(
                    ["mitre_technique_id", "mitre_technique"],
                    dropna=False,
                )
                .size()
                .reset_index(name="Alert Count")
            )

            technique_counts["Technique"] = (
                technique_counts["mitre_technique_id"]
                + " — "
                + technique_counts["mitre_technique"].fillna("Unknown")
            )

            fig_mitre = px.bar(
                technique_counts,
                x="Technique",
                y="Alert Count",
                title="Alerts by MITRE ATT&CK Technique",
                color_discrete_sequence=["#D98BAA"],
                template="plotly_dark",
            )

            fig_mitre.update_layout(
                paper_bgcolor="#26212A",
                plot_bgcolor="#26212A",
                font_color="#F5EAF0",
                title_font_color="#E9A9C1",
                margin=dict(l=15, r=15, t=55, b=65),
            )
            st.plotly_chart(
                fig_mitre,
                use_container_width=True,
            )

        else:
            st.info("No MITRE ATT&CK techniques are currently mapped.")

    else:
        st.info("No detection alerts available yet.")

    st.divider()

    # --------------------------------------------------
    # THREAT INTELLIGENCE OVERVIEW
    # --------------------------------------------------

    st.subheader("Threat Intelligence Overview")

    unique_indicators = set()
    local_matches = 0
    vt_success = 0
    otx_success = 0
    no_external_results = 0

    for alert in all_alerts:

        enrichment = alert.get("enrichment_json") or {}

        if isinstance(enrichment, str):
            try:
                enrichment = json.loads(enrichment)
            except json.JSONDecodeError:
                enrichment = {}

        local_data = enrichment.get("local") or {}
        external_data = enrichment.get("external") or {}

        if local_data.get("indicator"):
            unique_indicators.add(local_data["indicator"])

        if external_data.get("indicator"):
            unique_indicators.add(external_data["indicator"])

        if local_data.get("matched") is True:
            local_matches += 1

        providers = external_data.get("providers") or {}

        vt_status = providers.get("virustotal", {}).get("status")
        otx_status = providers.get("otx", {}).get("status")

        if vt_status == "success":
            vt_success += 1

        if otx_status == "success":
            otx_success += 1

        if vt_status != "success" and otx_status != "success":
            no_external_results += 1

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Unique Indicators", len(unique_indicators))
    col2.metric("Local IOC Matches", local_matches)
    col3.metric("VirusTotal Lookups Successful", vt_success)
    col4.metric("OTX Lookups Successful", otx_success)

    st.caption(
        f"Alerts without a successful external intelligence result: "
        f"{no_external_results}"
    )

    if unique_indicators:
        with st.expander("View Observed Indicators"):
            for indicator in sorted(unique_indicators):
                st.code(indicator)

    st.divider()


    # --------------------------------------------------
    # INCIDENT QUEUE
    # --------------------------------------------------

    st.subheader("Incident Queue")

    if not incidents:
        st.info("No incidents found. Run the detection pipeline first.")
        return

    st.markdown("### Filter Incidents")

    col1, col2, col3 = st.columns(3)

    with col1:
        priority_filter = st.selectbox(
            "Priority",
            options=["All", "Critical", "High", "Medium", "Low"]
        )

    with col2:
        status_filter = st.selectbox(
            "Status",
            options=[
                "All",
                "Open",
                "Investigating",
                "Resolved",
                "False Positive"
            ]
        )

    with col3:
        sort_order = st.selectbox(
            "Sort by",
            options=[
                "Highest Risk First",
                "Lowest Risk First",
                "Newest First",
                "Oldest First"
            ]
        )

    filtered_incidents = incidents.copy()

    if priority_filter != "All":
        filtered_incidents = [
            incident for incident in filtered_incidents
            if incident["priority"].lower()
            == priority_filter.lower()
        ]

    if status_filter != "All":
        filtered_incidents = [
            incident for incident in filtered_incidents
            if incident["status"].lower()
            == status_filter.lower().replace(" ", "_")
        ]

    if sort_order == "Highest Risk First":
        filtered_incidents.sort(
            key=lambda incident: incident["priority_score"],
            reverse=True
        )

    elif sort_order == "Lowest Risk First":
        filtered_incidents.sort(
            key=lambda incident: incident["priority_score"]
        )

    elif sort_order == "Newest First":
        filtered_incidents.sort(
            key=lambda incident: incident["created_at"],
            reverse=True
        )

    elif sort_order == "Oldest First":
        filtered_incidents.sort(
            key=lambda incident: incident["created_at"]
        )

    st.caption(
        f"Showing {len(filtered_incidents)} "
        f"of {len(incidents)} incidents"
    )

    incident_table = [
        {
            "ID": incident["id"],
            "Title": incident["title"],
            "Priority": incident["priority"].upper(),
            "Score": f"{incident['priority_score']}/90",
            "Status": incident["status"].replace("_", " ").upper(),
            "Alerts": incident["alert_count"],
            "Created": incident["created_at"],
        }
        for incident in filtered_incidents
    ]

    st.dataframe(
        incident_table,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    # --------------------------------------------------
    # INCIDENT SELECTION
    # --------------------------------------------------

    st.subheader("Incident Investigation")

    if not filtered_incidents:
        st.info("No incidents match your selected filters.")
        return

    incident_options = {
        f"#{incident['id']} - {incident['title']}": incident["id"]
        for incident in filtered_incidents
    }

    selected_label = st.selectbox(
        "Select an incident to investigate",
        options=list(incident_options.keys())
    )

    selected_id = incident_options[selected_label]

    selected_incident = next(
        incident
        for incident in incidents
        if incident["id"] == selected_id
    )

    st.markdown(f"### {selected_incident['title']}")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Priority",
        selected_incident["priority"].upper()
    )

    col2.metric(
        "Risk Score",
        f"{selected_incident['priority_score']}/90"
    )

    col3.metric(
        "Related Alerts",
        selected_incident["alert_count"]
    )

    st.write("**Description:**")
    st.write(
        selected_incident["description"]
        or "No description available."
    )

    st.write("**Status:**", selected_incident["status"].upper())

    # --------------------------------------------------
    # INCIDENT LIFECYCLE
    # --------------------------------------------------

    st.markdown("### Incident Lifecycle")

    valid_statuses = [
        "open",
        "investigating",
        "resolved",
        "false_positive"
    ]

    current_status = selected_incident["status"]

    new_status = st.selectbox(
        "Update incident status",
        options=valid_statuses,
        index=valid_statuses.index(current_status),
        format_func=lambda status: status.replace("_", " ").title(),
        key=f"status_{selected_id}"
    )

    if st.button("Save Status", key=f"save_status_{selected_id}"):

        if new_status != current_status:

            update_incident_status(
                incident_id=selected_id,
                new_status=new_status
            )

            st.success("Incident status updated successfully.")
            st.rerun()

        else:
            st.info("No status changes were made.")

    st.divider()

    # --------------------------------------------------
    # ANALYST NOTES
    # --------------------------------------------------

    st.markdown("### Analyst Notes")

    notes = get_incident_notes(selected_id)

    if notes:
        for note in notes:
            with st.container(border=True):
                st.caption(f"Added: {note['created_at']}")
                st.write(note["note"])
    else:
        st.info("No investigation notes have been added yet.")

    with st.form(key=f"note_form_{selected_id}"):

        note_text = st.text_area(
            "Document your investigation",
            placeholder=(
                "Example: Reviewed the destination IP against "
                "external threat intelligence sources..."
            )
        )

        submitted = st.form_submit_button(
            "Save Investigation Note"
        )

        if submitted:

            if note_text.strip():

                add_incident_note(
                    incident_id=selected_id,
                    note=note_text.strip()
                )

                st.success("Investigation note saved.")
                st.rerun()

            else:
                st.warning("Please enter a note before saving.")

    st.divider()

    # --------------------------------------------------
    # INCIDENT TIMELINE
    # --------------------------------------------------

    st.markdown("### Incident Timeline")

    timeline = get_incident_timeline(selected_id)

    if timeline:

        for activity in timeline:

            activity_type = activity["activity_type"]

            if activity_type == "created":
                icon = "🆕"
            elif activity_type == "status_changed":
                icon = "🔄"
            elif activity_type == "note_added":
                icon = "📝"
            elif activity_type == "incident_merged":
                icon = "🔀"
            else:
                icon = "📌"

            with st.container(border=True):

                st.write(
                    f"{icon} **{activity_type.replace('_', ' ').title()}**"
                )

                st.caption(activity["created_at"])
                st.write(activity["description"])

    else:
        st.info("No activity history available for this incident.")

    st.divider()

    # --------------------------------------------------
    # INCIDENT REPORT EXPORT
    # --------------------------------------------------

    st.markdown("### Export Incident Report")

    st.write(
        "Download a structured JSON report or a formatted PDF "
        "containing the incident investigation details."
    )

    try:
        json_report = generate_json_report(selected_id)
        pdf_report = generate_pdf_report(selected_id)

        col1, col2 = st.columns(2)

        with col1:
            st.download_button(
                label="Download JSON Report",
                data=json_report,
                file_name=f"threatlens_incident_{selected_id}.json",
                mime="application/json",
                use_container_width=True,
            )

        with col2:
            st.download_button(
                label="Download PDF Report",
                data=pdf_report,
                file_name=f"threatlens_incident_{selected_id}.pdf",
                mime="application/pdf",
                use_container_width=True,
            )

    except Exception as error:
        st.error(f"Could not generate incident report: {error}")

    st.divider()

    # --------------------------------------------------
    # RELATED ALERTS
    # --------------------------------------------------

    st.markdown("### Related Alerts")

    alerts = get_incident_alerts(selected_id)

    if not alerts:
        st.info("No alerts associated with this incident.")
        return

    # --------------------------------------------------
    # RISK SCORE BREAKDOWN
    # --------------------------------------------------

    scoring_result = calculate_incident_score(alerts)

    st.markdown("### Risk Score Breakdown")

    breakdown = scoring_result["breakdown"]

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Severity", f"{breakdown['severity']}/40")
    col2.metric("Alert Volume", f"{breakdown['alert_volume']}/15")

    col3.metric(
        "Threat Intelligence",
        f"{breakdown['threat_intelligence']}/25"
    )

    col4.metric("MITRE ATT&CK", f"{breakdown['mitre']}/10")

    st.caption(
        f"Recalculated score: {scoring_result['score']}/90 "
        f"| Priority: {scoring_result['priority'].upper()}"
    )

    st.divider()

    # --------------------------------------------------
    # ALERT INVESTIGATION AND ORIGINAL EVIDENCE
    # --------------------------------------------------

    for alert in alerts:

        with st.expander(
            f"{alert['severity'].upper()} — "
            f"{alert['rule_name']} (Alert #{alert['id']})"
        ):

            st.markdown("#### Detection Details")

            st.write("**Rule ID:**", alert["rule_id"])
            st.write("**Rule Name:**", alert["rule_name"])
            st.write("**Detection Description:**", alert["description"])

            st.caption(
                "This section describes the detection rule's conclusion, "
                "not an independent confirmation of malicious activity."
            )

            st.divider()

            
            # Original events
            st.markdown("#### Observed Evidence")

            evidence_events = get_alert_evidence_events(alert["id"])

            st.caption(
                f"{len(evidence_events)} original event(s) retrieved "
                f"for this alert."
            )

            if evidence_events:
                for event in evidence_events:
                    with st.container(border=True):
                        display_evidence_event(event)
            else:
                st.warning(
                    "No original event records could be retrieved "
                    "for this alert."
                )

            st.divider()

            # Behavioural Analysis
            enrichment = alert.get("enrichment_json") or {}

            if isinstance(enrichment, str):
                try:
                    enrichment = json.loads(enrichment)
                except (json.JSONDecodeError, TypeError):
                    enrichment = {}

            behavioral_context = enrichment.get(
                "behavioral_context"
            ) or {}

            if behavioral_context:
                st.markdown("#### Behavioural Analysis")

                st.caption(
                    "Multi-event sequence detected by TL-004"
                )

                stage_definitions = [
                    (
                        "repeated_failed_logins",
                        "Repeated Failed Logins",
                        lambda event: (
                            event.get("event_type") == "authentication"
                            and event.get("status") == "failed"
                        ),
                    ),
                    (
                        "successful_login",
                        "Successful Authentication",
                        lambda event: (
                            event.get("event_type") == "authentication"
                            and event.get("status") == "success"
                        ),
                    ),
                    (
                        "encoded_powershell",
                        "Encoded PowerShell Execution",
                        lambda event: (
                            event.get("event_type") == "process_execution"
                            and "powershell" in (
                                event.get("process") or ""
                            ).lower()
                        ),
                    ),
                    (
                        "outbound_network_connection",
                        "Outbound Network Connection",
                        lambda event: (
                            event.get("event_type") == "network_connection"
                        ),
                    ),
                ]

                for index, (stage_key, stage_name, matcher) in enumerate(
                    stage_definitions,
                    start=1
                ):
                    st.markdown(f"**{index}. {stage_name}**")

                    matching_events = [
                        event
                        for event in evidence_events
                        if matcher(event)
                    ]

                    if matching_events:
                        for event in matching_events:
                            with st.container(border=True):
                                st.write(
                                    "**Timestamp:**",
                                    event.get("timestamp", "Unavailable")
                                )
                                st.write(
                                    "**Event ID:**",
                                    event.get("id", "Unavailable")
                                )
                                st.write(
                                    "**Host:**",
                                    event.get("host", "Unavailable")
                                )

                                if event.get("source_ip"):
                                    st.write(
                                        "**Source IP:**",
                                        event["source_ip"]
                                    )

                                if event.get("destination_ip"):
                                    st.write(
                                        "**Destination IP:**",
                                        event["destination_ip"]
                                    )

                                if event.get("process"):
                                    st.write(
                                        "**Process:**",
                                        event["process"]
                                    )

                                if event.get("command_line"):
                                    st.code(event["command_line"])

                                if event.get("status"):
                                    st.write(
                                        "**Status:**",
                                        event["status"]
                                    )
                    else:
                        st.caption("No matching evidence events found.")

                st.divider()

            # Threat Intelligence
            st.markdown("#### Threat Intelligence Enrichment")

            display_json(alert["enrichment_json"])

            st.divider()

            # MITRE ATT&CK
            st.markdown("#### MITRE ATT&CK Mapping")

            st.write(
                "**Tactic:**",
                alert["mitre_tactic"] or "No tactic mapped"
            )

            st.write(
                "**Technique ID:**",
                alert["mitre_technique_id"] or "No technique mapped"
            )

            st.write(
                "**Technique:**",
                alert["mitre_technique"] or "No technique description"
            )



if __name__ == "__main__":
    main()
