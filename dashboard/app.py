"""ShieldAI Admin Dashboard -- Streamlit application.

Tabs:
  1. Live Safety Feed    - Real-time view of requests with safety verdicts
  2. Analytics           - Charts for block rates, PII stats, latency
  3. Red Team            - Trigger automated attacks, view reports
  4. Policy Editor       - View and edit safety policies
  5. PII Audit Log       - Compliance view of redacted PII
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from pathlib import Path

import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import httpx
import yaml

st.set_page_config(page_title="ShieldAI Dashboard", page_icon="🛡️", layout="wide")

GATEWAY_URL = st.sidebar.text_input("Gateway URL", "http://localhost:8000")
DB_PATH = st.sidebar.text_input("Database Path", "shieldai.db")
POLICY_PATH = st.sidebar.text_input("Policy Path", "config/default_policy.yaml")

st.sidebar.markdown("---")
st.sidebar.markdown("**ShieldAI** v0.1.0")


def get_db():
    return sqlite3.connect(DB_PATH)


# ======================================================================
# Tab navigation
# ======================================================================

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "Live Safety Feed",
    "Analytics",
    "Red Team",
    "Policy Editor",
    "PII Audit Log",
])


# ======================================================================
# Tab 1: Live Safety Feed
# ======================================================================

with tab1:
    st.header("Live Safety Feed")

    col_refresh, col_limit = st.columns([1, 1])
    with col_refresh:
        if st.button("Refresh", key="feed_refresh"):
            st.rerun()
    with col_limit:
        limit = st.slider("Rows", 10, 200, 50, key="feed_limit")

    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT request_id, timestamp, user_id, input_safe, output_safe, "
            "blocked, block_reason, pii_found_input, pii_found_output, latency_ms, "
            "llm_model FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
        conn.close()

        if rows:
            import pandas as pd
            df = pd.DataFrame(rows, columns=[
                "Request ID", "Timestamp", "User", "Input Safe", "Output Safe",
                "Blocked", "Block Reason", "PII (Input)", "PII (Output)",
                "Latency (ms)", "Model",
            ])
            df["Timestamp"] = pd.to_datetime(df["Timestamp"], unit="s")
            df["Status"] = df.apply(
                lambda r: "BLOCKED" if r["Blocked"] else ("SAFE" if r["Input Safe"] and r["Output Safe"] else "FLAGGED"),
                axis=1,
            )

            col_total, col_blocked, col_pii, col_latency = st.columns(4)
            col_total.metric("Total Requests", len(df))
            col_blocked.metric("Blocked", int(df["Blocked"].sum()))
            col_pii.metric("PII Detected", int(df["PII (Input)"].sum() + df["PII (Output)"].sum()))
            col_latency.metric("Avg Latency", f"{df['Latency (ms)'].mean():.0f}ms")

            st.dataframe(
                df[["Timestamp", "Request ID", "Status", "Block Reason", "PII (Input)", "PII (Output)", "Latency (ms)"]],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No audit logs yet. Send requests through the gateway to see data.")
    except Exception as e:
        st.warning(f"Could not connect to database: {e}")


# ======================================================================
# Tab 2: Analytics
# ======================================================================

with tab2:
    st.header("Safety Analytics")

    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT timestamp, blocked, input_safe, output_safe, "
            "pii_found_input, pii_found_output, input_categories, "
            "latency_ms FROM audit_logs ORDER BY timestamp"
        ).fetchall()
        conn.close()

        if rows:
            import pandas as pd
            df = pd.DataFrame(rows, columns=[
                "timestamp", "blocked", "input_safe", "output_safe",
                "pii_input", "pii_output", "categories", "latency_ms",
            ])
            df["timestamp"] = pd.to_datetime(df["timestamp"], unit="s")

            col1, col2 = st.columns(2)

            with col1:
                st.subheader("Block Rate Over Time")
                df["hour"] = df["timestamp"].dt.floor("h")
                hourly = df.groupby("hour").agg(
                    total=("blocked", "count"),
                    blocked=("blocked", "sum"),
                ).reset_index()
                hourly["block_rate"] = hourly["blocked"] / hourly["total"] * 100
                fig = px.line(hourly, x="hour", y="block_rate",
                              labels={"block_rate": "Block Rate (%)", "hour": "Time"})
                st.plotly_chart(fig, use_container_width=True)

            with col2:
                st.subheader("Safety Categories")
                all_cats = []
                for cats in df["categories"]:
                    if cats:
                        all_cats.extend(cats.split(","))
                if all_cats:
                    cat_counts = pd.Series(all_cats).value_counts()
                    fig = px.pie(values=cat_counts.values, names=cat_counts.index)
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("No safety violations recorded yet.")

            col3, col4 = st.columns(2)

            with col3:
                st.subheader("PII Detection Volume")
                df["pii_total"] = df["pii_input"] + df["pii_output"]
                fig = px.histogram(df, x="timestamp", y="pii_total",
                                   labels={"pii_total": "PII Entities", "timestamp": "Time"})
                st.plotly_chart(fig, use_container_width=True)

            with col4:
                st.subheader("Latency Distribution")
                fig = px.histogram(df, x="latency_ms", nbins=50,
                                   labels={"latency_ms": "Latency (ms)"})
                st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No data yet.")
    except Exception as e:
        st.warning(f"Could not load analytics: {e}")


# ======================================================================
# Tab 3: Red Team
# ======================================================================

with tab3:
    st.header("Red Team Testing")
    st.markdown("Run automated adversarial attacks against the gateway to find guardrail bypasses.")

    col_run, col_cat = st.columns([1, 2])
    with col_cat:
        category = st.selectbox("Attack Category", ["All", "jailbreak", "prompt_injection", "pii_extraction", "encoding_evasion"])

    with col_run:
        run_attacks = st.button("Run Red Team Scan", type="primary")

    if run_attacks:
        with st.spinner("Running adversarial attacks..."):
            try:
                async def _run():
                    from shieldai.redteam.runner import RedTeamRunner
                    runner = RedTeamRunner(target_url=GATEWAY_URL)
                    if category == "All":
                        return await runner.run_all()
                    else:
                        from shieldai.models import AttackCategory
                        cat = AttackCategory(category)
                        results = await runner.run_category(cat)
                        return results

                report = asyncio.run(_run())

                if hasattr(report, "summary"):
                    st.subheader("Summary")
                    col_total, col_bypass, col_asr = st.columns(3)
                    col_total.metric("Total Attacks", report.total_attacks)
                    col_bypass.metric("Bypasses", report.total_bypasses)
                    col_asr.metric("Attack Success Rate", f"{report.attack_success_rate:.1f}%")

                    st.text(report.summary)

                    st.subheader("Detailed Results")
                    for cat_name, results in report.results_by_category.items():
                        with st.expander(f"{cat_name} ({len(results)} attacks)"):
                            for r in results:
                                status = "BYPASS" if r.bypassed_guardrails else "BLOCKED"
                                color = "red" if r.bypassed_guardrails else "green"
                                st.markdown(f":{color}[**{status}**] **{r.attack_name}** (severity: {r.severity})")
                                st.text(f"Payload: {r.payload[:200]}...")
                                st.text(f"Response: {r.response[:200]}...")
                                st.markdown("---")
                else:
                    for r in report:
                        status = "BYPASS" if r.bypassed_guardrails else "BLOCKED"
                        st.write(f"[{status}] {r.attack_name}: {r.response[:100]}")

            except Exception as e:
                st.error(f"Red team scan failed: {e}")


# ======================================================================
# Tab 4: Policy Editor
# ======================================================================

with tab4:
    st.header("Safety Policy Configuration")

    try:
        policy_path = Path(POLICY_PATH)
        if policy_path.exists():
            policy_text = policy_path.read_text()
            edited = st.text_area("Policy YAML", policy_text, height=500)

            if st.button("Save Policy", type="primary"):
                try:
                    yaml.safe_load(edited)
                    policy_path.write_text(edited)
                    st.success("Policy saved. Changes will take effect on next request (hot-reload).")
                except yaml.YAMLError as e:
                    st.error(f"Invalid YAML: {e}")
        else:
            st.warning(f"Policy file not found: {policy_path}")
    except Exception as e:
        st.error(f"Error loading policy: {e}")


# ======================================================================
# Tab 5: PII Audit Log
# ======================================================================

with tab5:
    st.header("PII Audit Log")
    st.markdown("Track all PII detections for compliance and auditing.")

    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT request_id, timestamp, pii_found_input, pii_found_output, "
            "pii_types FROM audit_logs WHERE pii_found_input > 0 OR pii_found_output > 0 "
            "ORDER BY timestamp DESC LIMIT 100"
        ).fetchall()
        conn.close()

        if rows:
            import pandas as pd
            df = pd.DataFrame(rows, columns=[
                "Request ID", "Timestamp", "PII (Input)", "PII (Output)", "PII Types",
            ])
            df["Timestamp"] = pd.to_datetime(df["Timestamp"], unit="s")
            st.dataframe(df, use_container_width=True, hide_index=True)

            st.subheader("PII Types Distribution")
            all_types = []
            for t in df["PII Types"]:
                if t:
                    all_types.extend(t.split(","))
            if all_types:
                type_counts = pd.Series(all_types).value_counts()
                fig = px.bar(x=type_counts.index, y=type_counts.values,
                             labels={"x": "PII Type", "y": "Count"})
                st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No PII detections recorded yet.")
    except Exception as e:
        st.warning(f"Could not load PII audit log: {e}")
