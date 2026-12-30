import pandas as pd
import streamlit as st
from report_generator import generate_markdown_report, parse_log

st.set_page_config(page_title="FileWatch Dashboard", layout="wide")
st.title("FileWatch Integrity Dashboard")

log_file = st.text_input("Log file path", value="filewatch.log")
events = parse_log(log_file)

if not events:
    st.info("No log events found yet. Run `watch` or `check` to generate `filewatch.log`.")
    st.stop()

df = pd.DataFrame(events)
df["dt"] = pd.to_datetime(df["timestamp"], errors="coerce")

col1, col2 = st.columns(2)
col1.metric("Total Events", len(df))
col2.metric("Alerts (MODIFIED / ADDED / DELETED / HMAC mismatch)", int(df["event_type"].isin(["ADDED", "MODIFIED", "DELETED", "HMAC mismatch"]).sum()))

st.subheader("Counts by Type")
st.bar_chart(df["event_type"].value_counts())

st.subheader("Timeline (Events per Hour)")
timeline = df.dropna(subset=["dt"]).set_index("dt").resample("1h").size()
st.line_chart(timeline)

event_filter = st.multiselect(
    "Filter by event type",
    options=sorted(df["event_type"].unique()),
    default=sorted(df["event_type"].unique()),
)
filtered = df[df["event_type"].isin(event_filter)]

st.subheader("Latest Changes")
st.dataframe(filtered[["timestamp", "event_type", "message"]].tail(50), width="stretch")

if st.button("Generate Markdown Report"):
    out_path = generate_markdown_report(events, "integrity_report.md")
    st.success(f"Report saved to `{out_path}`")