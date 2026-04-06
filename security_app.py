import os
import streamlit as st
from openai import OpenAI

st.set_page_config(page_title="AI Security Log Analyzer", page_icon="🛡️", layout="wide")

st.title("AI Security Log Analyzer")
st.caption("SOC-style tool for reviewing suspicious authentication activity")

api_key = os.getenv("OPENAI_API_KEY")

if not api_key:
    st.warning("Set your OPENAI_API_KEY")
    st.stop()

client = OpenAI(api_key=api_key)

try:
    with open("security_prompt.txt", "r", encoding="utf-8") as f:
        system_prompt = f.read()
except FileNotFoundError:
    st.error("security_prompt.txt not found")
    st.stop()


def parse_sections(text: str) -> dict:
    headers = [
        "Issue Summary",
        "Threat Level",
        "Explanation",
        "Recommended Actions",
    ]

    sections = {header: "" for header in headers}
    current_header = None

    for line in text.splitlines():
        stripped = line.strip()

        matched_header = None
        for header in headers:
            if stripped.startswith(f"**{header}:**") or stripped.startswith(f"{header}:"):
                matched_header = header
                break

        if matched_header:
            current_header = matched_header
            cleaned = stripped.replace(f"**{matched_header}:**", "").replace(f"{matched_header}:", "").strip()
            if cleaned:
                sections[current_header] += cleaned + "\n"
        elif current_header:
            sections[current_header] += line + "\n"

    return {k: v.strip() for k, v in sections.items()}


st.subheader("Enter Log Data")

log_type = st.selectbox(
    "Log Type",
    ["Authentication Log", "Failed Login Activity", "Suspicious Access Pattern"]
)

sample_logs = {
    "Authentication Log": "User: jdoe\nIP: 192.168.1.10\nFailed login attempts: 2\nTimeframe: 10 minutes\nLocation: Office",
    "Failed Login Activity": "User: admin\nIP: 203.0.113.45\nFailed login attempts: 25\nTimeframe: 1 minute\nLocation: Foreign country",
    "Suspicious Access Pattern": "User: svc-account\nIP: 198.51.100.22\nFailed login attempts: 8\nTimeframe: 3 minutes\nLocation: Unknown\nAccess time: 2:13 AM"
}

if st.button("Load Sample Log"):
    st.session_state["log_data"] = sample_logs[log_type]

log_input = st.text_area(
    "Paste log data here",
    value=st.session_state.get("log_data", ""),
    height=220
)

if st.button("Analyze Log", use_container_width=False):
    if not log_input.strip():
        st.error("Please paste log data before analyzing.")
        st.stop()

    with st.spinner("Analyzing log activity..."):
        try:
            response = client.responses.create(
                model="gpt-4.1",
                input=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": log_input},
                ],
            )

            output = response.output_text
            sections = parse_sections(output)

            st.divider()
            st.subheader("Security Analysis")

            threat = sections.get("Threat Level", "")
            if "high" in threat.lower():
                st.error(f"Threat Level: {threat}")
            elif "medium" in threat.lower():
                st.warning(f"Threat Level: {threat}")
            elif threat:
                st.success(f"Threat Level: {threat}")

            left, right = st.columns(2)

            with left:
                if sections.get("Issue Summary"):
                    st.markdown("### Issue Summary")
                    st.write(sections["Issue Summary"])

                if sections.get("Explanation"):
                    st.markdown("### Explanation")
                    st.write(sections["Explanation"])

            with right:
                if sections.get("Recommended Actions"):
                    st.markdown("### Recommended Actions")
                    st.write(sections["Recommended Actions"])

            with st.expander("Raw AI Response"):
                st.text(output)

        except Exception as e:
            st.error(f"Error: {e}")
