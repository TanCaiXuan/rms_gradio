import gradio as gr
import pandas as pd
from datetime import datetime
import os
import random

CSV_FILE = "submissions/vul_requests.csv"
IMAGE_FOLDER = "submissions/images/vdr"
os.makedirs(IMAGE_FOLDER, exist_ok=True)

# ----------------- Severity Assignment -----------------
def get_severity(score):
    try:
        s = float(score)
    except:
        return "Unknown"

    if s == 0.0:
        return "None"
    elif 0.1 <= s <= 3.9:
        return "Low"
    elif 4.0 <= s <= 6.9:
        return "Medium"
    elif 7.0 <= s <= 8.9:
        return "High"
    elif 9.0 <= s <= 10.0:
        return "Critical"
    return "Unknown"

# ----------------- Unique Request ID Generator -----------------
def generate_vdr_id():
    return "VDR" + str(random.randint(10000, 99999))

# ----------------- Submission to CSV -----------------
def submit_vul(data, hos_attachment=None):
    img_path = ""
    if hos_attachment is not None:
        timestamp_img = datetime.now().strftime("%Y%m%d%H%M%S")
        img_path = os.path.join(IMAGE_FOLDER, f"vdr_{data[0]}_{timestamp_img}.png")
        hos_attachment.save(img_path)

    try:
        df = pd.read_csv(CSV_FILE)
    except FileNotFoundError:
        df = pd.DataFrame(columns=[
            "timestamp", "request_id", "name", "email", "department",
            "designation", "type", "previous_request_id", "host_type",
            "host_version", "vuln_name", "reason", "workaround", "cve_list",
            "hos_attachment"
        ])

    request_id = generate_vdr_id()

    df = pd.concat([df, pd.DataFrame([{
        "timestamp": datetime.now(),
        "request_id": request_id,
        "name": data[0],
        "email": data[1],
        "department": data[2],
        "designation": data[3],
        "type": data[4],
        "previous_request_id": data[5],
        "host_type": data[6],
        "host_version": data[7],
        "vuln_name": data[8],
        "reason": data[9],
        "workaround": data[10],
        "cve_list": data[11],
        "hos_attachment": img_path
    }])], ignore_index=True)

    df.to_csv(CSV_FILE, index=False)
    return f"✅ Submission Successful!\nYour Request ID: **{request_id}**"

# ----------------- Main Form UI -----------------
def vul_form():
    # ---------------- Input Fields ----------------
    name = gr.Textbox(label="Requestor Name")
    email = gr.Textbox(label="Email")
    department = gr.Textbox(label="Department")
    designation = gr.Textbox(label="Designation")

    # ---------------- Type Toggle ----------------
    req_type = gr.Dropdown(["New", "Extension"], label="Type of Request")
    prev_request_id = gr.Textbox(label="Previous Request ID (for Extension)", visible=False)

    def toggle_prev(r):
        return gr.update(visible=(r == "Extension"))

    req_type.change(toggle_prev, req_type, prev_request_id)

    host_type = gr.Dropdown(
        ["Endpoint", "Server", "Environment", "Peripheral", "Others"],
        label="Affected Host Type"
    )

    host_version = gr.Textbox(label="Affected Host Version")
    vuln_name = gr.Textbox(label="Deviated Vulnerability Name")
    reason = gr.Textbox(label="Deviated Reason with Impacts", lines=4)
    workaround = gr.Textbox(label="Workaround", lines=4)

    # ---------------- CVE Table ----------------
    cve_state = gr.State([])

    cve_table = gr.Dataframe(
        headers=["CVE ID", "CVSS Score", "Severity"],
        value=[["", "", ""]],
        datatype=["str", "number", "str"],
        interactive=True,
        label="CVE Details",
        row_count=(1, "dynamic")
    )

    def sanitize_row(row):
        if isinstance(row, list):
            return (row + ["", "", ""])[:3]
        if isinstance(row, dict):
            return [
                str(row.get(0, "") or ""),
                row.get(1, ""),
                str(row.get(2, "") or "")
            ]
        return ["", "", ""]

    def normalize_table(table_rows):
        if table_rows is None or table_rows.empty:
            return [["", "", ""]], []

        normalized = []
        for _, row in table_rows.iterrows():
            row = sanitize_row(row.tolist())
            cve_id = str(row[0]).strip() if row[0] else ""
            raw_cvss = row[1]

            cvss_val = None
            if raw_cvss not in ("", None):
                try:
                    cvss_val = float(raw_cvss)
                except:
                    pass

            severity = get_severity(cvss_val)
            normalized.append([cve_id, cvss_val if cvss_val is not None else "", severity])

        if not normalized or normalized[-1] != ["", "", ""]:
            normalized.append(["", "", ""])
        return normalized, normalized

    def add_row(state):
        new_state = list(state) if state else []
        new_state.append(["", "", ""])
        return new_state, new_state

    def add_multiple_rows(state, num_rows=5):
        new_state = list(state) if state else []
        for _ in range(num_rows):
            new_state.append(["", "", ""])
        return new_state, new_state

    def clear_table(state):
        return [["", "", ""]], []

    normalize_btn = gr.Button("💾 Normalize Table (compute Severity)")
    normalize_btn.click(normalize_table, inputs=[cve_table], outputs=[cve_table, cve_state])

    add_btn = gr.Button("➕ Add Row")
    add_btn.click(add_row, inputs=[cve_state], outputs=[cve_table, cve_state])

    add_multiple_btn = gr.Button("➕➕➕ Add 5 Rows")
    add_multiple_btn.click(lambda state: add_multiple_rows(state, 5), inputs=[cve_state], outputs=[cve_table, cve_state])

    clear_btn = gr.Button("🗑️ Clear All")
    clear_btn.click(clear_table, inputs=[cve_state], outputs=[cve_table, cve_state])

    # ---------------- HOS Attachment ----------------
    hos_attachment = gr.Image(type="pil", label="Upload HOS Approval (required)")

    # ---------------- Submit ----------------
    submit_btn = gr.Button("Submit Request")
    output = gr.Textbox(label="Status")

    def submit_all(*vals):
        cve_data = vals[-2]  # CVE table
        hos_image = vals[-1]  # HOS attachment

        formatted_cve = []
        for row in cve_data:
            if row[0] and row[1] is not None:
                formatted_cve.append({
                    "CVE": row[0],
                    "CVSS": row[1],
                    "Severity": get_severity(row[1])
                })

        vals_to_submit = list(vals[:-2]) + [formatted_cve]

        return submit_vul(vals_to_submit, hos_attachment=hos_image)

    submit_btn.click(
        fn=submit_all,
        inputs=[
            name, email, department, designation,
            req_type, prev_request_id,
            host_type, host_version,
            vuln_name, reason, workaround,
            cve_table, hos_attachment
        ],
        outputs=output
    )

    # ---------------- Layout ----------------
    return gr.Column([
        gr.Markdown("## 🔐 Vulnerability Deviation Request Form"),
        name, email, department, designation,
        req_type, prev_request_id,
        host_type, host_version,
        vuln_name, reason, workaround,
        cve_table,
        normalize_btn, add_btn, add_multiple_btn, clear_btn,
        hos_attachment,
        submit_btn, output
    ])
