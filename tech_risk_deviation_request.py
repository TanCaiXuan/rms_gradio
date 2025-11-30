import pandas as pd
from datetime import datetime
import os
import gradio as gr
import random

CSV_FILE = "submissions/tech_risk.csv"
IMAGE_FOLDER = "submissions/images/trd"
os.makedirs(IMAGE_FOLDER, exist_ok=True)

def generate_request_id():
    """Generate a unique TRD request ID with 8 digits."""
    return f"TRD{random.randint(10000000, 99999999)}"

def submit_tech_risk(name, email, department, designation, req_type,
                      prev_request_id, affected_host_type, affected_host,
                      description, workaround, deviated_policy,
                      deviated_clause, deviated_reason_impact, attachment):
    
    img_path = ""
    if attachment is not None:
        timestamp_img = datetime.now().strftime("%Y%m%d%H%M%S")
        img_path = os.path.join(IMAGE_FOLDER, f"tech_{name}_{timestamp_img}.png")
        attachment.save(img_path)
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    request_id = generate_request_id()
    
    try:
        df = pd.read_csv(CSV_FILE)
    except FileNotFoundError:
        df = pd.DataFrame(columns=[
            "request_id", "timestamp", "name", "email", "department", "designation",
            "request_type", "previous_request_id", "affected_host_type",
            "affected_host", "description", "workaround", "deviated_policy",
            "deviated_clause", "deviated_reason_impact", "attachment_path"
        ])
    
    df = pd.concat([df, pd.DataFrame([{
        "request_id": request_id,
        "timestamp": timestamp,
        "name": name,
        "email": email,
        "department": department,
        "designation": designation,
        "request_type": req_type,
        "previous_request_id": prev_request_id,
        "affected_host_type": affected_host_type,
        "affected_host": affected_host,
        "description": description,
        "workaround": workaround,
        "deviated_policy": deviated_policy,
        "deviated_clause": deviated_clause,
        "deviated_reason_impact": deviated_reason_impact,
        "attachment_path": img_path
    }])], ignore_index=True)
    
    df.to_csv(CSV_FILE, index=False)
    
    return f"Submission successful! Request ID: {request_id} | Timestamp: {timestamp}"


def tech_risk_form():
    # Basic info
    name = gr.Textbox(label="Requestor Name")
    email = gr.Textbox(label="Email")
    department = gr.Textbox(label="Department")
    designation = gr.Textbox(label="Designation")
    
    # Initially hide the field
    req_type = gr.Dropdown(choices=["New", "Extension"], label="Type of Request")
    prev_request_id = gr.Textbox(label="Previous Request ID (for extension)", visible=False)  # initially hidden
    
    def toggle_prev_req(req):
        if req == "Extension":
            return gr.update(visible=True)
        else:
            return gr.update(visible=False)
    
    # This binds the dropdown change to dynamically show/hide the textbox
    req_type.change(toggle_prev_req, inputs=req_type, outputs=prev_request_id)

   
    # Affected host
    affected_host_type = gr.Dropdown(
        choices=["Information", "Hardware", "Software", "Processes", "Other"],
        label="Affected Host Type"
    )
    affected_host = gr.Textbox(label="Affected Host")
    
    # Request details
    description = gr.Textbox(label="Request Description", lines=4)
    workaround = gr.Textbox(label="Workaround", lines=2)
    deviated_policy = gr.Textbox(label="Deviated Policy", lines=2)
    deviated_clause = gr.Textbox(label="Deviated Clause", lines=2)
    deviated_reason_impact = gr.Textbox(label="Deviated Reason & Impact", lines=4)
    
    attachment = gr.Image(type="pil", label="Attachment (HOD Approval Proof)")
    
    submit_btn = gr.Button("Submit")
    output = gr.Textbox(label="Status")
    
    submit_btn.click(
        submit_tech_risk,
        inputs=[
            name, email, department, designation, req_type, prev_request_id,
            affected_host_type, affected_host, description, workaround,
            deviated_policy, deviated_clause, deviated_reason_impact, attachment
        ],
        outputs=output
    )
    
    return gr.Column([
        name, email, department, designation,
        req_type, prev_request_id,
        affected_host_type, affected_host,
        description, workaround, deviated_policy,
        deviated_clause, deviated_reason_impact,
        attachment, submit_btn, output
    ])
