import os
import json

def make_jira_payload(vuln: dict):
    payload = {
        "fields": {
            "project": {"key": os.getenv("JIRA_PROJECT", "SEC")},
            "summary": f"[{vuln.get('priority_label')}] {vuln.get('title')} on {vuln.get('host')}",
            "description": vuln.get("summary_text", "No summary"),
            "issuetype": {"name": "Task"}
        }
    }
    return payload
