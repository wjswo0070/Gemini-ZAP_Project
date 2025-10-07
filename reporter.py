from jinja2 import Environment, FileSystemLoader, select_autoescape
import os

env = Environment(
    loader=FileSystemLoader(searchpath="."),
    autoescape=select_autoescape(["html", "xml"])
)

HTML_TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Security Report</title>
  <style>body{font-family: Arial; padding:20px;} .vuln{border:1px solid #ddd; padding:10px; margin:10px 0;} .critical{background:#ffe6e6}</style>
</head>
<body>
  <h1>Security Report</h1>
  <p>생성 시간: {{ now }}</p>
  <h2>요약</h2>
  <ul>
    {% for v in vulns %}
      <li>{{ v.title }} - {{ v.priority_label }} ({{ v.priority_score }})</li>
    {% endfor %}
  </ul>

  <h2>상세</h2>
  {% for v in vulns %}
  <div class="vuln {% if v.priority_label=='Critical' %}critical{% endif %}">
    <h3>{{ v.title }} ({{ v.host }})</h3>
    <pre>{{ v.summary_text }}</pre>
  </div>
  {% endfor %}
</body>
</html>
"""

def generate_html_report(vulns: list, out_path: str = "report.html"):
    from datetime import datetime
    tpl = env.from_string(HTML_TEMPLATE)
    rendered = tpl.render(vulns=vulns, now=datetime.utcnow().isoformat())
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(rendered)
    return out_path
