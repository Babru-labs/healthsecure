"""HTML report generator using Jinja2."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, BaseLoader, select_autoescape

from scanner.models import ScanResult


HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>HealthSecure Report — {{ result.target.url }}</title>
<style>
  body { font-family: -apple-system, system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }
  h1 { margin-bottom: 0.2rem; }
  .meta { color: #555; margin-bottom: 1.5rem; }
  .counts { display: flex; gap: 0.5rem; margin-bottom: 2rem; flex-wrap: wrap; }
  .pill { padding: 0.4rem 0.8rem; border-radius: 999px; font-weight: 600; color: #fff; }
  .critical { background: #8b0000; }
  .high { background: #c0392b; }
  .medium { background: #d68910; }
  .low { background: #2874a6; }
  .info { background: #717d7e; }
  .finding { border: 1px solid #ddd; border-left-width: 6px; padding: 1rem 1.2rem; margin-bottom: 1rem; border-radius: 4px; }
  .finding.critical { border-left-color: #8b0000; }
  .finding.high { border-left-color: #c0392b; }
  .finding.medium { border-left-color: #d68910; }
  .finding.low { border-left-color: #2874a6; }
  .finding.info { border-left-color: #717d7e; }
  .finding h3 { margin: 0 0 0.3rem; }
  .finding .tag { display: inline-block; padding: 0.1rem 0.5rem; background: #eee; border-radius: 3px; font-size: 0.85rem; margin-right: 0.3rem; }
  pre { background: #f4f4f4; padding: 0.6rem; overflow-x: auto; border-radius: 4px; }
  .compliance { margin-top: 0.5rem; font-size: 0.9rem; }
  .compliance dt { font-weight: 600; margin-top: 0.4rem; }
  .compliance dd { margin: 0 0 0 1rem; }
  .errors { background: #fff5e6; padding: 0.8rem; border-radius: 4px; margin-bottom: 1rem; }
</style>
</head>
<body>
  <h1>HealthSecure Scan Report</h1>
  <div class="meta">
    Target: <code>{{ result.target.url }}</code><br>
    Started: {{ result.started_at.isoformat() }}<br>
    {% if result.completed_at %}Completed: {{ result.completed_at.isoformat() }} ({{ "%.1f"|format(result.duration_seconds() or 0) }}s){% endif %}
  </div>

  <div class="counts">
    {% for label, count in result.counts().items() %}
      <span class="pill {{ label }}">{{ label }}: {{ count }}</span>
    {% endfor %}
  </div>

  {% if result.errors %}
  <div class="errors">
    <strong>Scan errors:</strong>
    <ul>{% for err in result.errors %}<li>{{ err }}</li>{% endfor %}</ul>
  </div>
  {% endif %}

  {% for f in result.sorted_findings() %}
  <div class="finding {{ f.severity.label }}">
    <h3>{{ f.title }}</h3>
    <div>
      <span class="tag">{{ f.severity.label }}</span>
      <span class="tag">{{ f.category.value }}</span>
      {% if f.cwe %}<span class="tag">{{ f.cwe }}</span>{% endif %}
      {% if f.owasp %}<span class="tag">{{ f.owasp }}</span>{% endif %}
    </div>
    <p>{{ f.description }}</p>
    <div><strong>Location:</strong> <code>{{ f.location }}</code></div>
    {% if f.evidence %}<div><strong>Evidence:</strong><pre>{{ f.evidence }}</pre></div>{% endif %}
    {% if f.remediation %}<div><strong>Remediation:</strong> {{ f.remediation }}</div>{% endif %}
    <div class="compliance">
      <strong>Compliance impact:</strong>
      <dl>
        {% if f.compliance.hipaa %}<dt>HIPAA</dt>{% for c in f.compliance.hipaa %}<dd>{{ c }}</dd>{% endfor %}{% endif %}
        {% if f.compliance.gdpr %}<dt>GDPR</dt>{% for c in f.compliance.gdpr %}<dd>{{ c }}</dd>{% endfor %}{% endif %}
        {% if f.compliance.hitrust %}<dt>HITRUST</dt>{% for c in f.compliance.hitrust %}<dd>{{ c }}</dd>{% endfor %}{% endif %}
        {% if f.compliance.dpdp %}<dt>India DPDP</dt>{% for c in f.compliance.dpdp %}<dd>{{ c }}</dd>{% endfor %}{% endif %}
      </dl>
    </div>
    {% if f.references %}
    <div><strong>References:</strong>
      <ul>{% for r in f.references %}<li><a href="{{ r }}">{{ r }}</a></li>{% endfor %}</ul>
    </div>
    {% endif %}
  </div>
  {% endfor %}
</body>
</html>
"""


class HtmlReport:
    def __init__(self) -> None:
        self.env = Environment(loader=BaseLoader(), autoescape=select_autoescape(["html"]))
        self.template = self.env.from_string(HTML_TEMPLATE)

    def render(self, result: ScanResult) -> str:
        return self.template.render(result=result)

    def write(self, result: ScanResult, path: str | Path) -> Path:
        out = Path(path)
        out.write_text(self.render(result))
        return out
