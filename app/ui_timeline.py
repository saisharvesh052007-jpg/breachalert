from __future__ import annotations

import html
import json
from typing import Any

from app.advice import generate_advice
from app.scanner import normalize_breach_records


def parse_breaches_json(raw_json: str | list[Any] | None) -> list[dict[str, Any]]:
    if isinstance(raw_json, list):
        records = raw_json
    elif isinstance(raw_json, str) and raw_json.strip():
        try:
            records = json.loads(raw_json)
        except json.JSONDecodeError:
            records = []
    else:
        records = []

    normalized = normalize_breach_records(records)
    return sorted(normalized, key=lambda r: r.get("breach_date") or "", reverse=True)


def render_breach_timeline_html(breaches: list[dict[str, Any]]) -> str:
    if not breaches:
        return '<div class="timeline-empty">No detailed breach records stored yet.</div>'

    advice_items = generate_advice(breaches)
    items_html: list[str] = []

    for b in breaches:
        title = html.escape(str(b.get("title") or b.get("name") or "Unknown Breach"))
        date = html.escape(str(b.get("breach_date") or "Unknown"))
        domain = html.escape(str(b.get("domain") or ""))
        data_classes = b.get("data_classes") or []
        chips = "".join(
            f'<span class="data-chip">{html.escape(str(c))}</span>' for c in data_classes
        ) or '<span class="data-chip muted">Data classes not disclosed</span>'
        domain_part = f' <span class="breach-domain">({domain})</span>' if domain else ""

        items_html.append(
            f"""
            <li class="timeline-item">
              <div class="timeline-meta">
                <strong>{title}</strong>{domain_part}
                <span class="timeline-date">{date}</span>
              </div>
              <div class="chip-row">{chips}</div>
            </li>
            """.strip()
        )

    advice_html = "".join(f"<li>{html.escape(tip)}</li>" for tip in advice_items)
    return f"""
    <div class="breach-panel">
      <div class="panel-heading">Breach Timeline</div>
      <ul class="timeline-list">{''.join(items_html)}</ul>
      <div class="panel-heading">Actionable Advice</div>
      <ul class="advice-list">{advice_html}</ul>
    </div>
    """.strip()
