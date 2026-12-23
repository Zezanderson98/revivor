from __future__ import annotations

from html import escape


def _capture_data(payload: dict | None) -> tuple[int, list[dict]] | None:
    if not isinstance(payload, dict):
        return None

    total = payload.get("total_captured", payload.get("total"))
    captures = payload.get("captures")
    if (
        not isinstance(total, int)
        or isinstance(total, bool)
        or not isinstance(captures, list)
    ):
        return None

    return total, [capture for capture in captures if isinstance(capture, dict)]


def _method_and_path(capture: dict) -> str:
    method = str(capture.get("method") or "")
    path = str(capture.get("source_path") or "")
    return " ".join(value for value in (method, path) if value) or "Not reported"


def _markdown_cell(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def markdown_capture_section(payload: dict | None) -> str:
    data = _capture_data(payload)
    if data is None:
        return """## Chaos Sinkhole Live Captures

Live sinkhole telemetry was unavailable when this report was generated.
"""

    total, captures = data
    rows = []
    for capture in captures:
        values = (
            capture.get("timestamp"),
            _method_and_path(capture),
            capture.get("user_agent"),
            capture.get("canary_token"),
            capture.get("body_sha256"),
        )
        rows.append(
            "| " + " | ".join(_markdown_cell(str(value or "")) for value in values) + " |"
        )

    table = "\n".join(
        [
            "| Timestamp | Method & Path | User-Agent | Canary Token | Payload SHA-256 |",
            "|---|---|---|---|---|",
            *rows,
        ]
    )
    entries = "\n\n" + table if rows else "\n\nNo recent capture entries were returned."
    return f"""## Chaos Sinkhole Live Captures

**Total Requests Trapped in Sinkhole:** {total}

Showing {len(captures)} recent capture entr{"y" if len(captures) == 1 else "ies"}.{entries}
"""


def html_capture_section(payload: dict | None) -> str:
    data = _capture_data(payload)
    if data is None:
        return """<section id="chaos-sinkhole-live-captures">
  <h2>Chaos Sinkhole Live Captures</h2>
  <p>Live sinkhole telemetry was unavailable when this report was generated.</p>
</section>"""

    total, captures = data
    if captures:
        rows = "".join(
            "<tr>"
            f"<td>{escape(str(capture.get('timestamp') or ''))}</td>"
            f"<td>{escape(_method_and_path(capture))}</td>"
            f"<td>{escape(str(capture.get('user_agent') or ''))}</td>"
            f"<td>{escape(str(capture.get('canary_token') or ''))}</td>"
            f"<td>{escape(str(capture.get('body_sha256') or ''))}</td>"
            "</tr>"
            for capture in captures
        )
    else:
        rows = '<tr><td colspan="5">No recent capture entries were returned.</td></tr>'

    return f"""<section id="chaos-sinkhole-live-captures">
  <h2>Chaos Sinkhole Live Captures</h2>
  <p><strong>Total Requests Trapped in Sinkhole:</strong> {total}</p>
  <p>Showing {len(captures)} recent capture entr{"y" if len(captures) == 1 else "ies"}.</p>
  <table>
    <thead><tr><th>Timestamp</th><th>Method &amp; Path</th><th>User-Agent</th><th>Canary Token</th><th>Payload SHA-256</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>"""
