"""Small presentation helpers kept out of the templates."""
from __future__ import annotations

import re
from datetime import datetime

from markupsafe import Markup, escape

SEVERITIES = ("critical", "high", "medium", "low", "info")

_CODE_HINTS = ("location ", "add_header", "ssl_protocols", "options ", "require ", "app.", "server_tokens")


def _is_code(paragraph: str) -> bool:
    if len(paragraph.splitlines()) > 2:
        return False
    if paragraph.endswith("."):
        return False
    lowered = paragraph.lower()
    if any(hint in lowered for hint in _CODE_HINTS):
        return True
    if re.match(r"^[A-Z][A-Za-z0-9-]+:\s", paragraph):
        return True
    return ";" in paragraph or "=" in paragraph


def format_remediation(text: str) -> Markup:
    """Render a fix as readable prose plus code blocks, with HTML escaped."""
    blocks: list[str] = []
    for paragraph in [p.strip() for p in (text or "").split("\n\n") if p.strip()]:
        if _is_code(paragraph):
            blocks.append(f'<pre class="snippet">{escape(paragraph)}</pre>')
        else:
            inline = re.sub(r"`([^`]+)`", r"<code>\1</code>", str(escape(paragraph)))
            blocks.append(f"<p>{inline}</p>")
    return Markup("".join(blocks))


def breakable(value: str) -> Markup:
    """Let a long URL wrap at its slashes and dots instead of mid-word."""
    escaped = str(escape(value))
    for separator in ("/", ".", "-", "_", "?"):
        escaped = escaped.replace(separator, separator + "<wbr>")
    return Markup(escaped)


def format_datetime(value: datetime) -> str:
    return value.strftime("%d %b %Y, %H:%M UTC")


def register_filters(env) -> None:  # noqa: ANN001 - jinja environment
    env.filters["remediation"] = format_remediation
    env.filters["datetime"] = format_datetime
    env.filters["breakable"] = breakable
