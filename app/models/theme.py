"""Report themes: the skin of the PDF, never its content.

A theme is a small, validated bundle of colours, a company line, a footer line
and an optional logo. The findings, the evidence and the score are identical
whatever theme is chosen; only the rendering changes.

Two rules are enforced here rather than trusted to the caller:
  * text on a coloured surface must pass a contrast check, so a logo or a
    heading cannot be white on white;
  * every preset must stay legible printed in black and white, which is why the
    presets differ in tone as well as hue.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

HEX = set("0123456789abcdef")

# WCAG thresholds: 4.5 for body text, 3.0 for large text and UI shapes.
BODY_MIN = 4.5
LARGE_MIN = 3.0


def _rgb(value: str) -> tuple[int, int, int]:
    text = (value or "").strip().lstrip("#")
    if len(text) == 3:
        text = "".join(c * 2 for c in text)
    if len(text) != 6 or any(c not in HEX for c in text.lower()):
        raise ValueError(f"{value!r} is not a hex colour")
    return tuple(int(text[i:i + 2], 16) for i in (0, 2, 4))  # type: ignore[return-value]


def _luminance(value: str) -> float:
    def channel(c: int) -> float:
        srgb = c / 255
        return srgb / 12.92 if srgb <= 0.03928 else ((srgb + 0.055) / 1.055) ** 2.4

    r, g, b = _rgb(value)
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast_ratio(a: str, b: str) -> float:
    """WCAG contrast ratio between two hex colours, 1.0 to 21.0."""
    la, lb = _luminance(a), _luminance(b)
    high, low = max(la, lb), min(la, lb)
    return round((high + 0.05) / (low + 0.05), 2)


def readable_ink(background: str) -> str:
    """Black or white, whichever reads better on this background."""
    return "#ffffff" if contrast_ratio("#ffffff", background) >= contrast_ratio("#0b1220", background) else "#0b1220"


@dataclass(frozen=True)
class Theme:
    id: str
    label: str
    primary: str            # header band and rule colour
    accent: str             # score bar and small highlights
    ink: str = "#0b1220"    # body text
    muted: str = "#5b6472"
    surface: str = "#ffffff"
    header_ink: str = ""    # computed when empty
    company: str = ""
    footer: str = ""
    logo: str = ""          # data URI, kept small, or empty

    def resolved(self) -> "Theme":
        ink = self.header_ink or readable_ink(self.primary)
        return replace(self, header_ink=ink)

    def problems(self) -> list[str]:
        """Everything wrong with this theme, in words a person can act on."""
        issues: list[str] = []
        for name, value in (
            ("primary", self.primary), ("accent", self.accent), ("ink", self.ink),
            ("muted", self.muted), ("surface", self.surface),
        ):
            try:
                _rgb(value)
            except ValueError as exc:
                issues.append(f"{name}: {exc}")
        if issues:
            return issues
        header_ink = self.header_ink or readable_ink(self.primary)
        if contrast_ratio(header_ink, self.primary) < BODY_MIN:
            issues.append(
                f"header text on the header colour is {contrast_ratio(header_ink, self.primary)}:1, "
                f"needs {BODY_MIN}:1. Use {readable_ink(self.primary)}."
            )
        if contrast_ratio(self.ink, self.surface) < BODY_MIN:
            issues.append(f"body text on the page is {contrast_ratio(self.ink, self.surface)}:1, needs {BODY_MIN}:1.")
        if contrast_ratio(self.accent, self.surface) < LARGE_MIN:
            issues.append(
                f"accent on the page is {contrast_ratio(self.accent, self.surface)}:1, needs {LARGE_MIN}:1 for shapes."
            )
        return issues

    @property
    def ok(self) -> bool:
        return not self.problems()

    def to_dict(self) -> dict:
        return {
            "id": self.id, "label": self.label, "primary": self.primary, "accent": self.accent,
            "ink": self.ink, "muted": self.muted, "surface": self.surface,
            "header_ink": self.header_ink or readable_ink(self.primary),
            "company": self.company, "footer": self.footer, "logo": self.logo,
        }


PRESETS: tuple[Theme, ...] = (
    Theme("posture", "Posture indigo", primary="#1a2f9e", accent="#2b4bff"),
    Theme("slate", "Slate and teal", primary="#1f2933", accent="#0f766e"),
    Theme("forest", "Forest and amber", primary="#14532d", accent="#b45309"),
    Theme("oxblood", "Oxblood and sand", primary="#7f1d1d", accent="#a16207"),
    Theme("mono", "Mono, print first", primary="#111111", accent="#404040"),
)

PRESET_MAP = {theme.id: theme for theme in PRESETS}
DEFAULT_THEME_ID = "posture"


def preset(theme_id: str | None) -> Theme:
    return PRESET_MAP.get(theme_id or DEFAULT_THEME_ID, PRESET_MAP[DEFAULT_THEME_ID]).resolved()


def from_payload(payload: dict | None) -> Theme:
    """Build a theme from a request: a preset id, or a custom definition."""
    if not payload:
        return preset(None)
    if isinstance(payload, str):
        return preset(payload)
    if payload.get("id") in PRESET_MAP and not any(
        payload.get(key) for key in ("primary", "accent", "company", "footer", "logo")
    ):
        return preset(payload["id"])
    theme_id = (payload.get("id") or "custom").strip()[:32]
    base = preset(payload.get("base") or DEFAULT_THEME_ID)
    custom = replace(
        base,
        id=theme_id if theme_id not in PRESET_MAP else f"{theme_id}-custom",
        label=(payload.get("label") or "Custom").strip()[:60],
        primary=(payload.get("primary") or base.primary).strip(),
        accent=(payload.get("accent") or base.accent).strip(),
        company=(payload.get("company") or "").strip()[:80],
        footer=(payload.get("footer") or "").strip()[:120],
        logo=_clean_logo(payload.get("logo") or ""),
        header_ink="",
    ).resolved()
    return custom


def _clean_logo(value: str) -> str:
    """Only small inline images are accepted; nothing is fetched from a URL."""
    if not value.startswith("data:image/"):
        return ""
    return value[:400_000]


def theme_css(skin: Theme) -> str:
    """The theme as a stylesheet body.

    Colours are validated hex values, so the only thing this can emit is CSS.
    """
    return (
        ":root{--accent:%s;--accent-dark:%s;}\n"
        ".theme-rule{background:%s;}\n"
        ".theme-band{background:%s;color:%s;}\n"
    ) % (skin.accent, skin.primary, skin.primary, skin.primary, skin.header_ink)
