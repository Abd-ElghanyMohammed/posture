"""Templates change the skin, never the findings."""
from __future__ import annotations

from app.models.report import Category, Finding, Report, Severity, Target
from app.models.theme import BODY_MIN, LARGE_MIN, PRESETS, contrast_ratio, from_payload, preset


def test_every_preset_is_legible_and_printable():
    for theme in PRESETS:
        skin = theme.resolved()
        assert skin.ok, (theme.id, skin.problems())
        assert contrast_ratio(skin.header_ink, skin.primary) >= BODY_MIN
        assert contrast_ratio(skin.ink, skin.surface) >= BODY_MIN
        assert contrast_ratio(skin.accent, skin.surface) >= LARGE_MIN


def test_unknown_preset_falls_back_to_the_default():
    assert preset("nope").id == "posture"
    assert preset(None).id == "posture"


def test_custom_theme_keeps_the_company_line_and_refuses_a_bad_colour():
    good = from_payload({"id": "acme", "primary": "#14532d", "accent": "#b45309", "company": "Acme Ltd", "footer": "Acme security review"})
    assert good.company == "Acme Ltd"
    assert good.footer == "Acme security review"
    assert good.ok

    bad = from_payload({"id": "acme", "primary": "#ffffff", "accent": "#ffffff"})
    assert not bad.ok
    assert any("accent" in problem for problem in bad.problems())


def test_logo_must_be_inline_and_never_fetched():
    assert from_payload({"id": "x", "logo": "https://example.com/logo.png"}).logo == ""
    inline = "data:image/png;base64,iVBORw0KGgo="
    assert from_payload({"id": "x", "logo": inline}).logo == inline


def test_theme_does_not_touch_the_score():
    findings = [Finding("HDR-010", "CSP", Severity.HIGH, Category.HEADERS, "s", "i", "e", "r")]
    plain = Report(target=Target.parse("https://example.com/"), findings=findings)
    themed = Report(target=Target.parse("https://example.com/"), findings=findings, theme={"id": "oxblood"})
    assert plain.score == themed.score
    assert [f.id for f in themed.findings] == ["HDR-010"]
    assert themed.theme_obj.id == "oxblood"
