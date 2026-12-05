"""Exercise hardware-free EPD frames with only the delivered Stardos font."""

from pathlib import Path

import pytest
from PIL import ImageDraw

import azazel_edge_epd as epd


ICONS = Path(epd.__file__).resolve().parents[1] / "icons" / "epd"


@pytest.mark.parametrize(
    ("renderer", "args", "labels", "header_inset"),
    [
        (epd.render_normal, ("AzazelNet", ICONS, -50, "CONTAINED", 100, "MONITOR"),
         {"MONITOR", "AzazelNet", "State: CONTAINED", "Suspicion: 100"}, 0),
        (epd.render_normal, ("W" * 32, ICONS, None, "SAFE", 0, "W" * 12),
         {"W" * 12, "State: SAFE", "Suspicion: 0"}, 0),
        (epd.render_warning, ("Suricata Alert", ICONS),
         {"WARNING", "CAUTION", "SURICATA ALERT"}, 45),
        (epd.render_danger, ("Suricata Alert", ICONS, 100),
         {"DANGER", "SURICATA", "ALERT"}, 50),
        (epd.render_danger, ("Please disconnect the device from the network", ICONS),
         {"DANGER"}, 50),
        (epd.render_stale, ("", ICONS), {"STALE", "NO UPDATE", "CHECK WEB PORTAL"}, 0),
    ],
)
def test_epd_labels_fit_on_both_layers(monkeypatch, renderer, args, labels, header_inset):
    draw_text = ImageDraw.ImageDraw.text
    seen = {}

    def check_text(draw, xy, text, *args, **kwargs):
        font = kwargs["font"]
        assert Path(font.path).name == epd.STARDOS_FONT_NAME
        left, top, right, bottom = draw.textbbox(xy, text, font=font)
        assert 0 <= left < right <= epd.EPD_WIDTH, text
        assert 0 <= top < bottom <= epd.EPD_HEIGHT, text
        if text in {"WARNING", "DANGER"}:
            assert header_inset < left < right < epd.EPD_WIDTH - header_inset
        seen[text] = (top, bottom)
        return draw_text(draw, xy, text, *args, **kwargs)

    monkeypatch.setattr(ImageDraw.ImageDraw, "text", check_text)
    black, red = renderer(*args)
    assert black.size == red.size == (250, 122)
    assert labels <= seen.keys()
    if {"SURICATA", "ALERT"} <= seen.keys():
        assert seen["SURICATA"][1] < seen["ALERT"][0]


def test_legacy_font_selector_uses_stardos():
    assert Path(epd.load_font(20, font_name="icbm").path).name == epd.STARDOS_FONT_NAME
