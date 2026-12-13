"""A standalone field-console page and its client-side labels use the same locale."""
import json
import re

import pytest

from azazel_edge_web.app import app


@pytest.mark.parametrize(("requested", "lang", "title", "missing"), [
    ("ja", "ja", "ダッシュボード", "未測定"),
    ("en", "en", "Dashboard", "Not measured"),
    ("uk", "en", "Dashboard", "Not measured"),
])
def test_field_page_catalog(requested, lang, title, missing):
    html = app.test_client().get(f"/sentinel?lang={requested}").get_data(as_text=True)
    assert f'<html lang="{lang}"' in html
    assert f'<h1 id="screenName">{title}</h1>' in html
    script = re.search(r'<script type="application/json" id="field-labels">(.*?)</script>', html, re.S)
    assert script is not None
    assert json.loads(script.group(1))["field.missing"] == missing
