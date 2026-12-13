"""Acceptance fixture for the four independently mergeable SENTINEL observation PRs."""
import json
import shutil
import time
from datetime import datetime, timedelta, timezone

import pytest

from azazel_edge_web import app as web
from azazel_edge_web import knowledge_receipt
import test_dashboard_data_contract as dashboard_fixtures
from test_sentinel_mio_reasoning import envelope

# This scenario runs once #342, #346, #347 and #374 are present together.
oc = pytest.importorskip("azazel_edge.sensors.opencanary_status")
peer = pytest.importorskip("azazel_edge.integrations.az06_peer_observation")
pytestmark = pytest.mark.skipif(
    not hasattr(knowledge_receipt, "sentinel_knowledge_advisory"),
    reason="The independent Knowledge observation PR is required for the combined scenario",
)
BUNDLE = "/api/dashboard/bundle?surface=dashboard&trends_limit=60"
VIEWER = {"X-Auth-Token": "fixture-viewer"}


@pytest.fixture
def mixed_observations(tmp_path, monkeypatch):
    fixture = dashboard_fixtures.DashboardDataContractTests()
    fixture.setUp()
    try:
        monkeypatch.setattr(web, "AUTH_FAIL_OPEN", False)
        token_file = tmp_path / "tokens.json"
        token_file.write_text(json.dumps({"tokens": [{"role": "viewer", "token": VIEWER["X-Auth-Token"]}]}))
        monkeypatch.setattr(web, "AUTH_TOKENS_FILE", token_file)
        monkeypatch.delenv("AZ_KNOWLEDGE_BASE_URL", raising=False)
        monkeypatch.setenv("AZ06_OBSERVATION_DIR", str(tmp_path))
        monkeypatch.setenv("AZ06_NODE_ID", "az06-demo")
        monkeypatch.setenv("AZAZEL_SENTINEL_KNOWLEDGE_ENABLED", "1")
        monkeypatch.setenv("AZAZEL_DASHBOARD_POLL_MS", "500")
        now = datetime.now(timezone.utc)
        journal = tmp_path / "local-decision.json"
        journal.write_text(json.dumps({
            "ok": True, "redirect": True, "control_mode": "opencanary_redirect",
            "target_ip": "192.0.2.14", "trace_id": "local-decision-01", "evidence_ids": ["sensor-event-1"],
            "expires_at": (now - timedelta(seconds=5)).isoformat(),
        }))
        monkeypatch.setattr(oc, "STATE_PATH", journal)
        peer.record_shadow_response("az06-demo", "heartbeat", {"edge_sequence": 1}, {
            "az06_node_id": "az06-demo", "authority": "descriptive_only", "enforcement_applied": False,
            "status": "ok", "responded_at": now.isoformat(), "result": {"node_id": "az06-demo", "edge_sequence": 1},
        })
        # The gateway is current, the model is disabled, and Knowledge is unreachable.
        def publish():
            state = json.loads(web.STATE_PATH.read_text())
            mio = envelope()
            mio["completed_at"] = datetime.now(timezone.utc).isoformat()
            mio["knowledge_analysis"]["status"] = "unavailable"
            state.update(snapshot_epoch=time.time(), mio_auxiliary=mio)
            web.STATE_PATH.write_text(json.dumps(state))

        publish()
        yield publish, token_file
    finally:
        fixture.tearDown()


def test_simultaneous_statuses_from_authenticated_bundle(mixed_observations):
    client = web.app.test_client()
    assert client.get(BUNDLE).status_code in (401, 403)
    response = client.get(BUNDLE, headers=VIEWER)
    assert response.status_code == 200
    data = response.get_json()
    assert data["opencanary_redirect"]["status"] == "expired"
    assert data["knowledge_advisory"]["status"] == "unavailable"
    assert data["mio_reasoning"]["status"] == "deterministic_only"
    assert data["deception_az06"]["peer"]["status"] == "shadow"
    assert data["deception_az06"]["peer"]["live_confirmed"] is False
    assert data["health"]["stale_flags"]["snapshot"] is False


@pytest.mark.parametrize(("lang", "width", "denied"), [("en", 1440, "Check credentials"), ("ja", 390, "認証を確認")])
def test_field_view_mixed_sources_and_revocation(mixed_observations, lang, width, denied):
    playwright = pytest.importorskip("playwright.sync_api")
    chromium = shutil.which("chromium")
    if not chromium:
        pytest.skip("Chromium is required for this browser fixture")
    publish, token_file = mixed_observations
    with playwright.sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=chromium, args=["--no-sandbox"])
        try:
            page = browser.new_page(viewport={"width": width, "height": 900})
            errors, api = [], []
            page.on("pageerror", lambda error: errors.append(str(error)))

            def dispatch(route):
                path = route.request.url.removeprefix("http://sentinel.test")
                if path.startswith("/api/"):
                    api.append(path.split("?")[0])
                    if path.startswith("/api/dashboard/bundle?"):
                        publish()
                response = web.app.test_client().get(path, headers=route.request.headers)
                route.fulfill(status=response.status_code, body=b"".join(response.response), content_type=response.content_type)
                response.close()

            page.route("http://sentinel.test/**", dispatch)
            page.goto(f"http://sentinel.test/sentinel?lang={lang}&token=fixture-viewer#loop")
            page.locator("#local-open-canary").get_by_text("local-decision-01", exact=True).wait_for()
            assert "az06-demo" in page.locator("#az06-peer").inner_text()
            knowledge_status = "Knowledge unavailable" if lang == "en" else "Knowledge を利用できません"
            assert knowledge_status in page.locator("#sentinelKnowledgeAdvisory").inner_text()
            assert page.locator("#conn").inner_text() in ("Current", "最新")
            assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
            page.locator("#tab-mio").click()
            page.locator("#mioReasoning summary").press("Enter")
            assert "A confirmed manual request excludes automation." in page.locator("#mioReasoning").inner_text()
            assert set(api) == {"/api/dashboard/bundle"}
            with page.expect_response(lambda r: "/api/decision-trace?" in r.url) as trace:
                page.locator("#mioReasoning button").press("Enter")
            assert trace.value.status == 200
            assert "mio_history" in trace.value.json()
            token_file.write_text('{"tokens":[{"token":"replacement","role":"viewer"}]}')
            page.locator("#conn").get_by_text(denied, exact=True).wait_for()
            text = page.locator("#panels").text_content()
            for private in ("az06-demo", "local-decision-01", "Check automation."):
                assert private not in text
            assert not errors
        finally:
            browser.close()
