"""A crawl that promises to stay on its origin must not leave it by redirect."""

import json
import sys

import pytest
import requests

from crawlers import api_crawler, dumb_crawler, intel_harvester, spa_path_crawler
from tools import abyssal_mapper

SEED = "http://example.onion/start/?path=/"
CRAWLERS = [spa_path_crawler, api_crawler, dumb_crawler, intel_harvester]
LIVE_TOOLS = [*CRAWLERS, abyssal_mapper]


@pytest.fixture
def run_live(tmp_path, monkeypatch):
    """Run a tool whose seed redirects to ``location``; return its JSON and the URLs requested."""

    def run(module, location, *extra):
        requested = []

        def send(adapter, request, **kwargs):
            requested.append(request.url)
            response = requests.Response()
            response.url, response.request = request.url, request
            response.status_code = 302 if len(requested) == 1 else 200
            response._content, response._content_consumed = b"{}", True
            response.headers["Content-Type"] = "text/html"
            if len(requested) == 1:
                response.headers["Location"] = location
            return response

        monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
        out = tmp_path / "out.json"
        argv = ["tool", "--url", SEED, "--output", str(out), *extra]
        if module in (spa_path_crawler, api_crawler):
            (tmp_path / "patterns.txt").write_text("report\n")
            argv += ["--wordlist", str(tmp_path / "patterns.txt")]
        if module is abyssal_mapper:
            argv += ["--graphml", str(tmp_path / "out.graphml")]
        monkeypatch.setattr(sys, "argv", argv)
        module.main()
        return json.loads(out.read_text()), requested

    return run


@pytest.mark.parametrize("location", ["http://elsewhere.test/landed", "//elsewhere.test/landed"])
@pytest.mark.parametrize("module", LIVE_TOOLS)
def test_off_scope_redirect_is_recorded_and_never_requested(module, location, run_live):
    result, requested = run_live(module, location)
    assert len(requested) == 1
    assert "http://elsewhere.test/landed" in result["errors"][0]["error"]


@pytest.mark.parametrize("module", LIVE_TOOLS)
def test_redirect_within_scope_is_still_followed(module, run_live):
    result, requested = run_live(module, "/landed")
    assert requested[1] == "http://example.onion/landed"
    assert result["errors"] == []


@pytest.mark.parametrize("module", [intel_harvester, abyssal_mapper])
def test_include_external_still_follows_redirects_anywhere(module, run_live):
    result, requested = run_live(module, "http://elsewhere.test/landed", "--include-external")
    assert requested[1] == "http://elsewhere.test/landed"
    assert result["errors"] == []


def test_mapper_host_allow_list_also_binds_redirects(run_live):
    extra = ["--include-external", "--allowed-host", "example.onion"]
    result, requested = run_live(abyssal_mapper, "http://elsewhere.test/landed", *extra)
    assert len(requested) == 1
    assert len(result["errors"]) == 1
