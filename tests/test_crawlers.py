import json

import pytest
import requests

from crawlers import api_crawler, dumb_crawler, intel_harvester, spa_path_crawler
from tcv.redaction import redact_secret


def test_spa_links_are_same_origin_and_tokens_are_removed():
    root = "http://alphaexamplealpha.onion/?path=/"
    html = """
    <a href="/?path=/Reports&token=secret">reports</a>
    <a href="http://otherexample.onion/?path=/Elsewhere">other</a>
    """
    links = spa_path_crawler.extract_path_links(html, root, root, "token")
    assert links == ["http://alphaexamplealpha.onion/?path=%2FReports"]
    assert "secret" not in links[0]


def test_spa_generated_curl_uses_environment_placeholder():
    command = spa_path_crawler.build_curl_command(
        "http://alphaexamplealpha.onion/?path=%2Freport.zip",
        "report.zip",
        True,
        "both",
        "socks5h://localhost:9050",
        "token",
    )
    assert "${TCV_JWT_TOKEN}" in command
    assert "Bearer ${TCV_JWT_TOKEN}" in command


def test_api_query_helpers_remove_live_tokens():
    url = "http://alphaexamplealpha.onion/api?view=list&token=secret"
    clean = api_crawler.normalized_endpoint(url, "token")
    assert clean == "http://alphaexamplealpha.onion/api?view=list"
    assert "secret" not in clean


def test_api_extracts_directory_and_file_records():
    patterns = api_crawler.compile_patterns([(1, "payroll")], "literal")
    options = {
        "dir_keys": ["directories"],
        "file_keys": ["files"],
        "name_keys": ["name"],
        "path_keys": ["path"],
        "type_key": "type",
        "directory_types": {"directory"},
        "file_types": {"file"},
    }
    data = {
        "directories": [{"name": "Finance", "path": "/Finance"}],
        "files": [{"name": "payroll.xlsx", "path": "/Finance/payroll.xlsx"}],
    }
    directories, files = api_crawler.extract_api_records(data, "/", patterns, options)
    assert [record["path"] for record in directories] == ["/Finance"]
    assert any(record["path"] == "/Finance/payroll.xlsx" for record in files)


def test_open_directory_parser_stays_on_origin():
    html = """
    <h1>Index of /files/</h1>
    <a href="../">Parent Directory</a>
    <a href="reports/">reports/</a>
    <a href="report.zip">report.zip</a>
    <a href="https://other.test/leak.zip">external</a>
    """
    directories, files, reason = dumb_crawler.parse_index_links(
        html,
        "https://example.test/files/",
        "https://example.test/files/",
        True,
    )
    assert reason == ""
    assert [item["url"] for item in directories] == ["https://example.test/files/reports/"]
    assert [item["url"] for item in files] == ["https://example.test/files/report.zip"]


def test_intel_harvester_extracts_and_deduplicates_actor_indicators():
    findings = []
    seen = set()
    text = "Contact analyst@example.org or analyst [at] example [dot] org."
    intel_harvester.harvest_indicators(text, "https://example.test/post", 40, 2000, findings, seen)
    emails = [item for item in findings if item["type"] == "email"]
    assert len(emails) == 1
    assert emails[0]["normalized"] == "analyst@example.org"


LIVE_TOKEN = "eyJhbGciOiJub25l.eyJzdWIiOiJ0ZXN0In0.live-test_signature"


class CannedAdapter(requests.adapters.BaseAdapter):
    """Answer every request in process with one canned response.

    A linked route, recognised by ``sid`` in its URL, answers with ``route_type`` if one is given.
    """

    def __init__(self, status, content_type, body, route_type=None):
        super().__init__()
        self.canned = (status, content_type, body)
        self.route_type = route_type

    def send(self, request, **kwargs):
        response = requests.Response()
        response.status_code, content_type, body = self.canned
        if self.route_type and "sid=" in request.url:
            content_type = self.route_type
        response.headers["Content-Type"] = content_type
        response._content, response._content_consumed = body.encode(), True
        response.url = request.url
        response.request = request
        return response

    def close(self):
        pass


def crawl_canned(module, auth_mode, tmp_path, *canned, extra=()):
    patterns = tmp_path / "patterns.txt"
    patterns.write_text("regex:[^\"'<]*payroll[^\"'<]*\n")
    parser = module.build_parser()
    args = parser.parse_args(
        ["-u", "http://example.onion/?path=/", "-t", LIVE_TOKEN, "-w", str(patterns)]
        + ["-o", str(tmp_path / "out.json"), "--auth-mode", auth_mode, "--delay", "0", *extra]
    )
    session = module.build_session(parser, args)
    session.mount("http://", CannedAdapter(*canned))
    return module.crawl(args, session)


@pytest.mark.parametrize("auth_mode", ["header", "query", "both"])
@pytest.mark.parametrize("module", [spa_path_crawler, api_crawler])
def test_token_stays_out_of_recorded_errors(module, auth_mode, tmp_path, capsys):
    result = crawl_canned(module, auth_mode, tmp_path, 500, "text/html", "")
    assert len(result["errors"]) == 1
    assert "500" in result["errors"][0]["error"]
    assert LIVE_TOKEN not in json.dumps(result) + capsys.readouterr().out


@pytest.mark.parametrize(
    "module, content_type, body",
    [
        (spa_path_crawler, "text/html", '<a href="/download/payroll.zip?token={0}">payroll.zip</a>'),
        (
            api_crawler,
            "application/json",
            '{{"files": [{{"name": "payroll.zip", "url": "http://example.onion/payroll.zip?token={0}"}}]}}',
        ),
    ],
)
def test_token_echoed_by_the_target_stays_out_of_findings(module, content_type, body, tmp_path, capsys):
    result = crawl_canned(module, "query", tmp_path, 200, content_type, body.format(LIVE_TOKEN))
    assert result["matches"]
    assert LIVE_TOKEN not in json.dumps(result) + capsys.readouterr().out


SPA_ROUTE = '<a href="/?path=/Reports&sid={0}">Reports</a>'
API_ROUTE = '{{"directories": [{{"path": "/Finance?sid={0}"}}]}}'


@pytest.mark.parametrize(
    "module, body, route_type, line",
    [
        (
            spa_path_crawler,
            SPA_ROUTE,
            "text/html",
            "[*] Crawling: http://example.onion/?path=%2FReports&sid=[REDACTED]",
        ),
        (
            spa_path_crawler,
            SPA_ROUTE,
            "application/pdf",
            "[*] Skipping non-HTML route: http://example.onion/?path=%2FReports&sid=[REDACTED] (application/pdf)",
        ),
        (api_crawler, API_ROUTE, "application/json", "[*] Querying rest: /Finance?sid=[REDACTED]"),
    ],
)
def test_token_under_another_parameter_stays_off_the_console(module, body, route_type, line, tmp_path, capsys):
    result = crawl_canned(module, "query", tmp_path, 200, "text/html", body.format(LIVE_TOKEN), route_type)
    output = capsys.readouterr().out
    assert line in output.splitlines()
    assert LIVE_TOKEN not in json.dumps(result) + output


@pytest.mark.parametrize(
    "module, option, given, field, recorded",
    [
        (
            spa_path_crawler,
            "--url",
            "http://example.onion/?path=/&sid=" + LIVE_TOKEN,
            "target",
            "http://example.onion/?path=%2F&sid=[REDACTED]",
        ),
        (
            api_crawler,
            "--url",
            "http://example.onion/api/list?sid=" + LIVE_TOKEN,
            "target_api",
            "http://example.onion/api/list?sid=[REDACTED]",
        ),
        (api_crawler, "--root-path", "/Finance?sid=" + LIVE_TOKEN, "root_path", "/Finance?sid=[REDACTED]"),
    ],
)
def test_token_in_the_start_address_stays_out_of_the_json(module, option, given, field, recorded, tmp_path, capsys):
    result = crawl_canned(module, "header", tmp_path, 200, "text/html", "{}", extra=[option, given])
    assert result[field] == recorded
    assert LIVE_TOKEN not in json.dumps(result) + capsys.readouterr().out


@pytest.mark.parametrize("before, inside, after", [("", "", "\r"), ("", "", "\n"), ("", "\n", ""), ("\ufeff", "", "\r")])
@pytest.mark.parametrize("module", [spa_path_crawler, api_crawler])
def test_token_with_a_stray_line_break_stays_out_of_errors(module, before, inside, after, tmp_path, capsys):
    """The HTTP library refuses such a header before any request and quotes it, escaped, in its error."""
    head, tail = LIVE_TOKEN[:30], LIVE_TOKEN[30:]
    given = before + head + inside + tail + after
    result = crawl_canned(module, "header", tmp_path, 200, "text/html", "{}", extra=["--token", given])
    assert "[REDACTED]" in result["errors"][0]["error"]
    output = json.dumps(result) + capsys.readouterr().out
    assert head not in output and tail not in output


def test_redact_secret_covers_url_encoded_forms():
    value = {"plain": "a+b/c=", "encoded": ["x?t=a%2Bb%2Fc%3D"], "count": 3}
    assert redact_secret(value, "a+b/c=") == {"plain": "[REDACTED]", "encoded": ["x?t=[REDACTED]"], "count": 3}
    assert redact_secret(value, " a+b/c=\r\n") == redact_secret(value, "a+b/c=")
    assert redact_secret(value, None) == value
