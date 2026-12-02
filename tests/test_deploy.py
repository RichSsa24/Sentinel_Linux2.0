"""Deployment files agree with the code they run.

The supervisors (Docker Compose, systemd) must wait out the worst-case
graceful shutdown before SIGKILL, or the buffered events and undelivered
notifications they would cut off are lost; both must start the server
through `sentinel serve`, whose hardening (no proxy headers, no server
header, the app's own logging) the tests in test_cli.py pin.
"""

from __future__ import annotations

import configparser
import inspect
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from sentinel.alerting.manager import AlertManager
from sentinel.storage import Database
from tests.conftest import make_api_settings

_DEPLOY = Path(__file__).resolve().parent.parent / "deploy"


def _unit() -> configparser.RawConfigParser:
    parser = configparser.RawConfigParser(strict=False)
    parser.optionxform = str  # type: ignore[assignment,method-assign]  # keys are case-sensitive
    parser.read(_DEPLOY / "systemd" / "sentinel.service", encoding="utf-8")
    return parser


def _seconds(value: str) -> float:
    match = re.fullmatch(r"(\d+)(s?)", value.strip())
    assert match, f"unsupported duration {value!r}"
    return float(match.group(1))


def _worst_case_shutdown_s() -> float:
    """The write in flight and the final write, the alert drain, then closing the pool."""
    drain = inspect.signature(AlertManager.aclose).parameters["drain_timeout"].default
    dispose = inspect.signature(Database.dispose).parameters["max_wait"].default
    writes = 2 * make_api_settings().persist_write_timeout_seconds
    return writes + float(drain) + float(dispose)


def test_supervisors_wait_out_a_worst_case_shutdown() -> None:
    budget = _worst_case_shutdown_s()
    compose = yaml.safe_load((_DEPLOY / "docker-compose.yml").read_text("utf-8"))
    assert _seconds(compose["services"]["sentinel"]["stop_grace_period"]) > budget
    assert _seconds(_unit()["Service"]["TimeoutStopSec"]) > budget


def test_the_unit_runs_the_hardened_server_and_restarts_it() -> None:
    service = _unit()["Service"]
    assert service["ExecStart"].endswith("/sentinel serve --host 127.0.0.1 --port 8000")
    assert "alembic upgrade head" in service["ExecStartPre"]
    assert service["Restart"] == "always"  # the pipeline's on_fatal exits for a restart
    assert service["NoNewPrivileges"] == "yes"
    assert service["CapabilityBoundingSet"] == ""
    assert service["UMask"] == "0077"


_DIGEST_PINNED = re.compile(r":[\w.-]+@sha256:[0-9a-f]{64}$")


def test_third_party_images_are_pinned_by_tag_and_digest() -> None:
    # A tag can be re-pointed at different content; a digest cannot. The
    # tag stays for humans and for Dependabot.
    compose = yaml.safe_load((_DEPLOY / "docker-compose.yml").read_text("utf-8"))
    pulled = {
        name: service["image"]
        for name, service in compose["services"].items()
        if "build" not in service
    }
    dockerfile = (_DEPLOY / "docker" / "Dockerfile").read_text("utf-8")
    bases = [line.split()[1] for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert set(pulled) == {"postgres", "prometheus", "grafana"}
    assert len(bases) == 3
    unpinned = [ref for ref in [*pulled.values(), *bases] if not _DIGEST_PINNED.search(ref)]
    assert unpinned == []


def test_the_systemd_env_template_keeps_the_units_paths() -> None:
    # Regression: the documented install copied the repository's .env.example,
    # whose relative SQLite URL overrode the unit's (EnvironmentFile wins over
    # Environment=) and pointed into the read-only /opt/sentinel: the schema
    # migration failed and the unit never started.
    template = (_DEPLOY / "systemd" / "sentinel.env.example").read_text("utf-8")
    active = {line.split("=", 1)[0] for line in template.splitlines() if re.match(r"[A-Z]", line)}
    assert active == {"SENTINEL_ENV", "SENTINEL_API_KEY", "SENTINEL_LOG_FORMAT"}
    runbook = (_DEPLOY.parent / "docs" / "OPERATIONS.md").read_text("utf-8")
    assert (
        "install -m 0600 deploy/systemd/sentinel.env.example /etc/sentinel/sentinel.env" in runbook
    )
    assert "install -m 0600 .env.example /etc/sentinel" not in runbook


@pytest.mark.parametrize(("event", "expected"), [("pipeline.stopped", 0), ("pipeline.started", 1)])
def test_smoke_checks_the_shutdown_event_in_long_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event: str, expected: int
) -> None:
    # Stub the two external services, letting the actual smoke script inspect
    # a stream longer than a pipe buffer with the event near the beginning.
    stubs = tmp_path / "smoke-stubs.sh"
    stubs.write_text(
        """\
docker() {
    case "$1" in
        run) echo '10001:10001' ;;
        inspect) echo 0 ;;
        logs) printf '{"event":"%s"}\\n' "$SMOKE_EVENT"; seq 1 100000 ;;
    esac
}
curl() {
    case "$*" in
        *http_code*) echo 401 ;;
        *metrics*) cat >/dev/null; echo 'sentinel_queue_depth 0' ;;
    esac
}
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("BASH_ENV", str(stubs))
    monkeypatch.setenv("SMOKE_EVENT", event)
    script = _DEPLOY.parent / "scripts" / "smoke_test_image.sh"
    result = subprocess.run(  # noqa: S603 — fixed repository script and arguments
        [str(script), "test-image"], capture_output=True, text=True, timeout=10, check=False
    )
    assert result.returncode == expected, result.stderr
    assert ("pipeline did not drain" in result.stderr) == (expected != 0)
