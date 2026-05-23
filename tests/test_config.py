"""Tests for scanner.config and the CLI override behavior."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from scanner.cli import cli
from scanner.config import (
    ConfigError,
    build_target,
    load_config,
    resolve_output_path,
    write_template,
)

SAMPLE_YAML = """\
target: https://api.example.com
auth_token: ${TEST_TOKEN}
auth_header: Authorization
rate_limit_rps: 2.0
scope:
  - api.example.com
  - admin.example.com
excluded_paths:
  - /api/v1/internal
test_user_ids:
  - "1001"
  - "1002"
modules:
  - phi_leakage
  - idor
output:
  format: json
  path: ./reports/{date}-{target_host}.json
"""


def test_load_config_with_env_interpolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEST_TOKEN", "secret-value-123")
    cfg_file = tmp_path / "h.yaml"
    cfg_file.write_text(SAMPLE_YAML)

    cfg = load_config(cfg_file)

    assert cfg["target"] == "https://api.example.com"
    assert cfg["auth_token"] == "secret-value-123"
    assert cfg["rate_limit_rps"] == 2.0
    assert cfg["scope"] == ["api.example.com", "admin.example.com"]
    assert cfg["modules"] == ["phi_leakage", "idor"]


def test_missing_env_var_raises_clear_error(tmp_path: Path) -> None:
    cfg_file = tmp_path / "h.yaml"
    cfg_file.write_text("target: ${ABSOLUTELY_NOT_SET_XYZ_999}")

    with pytest.raises(ConfigError, match="ABSOLUTELY_NOT_SET_XYZ_999"):
        load_config(cfg_file)


def test_build_target_from_config_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEST_TOKEN", "secret-value-123")
    cfg_file = tmp_path / "h.yaml"
    cfg_file.write_text(SAMPLE_YAML)

    cfg = load_config(cfg_file)
    target = build_target(
        config=cfg,
        target_url=None,
        auth_token=None,
        auth_header=None,
        rate_limit_rps=None,
        scope=None,
        excluded_paths=None,
        test_user_ids=None,
    )

    assert target.url == "https://api.example.com"
    assert target.auth_token == "secret-value-123"
    assert target.rate_limit_rps == 2.0
    assert target.scope == ["api.example.com", "admin.example.com"]
    assert target.excluded_paths == ["/api/v1/internal"]
    assert target.test_user_ids == ["1001", "1002"]


def test_build_target_cli_overrides_config() -> None:
    config = {
        "target": "https://from-config.example.com",
        "rate_limit_rps": 1.0,
        "auth_token": "config-token",
    }
    target = build_target(
        config=config,
        target_url="https://from-cli.example.com",
        auth_token=None,
        auth_header=None,
        rate_limit_rps=None,
        scope=None,
        excluded_paths=None,
        test_user_ids=None,
    )

    # CLI-provided target wins
    assert target.url == "https://from-cli.example.com"
    # CLI didn't provide these, so config values are used
    assert target.rate_limit_rps == 1.0
    assert target.auth_token == "config-token"


def test_build_target_cli_rate_limit_overrides_config() -> None:
    config = {"target": "https://example.com", "rate_limit_rps": 1.0}
    target = build_target(
        config=config,
        target_url=None,
        auth_token=None,
        auth_header=None,
        rate_limit_rps=7.5,
        scope=None,
        excluded_paths=None,
        test_user_ids=None,
    )

    assert target.rate_limit_rps == 7.5


def test_build_target_requires_target() -> None:
    with pytest.raises(ConfigError, match="target"):
        build_target(
            config={},
            target_url=None,
            auth_token=None,
            auth_header=None,
            rate_limit_rps=None,
            scope=None,
            excluded_paths=None,
            test_user_ids=None,
        )


def test_resolve_output_path_substitutes_placeholders() -> None:
    out = resolve_output_path(
        "./reports/{date}-{target_host}.html",
        "https://api.example-health.com:8443/v1",
    )
    s = str(out)
    assert "api.example-health.com" in s
    assert s.endswith(".html")


def test_write_template_creates_file(tmp_path: Path) -> None:
    target = tmp_path / "healthsecure.yaml"
    written = write_template(target)
    assert written == target
    assert target.exists()
    text = target.read_text()
    assert "target:" in text
    # Refuses to overwrite
    with pytest.raises(ConfigError, match="already exists"):
        write_template(target)


def test_cli_dry_run_uses_cli_target_over_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEST_TOKEN", "x")
    cfg_file = tmp_path / "h.yaml"
    cfg_file.write_text(
        "target: https://from-config.example.com\nrate_limit_rps: 1.0\n"
    )

    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "scan",
            "--config", str(cfg_file),
            "--target", "https://from-cli.example.com",
            "--dry-run",
        ],
    )

    assert result.exit_code == 0, f"CLI failed: {result.output}"
    # Dry-run prints the resolved target — CLI value must win
    assert "https://from-cli.example.com" in result.output
    assert "https://from-config.example.com" not in result.output
