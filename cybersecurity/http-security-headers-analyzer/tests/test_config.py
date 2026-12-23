"""Tests for configuration loading and validation."""

import pytest
import yaml

from httpsec_analyzer.cli import load_config


def test_load_valid_configuration(tmp_path):
    config_file = tmp_path / "config.yaml"

    config_file.write_text(
        yaml.safe_dump({
            "scanner": {
                "timeout": 10,
                "max_redirects": 5,
                "verify_tls": True,
            },
            "reporting": {
                "formats": ["json", "html"],
            },
        }),
        encoding="utf-8",
    )

    config = load_config(str(config_file))

    assert config["scanner"]["timeout"] == 10
    assert config["scanner"]["verify_tls"] is True


def test_missing_configuration_file_is_rejected(tmp_path):
    missing_file = tmp_path / "missing.yaml"

    with pytest.raises(FileNotFoundError):
        load_config(str(missing_file))


def test_invalid_yaml_mapping_is_rejected(tmp_path):
    config_file = tmp_path / "config.yaml"

    config_file.write_text(
        "- item-one\n- item-two\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        load_config(str(config_file))


def test_empty_configuration_returns_empty_mapping(tmp_path):
    config_file = tmp_path / "config.yaml"

    config_file.write_text("", encoding="utf-8")

    config = load_config(str(config_file))

    assert config == {}


def test_invalid_scanner_section_is_rejected(tmp_path):
    config_file = tmp_path / "config.yaml"

    config_file.write_text(
        "scanner:\n  - invalid-item\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        load_config(str(config_file))
