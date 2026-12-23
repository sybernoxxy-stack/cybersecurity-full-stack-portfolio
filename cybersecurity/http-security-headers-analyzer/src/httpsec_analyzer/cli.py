"""Command-line interface for HTTP security assessment."""

import argparse
import logging
import sys
from pathlib import Path

import yaml

from httpsec_analyzer.headers import assess_headers
from httpsec_analyzer.remediation import generate_remediation_plan
from httpsec_analyzer.reporting import (
    build_report_data,
    write_csv_report,
    write_html_report,
    write_json_report,
)
from httpsec_analyzer.risk_engine import calculate_risk
from httpsec_analyzer.scanner import scan_target


def load_config(config_path: str) -> dict:
    """Load and validate scanner configuration."""

    path = Path(config_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Configuration file not found: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        config = yaml.safe_load(file) or {}

    if not isinstance(config, dict):
        raise ValueError("Configuration must be a YAML mapping.")

    scanner = config.get("scanner", {})

    if not isinstance(scanner, dict):
        raise ValueError("Scanner configuration must be a mapping.")

    return config


def configure_logging(config: dict) -> None:
    """Configure application logging."""

    logging_config = config.get("logging", {})

    level_name = str(
        logging_config.get("level", "INFO")
    ).upper()

    level = getattr(logging, level_name, None)

    if not isinstance(level, int):
        raise ValueError("Invalid logging level in configuration.")

    log_file = Path(
        logging_config.get("file", "httpsec_analyzer.log")
    )

    log_file.parent.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler(log_file, encoding="utf-8"),
            logging.StreamHandler(sys.stderr),
        ],
        force=True,
    )


def main() -> int:
    """Run the command-line assessment."""

    parser = argparse.ArgumentParser(
        description="HTTP Security Headers Analyzer"
    )

    parser.add_argument(
        "target",
        help="Authorized HTTP or HTTPS target URL",
    )

    parser.add_argument(
        "--config",
        default="config/default.yaml",
        help="Path to YAML configuration file",
    )

    parser.add_argument(
        "--output",
        default=None,
        help="Optional report output directory",
    )

    args = parser.parse_args()

    try:
        config = load_config(args.config)
        configure_logging(config)

        logging.info("Starting HTTP security assessment.")

        scanner_config = config.get("scanner", {})

        result = scan_target(args.target, scanner_config)

        if result.headers:
            analysis_config = config.get("analysis", {})

            findings = assess_headers(result.headers)

            enabled_checks = {
                "hsts": "strict-transport-security",
                "csp": "content-security-policy",
                "x_content_type_options": "x-content-type-options",
                "x_frame_options": "x-frame-options",
                "referrer_policy": "referrer-policy",
                "permissions_policy": "permissions-policy",
            }

            for option, header_name in enabled_checks.items():
                if not analysis_config.get(
                    f"check_{option}",
                    True,
                ):
                    findings = [
                        finding
                        for finding in findings
                        if finding.header.lower() != header_name
                    ]

            result.findings = findings

            score, level = calculate_risk(findings)

            result.risk_score = score
            result.risk_level = level

        remediation_plan = generate_remediation_plan(
            result.findings
        )

        report_data = build_report_data(
            result,
            remediation_plan,
        )

        output_directory = Path(
            args.output
            or config.get("reporting", {}).get(
                "output_directory",
                "reports",
            )
        )

        output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        report_formats = config.get(
            "reporting", {}
        ).get("formats", ["json", "csv", "html"])

        safe_target = (
            result.final_url or result.target_url
        )

        from urllib.parse import urlparse

        hostname = urlparse(safe_target).hostname or "target"
        safe_name = "".join(
            char if char.isalnum() or char in ".-_" else "_"
            for char in hostname
        )

        for report_format in report_formats:
            report_format = str(report_format).lower()

            if report_format == "json":
                write_json_report(
                    report_data,
                    output_directory / f"{safe_name}_report.json",
                )

            elif report_format == "csv":
                write_csv_report(
                    result,
                    output_directory / f"{safe_name}_findings.csv",
                )

            elif report_format == "html":
                write_html_report(
                    report_data,
                    output_directory / f"{safe_name}_report.html",
                )

            else:
                logging.warning(
                    "Unsupported report format: %s",
                    report_format,
                )

        logging.info("Assessment completed.")

        print(f"Target: {result.target_url}")
        print(f"Risk score: {result.risk_score}/100")
        print(f"Risk level: {result.risk_level}")
        print(f"Findings: {len(result.findings)}")
        print(f"Reports: {output_directory.resolve()}")

        if result.errors:
            for error in result.errors:
                print(f"ERROR: {error}", file=sys.stderr)

            return 1

        return 0

    except (ValueError, FileNotFoundError) as exc:
        print(f"Configuration or input error: {exc}", file=sys.stderr)
        return 2

    except Exception:
        logging.exception("Unexpected assessment failure.")
        print(
            "Assessment failed. Check the log for details.",
            file=sys.stderr,
        )
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
