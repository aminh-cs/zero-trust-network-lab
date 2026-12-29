import json
import subprocess
import sys


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "zero_trust_lab", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_default_request_is_allowed():
    result = run_cli()

    assert result.returncode == 0
    decision = json.loads(result.stdout)
    assert decision["allowed"] is True
    assert decision["policy_id"] == "ZT-ALLOW"


def test_cli_denies_analyst_write_request():
    result = run_cli("--role", "analyst", "--action", "write")

    assert result.returncode == 0
    decision = json.loads(result.stdout)
    assert decision["allowed"] is False
    assert decision["policy_id"] == "ZT-005"


def test_cli_denies_unmanaged_device():
    result = run_cli("--unmanaged-device")

    assert result.returncode == 0
    decision = json.loads(result.stdout)
    assert decision["allowed"] is False
    assert decision["policy_id"] == "ZT-002"


def test_cli_audit_output_contains_timestamp_and_identity():
    result = run_cli("--audit")

    assert result.returncode == 0
    event = json.loads(result.stdout)
    assert "timestamp" in event
    assert event["subject_id"] == "demo-user"
    assert event["allowed"] is True


def test_cli_audit_records_restricted_resource_denial():
    result = run_cli(
        "--resource",
        "incident-reports",
        "--audit",
    )

    assert result.returncode == 0
    event = json.loads(result.stdout)
    assert event["allowed"] is False
    assert event["policy_id"] == "ZT-007"
    assert event["sensitivity"] == "restricted"


def test_cli_writes_audit_log(tmp_path):
    log_path = tmp_path / "audit.jsonl"

    result = run_cli("--audit-log", str(log_path))

    assert result.returncode == 0
    records = log_path.read_text(encoding="utf-8").splitlines()
    assert len(records) == 1

    event = json.loads(records[0])
    assert event["allowed"] is True
    assert event["subject_id"] == "demo-user"


def test_cli_logs_denied_requests(tmp_path):
    log_path = tmp_path / "audit.jsonl"

    result = run_cli(
        "--role",
        "analyst",
        "--action",
        "write",
        "--audit-log",
        str(log_path),
    )

    assert result.returncode == 0
    event = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
    assert event["allowed"] is False
    assert event["policy_id"] == "ZT-005"


def test_cli_trace_shows_all_checks_for_allowed_request():
    import json
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-m", "zero_trust_lab", "--trace"],
        capture_output=True,
        text=True,
        check=True,
    )

    output = json.loads(result.stdout)

    assert output["allowed"] is True
    assert len(output["checks"]) == 7
    assert all(check["passed"] for check in output["checks"])


def test_cli_trace_stops_at_first_failed_check():
    import json
    import subprocess
    import sys

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "zero_trust_lab",
            "--unmanaged-device",
            "--trace",
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    output = json.loads(result.stdout)

    assert output["allowed"] is False
    assert output["policy_id"] == "ZT-002"
    assert output["checks"] == [
        {"check": "authentication", "passed": True},
        {"check": "device_management", "passed": False},
    ]


def test_cli_report_explains_denied_request():
    result = run_cli(
        "--role",
        "analyst",
        "--resource",
        "incident-reports",
        "--action",
        "read",
        "--report",
    )

    assert result.returncode == 0
    assert "ACCESS DECISION REPORT" in result.stdout
    assert "Decision: DENIED" in result.stdout
    assert "Policy ID: ZT-007" in result.stdout
    assert "restricted_resource_role" in result.stdout
    assert "not authorized" in result.stdout


def test_cli_report_explains_allowed_request():
    result = run_cli(
        "--role",
        "admin",
        "--resource",
        "incident-reports",
        "--action",
        "read",
        "--report",
    )

    assert result.returncode == 0
    assert "ACCESS DECISION REPORT" in result.stdout
    assert "Decision: ALLOWED" in result.stdout
    assert "Policy ID: ZT-ALLOW" in result.stdout
    assert "Failed security check:" not in result.stdout


def test_cli_without_report_preserves_json_output():
    result = run_cli()

    assert result.returncode == 0

    output = json.loads(result.stdout)

    assert output["allowed"] is True
    assert output["policy_id"] == "ZT-ALLOW"
    assert "reason" in output


def test_cli_analyst_cannot_downgrade_restricted_resource():
    # Regression test: previously the requester asserted sensitivity
    # and the CLI defaulted to "internal", so this request was allowed.
    # Sensitivity now comes from the registry, where incident-reports
    # is restricted, and there is no flag to lower it.
    result = run_cli("--role", "analyst", "--resource", "incident-reports")

    assert result.returncode == 0
    decision = json.loads(result.stdout)
    assert decision["allowed"] is False
    assert decision["policy_id"] == "ZT-007"
    assert decision["sensitivity"] == "restricted"


def test_cli_sensitivity_flag_no_longer_exists():
    result = run_cli(
        "--resource",
        "incident-reports",
        "--sensitivity",
        "internal",
    )

    assert result.returncode != 0
    assert "unrecognized arguments" in result.stderr


def test_cli_unknown_resource_is_denied():
    result = run_cli("--role", "admin", "--resource", "not-registered")

    assert result.returncode == 0
    decision = json.loads(result.stdout)
    assert decision["allowed"] is False
    assert decision["policy_id"] == "ZT-006"


def test_cli_report_and_trace_both_appear():
    result = run_cli("--report", "--trace")

    assert result.returncode == 0
    assert "ACCESS DECISION REPORT" in result.stdout
    assert "Decision: ALLOWED" in result.stdout
    assert "Policy checks:" in result.stdout
    assert "- authentication: passed" in result.stdout
    assert "- resource_registry: passed" in result.stdout
    assert "- explicit_permission: passed" in result.stdout


def test_cli_report_and_trace_show_failed_check():
    result = run_cli("--unmanaged-device", "--report", "--trace")

    assert result.returncode == 0
    assert "Decision: DENIED" in result.stdout
    assert "- authentication: passed" in result.stdout
    assert "- device_management: FAILED" in result.stdout
