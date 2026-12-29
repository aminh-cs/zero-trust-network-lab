import argparse
import json
from dataclasses import asdict

from .audit import audit_event_to_json, create_audit_event
from .audit_log import append_audit_event
from .models import AccessRequest, Device, Identity, Resource
from .policy import evaluate_access, get_default_policy_config
from .policy_config import PolicyConfigError, load_policy_config
from .reporting import explain_decision


def format_trace(decision: object) -> str:
    """Format the policy check trace as human-readable text."""
    lines = ["Policy checks:"]
    for check in decision.checks:  # type: ignore[attr-defined]
        result = "passed" if check.passed else "FAILED"
        lines.append(f"- {check.check}: {result}")
    return "\n".join(lines)


def format_report(report: object, include_trace: bool = False) -> str:
    """Format an access report as human-readable text."""
    explanation = report.explanation  # type: ignore[attr-defined]
    decision = report.decision  # type: ignore[attr-defined]

    status = "ALLOWED" if decision.allowed else "DENIED"

    lines = [
        "ACCESS DECISION REPORT",
        "=" * 40,
        "",
        f"Decision: {status}",
        f"Policy ID: {explanation.policy_id}",
        "",
        "Explanation:",
        explanation.summary,
    ]

    if explanation.failed_check:
        lines.extend(
            [
                "",
                "Failed security check:",
                explanation.failed_check,
                "",
                "Reason:",
                explanation.failed_check_reason,
            ]
        )

    if include_trace:
        lines.extend(["", format_trace(decision)])

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Simulate a Zero Trust access-control decision."
    )

    parser.add_argument("--role", default="analyst")
    parser.add_argument("--resource", default="security-dashboard")
    parser.add_argument("--action", default="read")

    parser.add_argument(
        "--unauthenticated",
        action="store_true",
        help="Simulate an unauthenticated identity.",
    )
    parser.add_argument(
        "--unmanaged-device",
        action="store_true",
        help="Simulate an unmanaged device.",
    )
    parser.add_argument(
        "--noncompliant-device",
        action="store_true",
        help="Simulate a noncompliant device.",
    )
    # There is intentionally no --sensitivity flag: sensitivity is a
    # property of the resource in the policy config's registry, so the
    # requester cannot downgrade a restricted resource.
    parser.add_argument(
        "--audit",
        action="store_true",
        help="Print the complete timestamped audit event.",
    )
    parser.add_argument(
        "--trace",
        action="store_true",
        help="Include policy check results in the output.",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Print a human-readable access decision report.",
    )
    parser.add_argument(
        "--audit-log",
        metavar="PATH",
        help="Append the access decision to a JSON Lines audit log.",
    )
    parser.add_argument(
        "--policy-config",
        metavar="PATH",
        help="Path to a custom JSON policy configuration file.",
    )

    args = parser.parse_args()

    try:
        policy_config = (
            load_policy_config(args.policy_config)
            if args.policy_config
            else get_default_policy_config()
        )
    except PolicyConfigError as exc:
        parser.error(str(exc))

    request = AccessRequest(
        identity=Identity(
            subject_id="demo-user",
            role=args.role,
            authenticated=not args.unauthenticated,
        ),
        device=Device(
            device_id="demo-device",
            managed=not args.unmanaged_device,
            compliant=not args.noncompliant_device,
        ),
        resource=Resource(resource_id=args.resource),
        action=args.action,
    )

    decision = evaluate_access(request, policy_config)
    event = create_audit_event(request, decision)

    if args.audit_log:
        append_audit_event(event, args.audit_log)

    # Output options compose: --audit, --report, and --trace can be
    # combined and none of them silently drops another.
    sections: list[str] = []
    if args.audit:
        sections.append(audit_event_to_json(event))
    if args.report:
        report = explain_decision(decision)
        sections.append(format_report(report, include_trace=args.trace))
    elif args.trace and args.audit:
        sections.append(format_trace(decision))
    if not sections:
        output = asdict(decision)
        if not args.trace:
            output.pop("checks", None)
        sections.append(json.dumps(output, indent=2))
    print("\n\n".join(sections))


if __name__ == "__main__":
    main()
