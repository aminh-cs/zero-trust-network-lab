import pytest

from zero_trust_lab.models import (
    AccessRequest,
    Device,
    Identity,
    Resource,
)
from zero_trust_lab.policy import evaluate_access
from zero_trust_lab.policy_config import PolicyConfig


@pytest.fixture
def security_config() -> PolicyConfig:
    return PolicyConfig(
        version=2,
        resources={"sensitive-report": "restricted"},
        restricted_resource_roles=frozenset({"admin"}),
        permissions=frozenset(
            {
                ("admin", "sensitive-report", "read"),
                ("analyst", "sensitive-report", "read"),
            }
        ),
    )


def make_request(
    role: str = "analyst",
    action: str = "read",
    resource_id: str = "sensitive-report",
    authenticated: bool = True,
    managed: bool = True,
    compliant: bool = True,
) -> AccessRequest:
    return AccessRequest(
        identity=Identity(
            subject_id="security-test-user",
            role=role,
            authenticated=authenticated,
        ),
        device=Device(
            device_id="security-test-device",
            managed=managed,
            compliant=compliant,
        ),
        resource=Resource(resource_id=resource_id),
        action=action,
    )


def test_unauthorized_role_is_denied_even_with_permission(
    security_config: PolicyConfig,
) -> None:
    request = make_request(
        role="analyst",
    )

    decision = evaluate_access(request, security_config)

    assert decision.allowed is False
    assert decision.policy_id == "ZT-007"
    assert decision.checks[-1].check == "restricted_resource_role"
    assert decision.checks[-1].passed is False


@pytest.mark.parametrize(
    ("action", "resource_id", "expected_policy_id"),
    [
        ("execute", "sensitive-report", "ZT-004"),
        ("read", "unregistered-resource", "ZT-006"),
    ],
)
def test_invalid_request_values_are_denied(
    security_config: PolicyConfig,
    action: str,
    resource_id: str,
    expected_policy_id: str,
) -> None:
    request = make_request(
        role="admin",
        action=action,
        resource_id=resource_id,
    )

    decision = evaluate_access(request, security_config)

    assert decision.allowed is False
    assert decision.policy_id == expected_policy_id


def test_authentication_failure_stops_before_permission_check(
    security_config: PolicyConfig,
) -> None:
    request = make_request(authenticated=False)

    decision = evaluate_access(request, security_config)

    assert decision.allowed is False
    assert decision.policy_id == "ZT-001"
    assert decision.checks[-1].check == "authentication"
    assert decision.checks[-1].passed is False


def test_device_failure_stops_before_permission_check(
    security_config: PolicyConfig,
) -> None:
    request = make_request(managed=False)

    decision = evaluate_access(request, security_config)

    assert decision.allowed is False
    assert decision.policy_id == "ZT-002"
    assert decision.checks[-1].check == "device_management"
    assert decision.checks[-1].passed is False


def test_registry_sensitivity_cannot_be_downgraded(
    security_config: PolicyConfig,
) -> None:
    # The request carries no sensitivity at all: the registry value
    # (restricted) is what the policy enforces, so an analyst is
    # denied even though an explicit permission exists.
    decision = evaluate_access(make_request(role="analyst"), security_config)

    assert decision.allowed is False
    assert decision.policy_id == "ZT-007"
    assert decision.sensitivity == "restricted"


def test_unknown_resource_is_denied_even_for_admin(
    security_config: PolicyConfig,
) -> None:
    decision = evaluate_access(
        make_request(role="admin", resource_id="not-in-registry"),
        security_config,
    )

    assert decision.allowed is False
    assert decision.policy_id == "ZT-006"
