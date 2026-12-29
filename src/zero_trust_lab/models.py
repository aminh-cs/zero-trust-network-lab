from dataclasses import dataclass


@dataclass(frozen=True)
class Identity:
    subject_id: str
    role: str
    authenticated: bool = True


@dataclass(frozen=True)
class Device:
    device_id: str
    managed: bool
    compliant: bool


@dataclass(frozen=True)
class Resource:
    # Sensitivity is deliberately not part of the request: it comes from
    # the policy configuration's resource registry, so a requester cannot
    # downgrade a restricted resource by asserting a lower sensitivity.
    resource_id: str


@dataclass(frozen=True)
class AccessRequest:
    identity: Identity
    device: Device
    resource: Resource
    action: str


@dataclass(frozen=True)
class PolicyCheck:
    check: str
    passed: bool


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: str
    policy_id: str
    checks: tuple[PolicyCheck, ...] = ()
    # Sensitivity resolved from the resource registry; None when the
    # resource is not registered (or evaluation stopped before lookup).
    sensitivity: str | None = None


@dataclass(frozen=True)
class DecisionExplanation:
    policy_id: str
    summary: str
    failed_check: str | None
    failed_check_reason: str | None


@dataclass(frozen=True)
class AccessReport:
    decision: AccessDecision
    explanation: DecisionExplanation
