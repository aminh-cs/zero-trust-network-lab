import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ALLOWED_ACTIONS = {"read", "write", "delete"}
VALID_SENSITIVITY_LEVELS = {"public", "internal", "restricted"}


class PolicyConfigError(ValueError):
    """Raised when a policy configuration is invalid."""


@dataclass(frozen=True)
class PolicyConfig:
    version: int
    # Resource registry: resource ID -> sensitivity. Sensitivity is a
    # property of the resource as registered here, never asserted by
    # the requester, so it cannot be downgraded at request time.
    resources: dict[str, str]
    restricted_resource_roles: frozenset[str]
    permissions: frozenset[tuple[str, str, str]]


def load_policy_config(path: str | Path) -> PolicyConfig:
    """Load and validate a JSON policy configuration from a file."""
    config_path = Path(path)

    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyConfigError(
            f"Cannot read policy config '{config_path}': {exc}"
        ) from exc

    return parse_policy_config(text, source=str(config_path))


def parse_policy_config(text: str, source: str = "<config>") -> PolicyConfig:
    """Parse and validate policy configuration JSON text."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyConfigError(f"Invalid JSON in '{source}': {exc.msg}") from exc

    if not isinstance(data, dict):
        raise PolicyConfigError("Config must be a JSON object.")

    required_fields = {
        "version",
        "resources",
        "restricted_resource_roles",
        "permissions",
    }
    if set(data) != required_fields:
        missing = required_fields - set(data)
        extra = set(data) - required_fields
        details = []
        if missing:
            details.append(f"missing fields: {sorted(missing)}")
        if extra:
            details.append(f"unknown fields: {sorted(extra)}")
        raise PolicyConfigError("Invalid config fields; " + "; ".join(details))

    version = data["version"]
    if type(version) is not int or version != 2:
        raise PolicyConfigError("Config version must be the integer 2.")

    resources = _parse_resources(data["resources"])
    roles = _parse_restricted_roles(data["restricted_resource_roles"])
    permissions = _parse_permissions(data["permissions"], resources)

    return PolicyConfig(
        version=version,
        resources=resources,
        restricted_resource_roles=frozenset(roles),
        permissions=frozenset(permissions),
    )


def _parse_resources(raw_resources: Any) -> dict[str, str]:
    if not isinstance(raw_resources, dict) or not raw_resources:
        raise PolicyConfigError(
            "'resources' must be a non-empty object mapping resource IDs "
            "to sensitivity levels."
        )

    resources: dict[str, str] = {}
    for resource_id, sensitivity in raw_resources.items():
        if not isinstance(resource_id, str) or not resource_id.strip():
            raise PolicyConfigError("'resources' contains an empty resource ID.")
        if sensitivity not in VALID_SENSITIVITY_LEVELS:
            raise PolicyConfigError(
                f"Resource '{resource_id}' has unsupported sensitivity "
                f"'{sensitivity}'; expected one of "
                f"{sorted(VALID_SENSITIVITY_LEVELS)}."
            )
        resources[resource_id] = sensitivity

    return resources


def _parse_restricted_roles(raw_roles: Any) -> list[str]:
    if (
        not isinstance(raw_roles, list)
        or not raw_roles
        or any(not isinstance(role, str) or not role.strip() for role in raw_roles)
    ):
        raise PolicyConfigError(
            "'restricted_resource_roles' must be a non-empty list of non-empty strings."
        )

    if len(raw_roles) != len(set(raw_roles)):
        raise PolicyConfigError(
            "'restricted_resource_roles' must not contain duplicates."
        )

    return raw_roles


def _parse_permissions(
    raw_permissions: Any,
    resources: dict[str, str],
) -> list[tuple[str, str, str]]:
    if not isinstance(raw_permissions, list) or not raw_permissions:
        raise PolicyConfigError("'permissions' must be a non-empty list.")

    permissions = []
    expected_permission_fields = {"role", "resource", "action"}

    for index, permission in enumerate(raw_permissions):
        if (
            not isinstance(permission, dict)
            or set(permission) != expected_permission_fields
        ):
            raise PolicyConfigError(
                f"Permission at index {index} must contain exactly "
                "'role', 'resource', and 'action'."
            )

        role = permission["role"]
        resource = permission["resource"]
        action = permission["action"]

        if any(
            not isinstance(value, str) or not value.strip()
            for value in (role, resource, action)
        ):
            raise PolicyConfigError(
                f"Permission at index {index} has an empty or invalid value."
            )

        if action not in ALLOWED_ACTIONS:
            raise PolicyConfigError(
                f"Permission at index {index} uses unsupported action '{action}'."
            )

        if resource not in resources:
            raise PolicyConfigError(
                f"Permission at index {index} references unregistered "
                f"resource '{resource}'; register it under 'resources' first."
            )

        permissions.append((role, resource, action))

    if len(permissions) != len(set(permissions)):
        raise PolicyConfigError("Permissions must not contain duplicates.")

    return permissions
