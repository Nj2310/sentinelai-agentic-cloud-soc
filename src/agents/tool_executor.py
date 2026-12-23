import ipaddress

from src.agents.tool_registry import TOOL_REGISTRY
from src.agents.mcp_client import execute_mcp_tool, validate_mcp_response
from src.agents.tenant_context import TenantContext
from src.agents.investigation_scope import validate_investigation_scope

from src.agents.security_decisions import (
    SecurityDecision,
    SecurityReason,
    SecurityBoundary,
    record_security_decision,
    deny_security_request,
)


BOUNDARY = SecurityBoundary.TOOL_EXECUTION


def validate_execution_request(
    tool_name: str,
    parameters: dict,
    *,
    trusted_alert: dict | None = None,
    audit_log: list | None = None,
) -> dict:
    """
    Independently authorize a tool execution request.

    The trusted alert must originate from the application,
    not from the model-generated tool recommendation.

    Unlike the selector, this boundary rejects mismatched
    evidence identifiers rather than correcting them.
    """

    # Validate the tool identifier.
    if not isinstance(tool_name, str) or not tool_name.strip():
        deny_security_request(
            audit_log,
            SecurityReason.INVALID_TOOL_NAME,
            BOUNDARY,
        )

    # Enforce the approved tool registry.
    if tool_name not in TOOL_REGISTRY:
        deny_security_request(
            audit_log,
            SecurityReason.UNAUTHORIZED_TOOL,
            BOUNDARY,
        )

    tool = TOOL_REGISTRY[tool_name]

    # Enforce the read-only execution policy.
    if tool.get("read_only") is not True:
        deny_security_request(
            audit_log,
            SecurityReason.READ_ONLY_POLICY_VIOLATION,
            BOUNDARY,
        )

    # Validate the parameter container.
    if not isinstance(parameters, dict):
        deny_security_request(
            audit_log,
            SecurityReason.INVALID_PARAMETER_CONTAINER,
            BOUNDARY,
        )

    # Reject missing and unexpected arguments.
    required_parameters = set(
        tool["required_parameters"]
    )

    if set(parameters) != required_parameters:
        deny_security_request(
            audit_log,
            SecurityReason.INVALID_PARAMETER_NAMES,
            BOUNDARY,
        )

    # Reject invalid argument values.
    if not all(
        isinstance(value, str) and value.strip()
        for value in parameters.values()
    ):
        deny_security_request(
            audit_log,
            SecurityReason.INVALID_PARAMETER_VALUES,
            BOUNDARY,
        )

    # Missing authorization context must fail closed.
    if not isinstance(trusted_alert, dict):
        deny_security_request(
            audit_log,
            SecurityReason.EVIDENCE_SCOPE_VIOLATION,
            BOUNDARY,
        )

    # Only explicitly authorized investigation types
    # may execute the approved login investigation tool.
    if tool_name == "lookup_login_activity":

        if trusted_alert.get("alert_type") != "BRUTE_FORCE":
            deny_security_request(
                audit_log,
                SecurityReason.EVIDENCE_SCOPE_VIOLATION,
                BOUNDARY,
            )

        original_ip = trusted_alert.get("source_ip")

        # Validate the trusted evidence identifier.
        if (
            not isinstance(original_ip, str)
            or not original_ip.strip()
        ):
            deny_security_request(
                audit_log,
                SecurityReason.INVALID_TRUSTED_SOURCE_IP,
                BOUNDARY,
            )

        try:
            trusted_ip = str(
                ipaddress.ip_address(original_ip)
            )

        except ValueError:
            deny_security_request(
                audit_log,
                SecurityReason.INVALID_TRUSTED_SOURCE_IP,
                BOUNDARY,
            )

        # Independently validate the requested IP.
        try:
            requested_ip = str(
                ipaddress.ip_address(
                    parameters["source_ip"]
                )
            )

        except ValueError:
            deny_security_request(
                audit_log,
                SecurityReason.INVALID_PARAMETER_VALUES,
                BOUNDARY,
            )

        # Reject requests outside the authorized scope.
        if requested_ip != trusted_ip:
            deny_security_request(
                audit_log,
                SecurityReason.EVIDENCE_SCOPE_VIOLATION,
                BOUNDARY,
            )

        # Record the successful authorization decision.
        record_security_decision(
            audit_log,
            SecurityDecision.ALLOWED,
            SecurityReason.VALID_SELECTION,
            BOUNDARY,
        )

        # Return fresh, independently validated arguments.
        return {
            "source_ip": trusted_ip,
        }

    # Registered tools without explicit authorization
    # policies must not execute.
    deny_security_request(
        audit_log,
        SecurityReason.UNAUTHORIZED_TOOL,
        BOUNDARY,
    )


def execute_tool(
    tool_name: str,
    parameters: dict,
    *,
    trusted_alert: dict | None = None,
    audit_log: list | None = None,
    execution_mode: str = "legacy",
    tenant_context: TenantContext | None = None,
) -> dict:
    """
    Authorize and execute an approved read-only MCP tool.

    No local execution fallback is permitted.
    """

    context = validate_investigation_scope(
        execution_mode, tenant_context, trusted_alert
    )

    validated_parameters = validate_execution_request(
        tool_name=tool_name,
        parameters=parameters,
        trusted_alert=trusted_alert,
        audit_log=audit_log,
    )

    if context is None:
        # Preserve the existing legacy caller contract after scope validation.
        result = execute_mcp_tool(
            tool_name=tool_name,
            parameters=validated_parameters,
        )
    else:
        result = execute_mcp_tool(
            tool_name=tool_name,
            parameters=validated_parameters,
            execution_mode="tenant",
            tenant_context=context,
        )
        # Independently check before evidence can enter investigation state.
        result = validate_mcp_response(
            result,
            validated_parameters["source_ip"],
            execution_mode="tenant",
            tenant_context=context,
        )

    return {
        "tool_name": tool_name,
        "parameters": validated_parameters,
        "result": result,
        "status": "success",
        "execution_backend": "mcp_stdio",
    }