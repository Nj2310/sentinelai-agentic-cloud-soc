import os


class CloudAnalysisAuthorizationError(PermissionError):
    pass


def _contains_restricted_metadata(evidence):
    pending = [evidence]
    visited = set()

    while pending:
        item = pending.pop()

        if isinstance(item, (dict, list, tuple)):
            identity = id(item)

            if identity in visited:
                continue

            visited.add(identity)

        if isinstance(item, dict):
            for key, value in item.items():
                name = str(key).lower().replace("_", "").replace("-", "")

                if name in {
                    "tenantid",
                    "tenantcontext",
                    "accountid",
                    "recipientaccountid",
                    "awsaccesskeyid",
                    "accesskeyid",
                    "awssecretaccesskey",
                    "secretaccesskey",
                    "awssessiontoken",
                    "sessiontoken",
                    "password",
                    "passwd",
                    "apikey",
                    "accesstoken",
                    "refreshtoken",
                    "bearertoken",
                    "privatekey",
                    "credentials",
                    "credential",
                    "authorization",
                    "token",
                }:
                    return True

                if (
                    name in {
                        "mode",
                        "executionmode",
                        "datasource",
                        "sourcemode",
                        "evidencesource",
                    }
                    and isinstance(value, str)
                    and value.strip().lower() in {
                        "tenant", "aws", "live", "live_aws"
                    }
                ):
                    return True

                pending.append(value)

        elif isinstance(item, (list, tuple)):
            pending.extend(item)

    return False


def require_cloud_analysis_scope(
    evidence,
    *,
    execution_mode,
    tenant_context,
    evidence_source,
):
    if (
        execution_mode != "legacy"
        or tenant_context is not None
        or os.getenv(
            "SENTINELAI_EXECUTION_MODE", "legacy"
        ) != "legacy"
        or "SENTINELAI_TENANT_ID" in os.environ
    ):
        raise CloudAnalysisAuthorizationError(
            "cloud_analysis_scope_denied"
        )

    if (
        evidence_source != "synthetic"
        or os.getenv(
            "SENTINELAI_DATA_SOURCE", "synthetic"
        ).strip().lower() != "synthetic"
    ):
        raise CloudAnalysisAuthorizationError(
            "cloud_evidence_source_denied"
        )

    if (
        not isinstance(evidence, dict)
        or _contains_restricted_metadata(evidence)
    ):
        raise CloudAnalysisAuthorizationError(
            "restricted_cloud_evidence"
        )
