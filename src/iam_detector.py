"""
SentinelAI - Advanced IAM Threat Detection Engine

Deterministic detection of security-relevant IAM activity.

Findings represent potential security risks requiring
manual investigation, not confirmed malicious activity.
"""

from src.iam_parser import (
    SUPPORTED_IAM_EVENTS,
    parse_iam_events,
)


ADMINISTRATOR_POLICY_ARNS = frozenset({
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws-us-gov:iam::aws:policy/AdministratorAccess",
    "arn:aws-cn:iam::aws:policy/AdministratorAccess",
})


MITRE_OPERATION_MAPPING = {
    "CreateAccessKey": "T1098.001",
    "AttachUserPolicy": "T1098.003",
    "AttachRolePolicy": "T1098.003",
    "PutUserPolicy": "T1098.003",
    "PutRolePolicy": "T1098.003",
    "UpdateAssumeRolePolicy": "T1098",
    "CreatePolicyVersion": "T1098.003",
    "SetDefaultPolicyVersion": "T1098.003",
    "AddUserToGroup": "T1098.003",
}


def get_mitre_mapping(event_name, outcome="unknown"):
    """Return a contextual ATT&CK reference.

    API activity alone does not establish adversary behavior.
    Failed and uncertain operations are left unmapped.
    """

    if outcome != "success":
        return None

    if not isinstance(event_name, str):
        return None

    return MITRE_OPERATION_MAPPING.get(event_name)


def build_iam_alert(
    event,
    alert_type,
    severity,
    reason,
    recommended_action,
):
    """Construct a normalized IAM security finding."""

    return {
        "alert_type": alert_type,
        "severity": severity,
        "timestamp": event.get("timestamp"),
        "event_name": event.get("event_name"),
        "source_ip": event.get("source_ip"),
        "actor": event.get("actor"),
        "actor_type": event.get("actor_type"),
        "actor_arn": event.get("actor_arn"),
        "target_user": event.get("target_user"),
        "target_role": event.get("target_role"),
        "target_group": event.get("target_group"),
        "policy_arn": event.get("policy_arn"),
        "policy_name": event.get("policy_name"),
        "policy_version": event.get("policy_version"),
        "set_as_default": event.get("set_as_default"),
        "outcome": event.get("outcome", "unknown"),
        "error_code": event.get("error_code"),
        "mitre_attack": get_mitre_mapping(
            event.get("event_name"),
            event.get("outcome", "unknown"),
        ),
        "reason": reason,
        "recommended_action": recommended_action,
        "status": "needs_investigation",
    }


def detect_suspicious_iam_activity(events):
    """Evaluate normalized IAM events using deterministic rules."""

    if not isinstance(events, list):
        raise ValueError("IAM events must be a list.")

    alerts = []

    for event in events:

        if not isinstance(event, dict):
            raise ValueError("Invalid normalized IAM event.")

        event_name = event.get("event_name")

        if not isinstance(event_name, str):
            raise ValueError("Invalid IAM event name.")

        if event_name not in SUPPORTED_IAM_EVENTS:
            continue

        actor = event.get("actor")
        actor_type = event.get("actor_type")
        target_user = event.get("target_user")
        policy_arn = event.get("policy_arn")
        outcome = event.get("outcome", "unknown")

        # Rule 1: Failed IAM operations.
        # Never describe a failed operation as successful.

        if outcome == "failure":

            alerts.append(
                build_iam_alert(
                    event,
                    "IAM_OPERATION_FAILED",
                    "medium",
                    (
                        "A security-relevant IAM operation "
                        "failed. Review the recorded error "
                        "and surrounding activity."
                    ),
                    (
                        "Review CloudTrail evidence, caller "
                        "permissions and related failed attempts."
                    ),
                )
            )

            continue

        # Rule 2: Incomplete or uncertain evidence.

        if outcome != "success":

            alerts.append(
                build_iam_alert(
                    event,
                    "IAM_OPERATION_OUTCOME_UNKNOWN",
                    "medium",
                    (
                        "The outcome of a security-relevant "
                        "IAM operation could not be established."
                    ),
                    (
                        "Retrieve complete CloudTrail evidence "
                        "before determining operation success."
                    ),
                )
            )

            continue

        # Rule 3: Access key creation.

        if event_name == "CreateAccessKey":

            if actor_type == "Root":

                alerts.append(
                    build_iam_alert(
                        event,
                        "IAM_ROOT_ACCESS_KEY_CREATION",
                        "high",
                        (
                            "The root identity performed an "
                            "apparently successful access key "
                            "creation operation."
                        ),
                        (
                            "Verify the target identity and "
                            "authorization. Review root account "
                            "credential usage."
                        ),
                    )
                )

            elif (
                actor_type == "IAMUser"
                and isinstance(actor, str)
                and isinstance(target_user, str)
                and actor
                and actor == target_user
            ):

                alerts.append(
                    build_iam_alert(
                        event,
                        "IAM_SELF_ACCESS_KEY_CREATION",
                        "medium",
                        (
                            "An IAM user apparently created "
                            "an access key for their own account. "
                            "Review whether this was authorized."
                        ),
                        (
                            "Review access key creation, "
                            "authorization and subsequent usage."
                        ),
                    )
                )

            else:

                # IAM users creating keys for someone else, and
                # roles or federated callers, which cannot own
                # access keys. Unconfirmed targets also alert.

                alerts.append(
                    build_iam_alert(
                        event,
                        "IAM_CROSS_USER_ACCESS_KEY_CREATION",
                        "medium",
                        (
                            "An access key was apparently created "
                            "for an IAM user not confirmed to be "
                            "the caller. This can provide "
                            "persistent access as that user."
                        ),
                        (
                            "Verify the caller was authorized to "
                            "create this key. Review the target "
                            "user's permissions and key usage."
                        ),
                    )
                )

            continue

        # Rule 4: Managed policy attachments.

        if event_name in {
            "AttachUserPolicy",
            "AttachRolePolicy",
        }:

            if (
                isinstance(policy_arn, str)
                and policy_arn in ADMINISTRATOR_POLICY_ARNS
            ):

                alerts.append(
                    build_iam_alert(
                        event,
                        "IAM_ADMIN_POLICY_ATTACHMENT",
                        "high",
                        (
                            "The AWS-managed AdministratorAccess "
                            "policy was apparently attached to "
                            "an IAM identity."
                        ),
                        (
                            "Verify authorization, change records "
                            "and effective permissions."
                        ),
                    )
                )

            else:

                alerts.append(
                    build_iam_alert(
                        event,
                        "IAM_MANAGED_POLICY_ATTACHMENT",
                        "medium",
                        (
                            "A managed IAM policy was apparently "
                            "attached to a user or role."
                        ),
                        (
                            "Review the attached policy and "
                            "validate least-privilege requirements."
                        ),
                    )
                )

            continue

        # Rule 5: Inline policy modifications.

        if event_name in {
            "PutUserPolicy",
            "PutRolePolicy",
        }:

            alerts.append(
                build_iam_alert(
                    event,
                    "IAM_INLINE_POLICY_MODIFICATION",
                    "medium",
                    (
                        "An inline IAM policy was apparently "
                        "created or modified. Permissions "
                        "may have changed."
                    ),
                    (
                        "Review the policy document, previous "
                        "permissions and approved change records."
                    ),
                )
            )

            continue

        # Rule 6: Role trust relationship modifications.

        if event_name == "UpdateAssumeRolePolicy":

            alerts.append(
                build_iam_alert(
                    event,
                    "IAM_ROLE_TRUST_POLICY_MODIFICATION",
                    "high",
                    (
                        "An IAM role trust policy was apparently "
                        "modified. Authorized principals or "
                        "assumption conditions may have changed."
                    ),
                    (
                        "Review the previous and current trust "
                        "policies, principals and conditions."
                    ),
                )
            )

            continue

        # Rule 7: Managed policy version creation.

        if event_name == "CreatePolicyVersion":

            if event.get("set_as_default") is True:

                alert_type = (
                    "IAM_POLICY_VERSION_CREATED_AND_ACTIVATED"
                )

                severity = "high"

                reason = (
                    "A managed IAM policy version was apparently "
                    "created and selected as the default version. "
                    "Effective permissions may have changed."
                )

            else:

                alert_type = "IAM_POLICY_VERSION_CREATION"
                severity = "medium"

                reason = (
                    "A new managed IAM policy version was "
                    "apparently created. Review its permissions "
                    "and activation status."
                )

            alerts.append(
                build_iam_alert(
                    event,
                    alert_type,
                    severity,
                    reason,
                    (
                        "Compare policy versions and validate "
                        "authorization and effective permissions."
                    ),
                )
            )

            continue

        # Rule 8: Default managed policy version changes.

        if event_name == "SetDefaultPolicyVersion":

            alerts.append(
                build_iam_alert(
                    event,
                    "IAM_DEFAULT_POLICY_VERSION_CHANGE",
                    "high",
                    (
                        "The default version of a managed IAM "
                        "policy was apparently changed. Effective "
                        "permissions may have changed."
                    ),
                    (
                        "Review the selected policy version, "
                        "affected identities and change approval."
                    ),
                )
            )

            continue

        # Rule 9: IAM group membership changes.

        if event_name == "AddUserToGroup":

            alerts.append(
                build_iam_alert(
                    event,
                    "IAM_GROUP_MEMBERSHIP_MODIFICATION",
                    "medium",
                    (
                        "An IAM user was apparently added to "
                        "a group. The user's inherited "
                        "permissions may have changed."
                    ),
                    (
                        "Review group policies, membership "
                        "authorization and effective permissions."
                    ),
                )
            )

    return alerts


if __name__ == "__main__":

    events = parse_iam_events()

    alerts = detect_suspicious_iam_activity(events)

    print("\nSentinelAI - Advanced IAM Detection Results")
    print("=" * 60)
    print(f"Total IAM events: {len(events)}")
    print(f"Total IAM alerts: {len(alerts)}")

    for severity in ("high", "medium"):

        count = sum(
            alert["severity"] == severity
            for alert in alerts
        )

        print(f"{severity.capitalize()} severity: {count}")

    for alert in alerts:

        print(f"\nAlert Type: {alert['alert_type']}")
        print(f"Severity: {alert['severity']}")
        print(f"Operation: {alert['event_name']}")
        print(f"Outcome: {alert['outcome']}")
        print(f"Actor: {alert['actor']}")
        print(f"Actor Type: {alert['actor_type']}")
        print(f"Source IP: {alert['source_ip']}")
        print(f"MITRE ATT&CK: {alert['mitre_attack']}")
        print(f"Reason: {alert['reason']}")
        print(
            f"Recommended Action: "
            f"{alert['recommended_action']}"
        )