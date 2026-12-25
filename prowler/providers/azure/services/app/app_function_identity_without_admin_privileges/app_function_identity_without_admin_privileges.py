from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.config import (
    CONTRIBUTOR_ROLE_ID,
    OWNER_ROLE_ID,
    ROLE_BASED_ACCESS_CONTROL_ADMINISTRATOR_ROLE_ID,
    USER_ACCESS_ADMINISTRATOR_ROLE_ID,
)
from prowler.providers.azure.services.app.app_client import app_client
from prowler.providers.azure.services.app.app_service import FunctionApp
from prowler.providers.azure.services.iam.iam_client import iam_client

ADMIN_ROLE_IDS = (
    CONTRIBUTOR_ROLE_ID,
    OWNER_ROLE_ID,
    ROLE_BASED_ACCESS_CONTROL_ADMINISTRATOR_ROLE_ID,
    USER_ACCESS_ADMINISTRATOR_ROLE_ID,
)
MAX_REPORTED_ROLES = 5


class app_function_identity_without_admin_privileges(Check):
    """Function app managed identities are not assigned administrative roles."""

    def execute(self) -> list[Check_Report_Azure]:
        """Look for administrative roles on the identities of each function app.

        System-assigned and user-assigned identities are evaluated, with the
        roles they hold on the subscription, above it and below it.

        Returns:
            One finding per function app with a managed identity. There is no
            finding when no administrative role was found but the role
            assignments of the subscription could not be read completely.
        """
        findings = []

        for (
            subscription_id,
            functions,
        ) in app_client.functions.items():
            subscription_name = app_client.subscriptions.get(
                subscription_id, subscription_id
            )
            for function in functions.values():
                if function.identity:
                    admin_roles_assigned = self._get_admin_roles(
                        subscription_id, function
                    )
                    if not admin_roles_assigned and (
                        subscription_id in iam_client.role_assignments_lookup_failed
                        or subscription_id
                        in iam_client.subscope_role_assignments_lookup_failed
                    ):
                        continue

                    report = Check_Report_Azure(
                        metadata=self.metadata(), resource=function
                    )
                    report.subscription = subscription_id
                    report.status = "PASS"
                    report.status_extended = f"Function {function.name} from subscription {subscription_name} ({subscription_id}) has a managed identity enabled but without admin privileges."

                    if admin_roles_assigned:
                        report.status = "FAIL"
                        roles_summary = ", ".join(
                            admin_roles_assigned[:MAX_REPORTED_ROLES]
                        )
                        if len(admin_roles_assigned) > MAX_REPORTED_ROLES:
                            roles_summary += f" and {len(admin_roles_assigned) - MAX_REPORTED_ROLES} more"
                        report.status_extended = f"Function {function.name} from subscription {subscription_name} ({subscription_id}) has a managed identity enabled and it is configured with admin privileges: {roles_summary}."

                    findings.append(report)

        return findings

    @staticmethod
    def _get_admin_roles(subscription_id: str, function: FunctionApp) -> list[str]:
        """Describe the administrative roles assigned to a function app's identities.

        Args:
            subscription_id: Subscription the function app belongs to.
            function: Function app with a managed identity.

        Returns:
            One entry per assignment, with the role, its scope and the identity
            that holds it. Roles that apply to the whole subscription come first.
        """
        principals = {}
        if function.identity.principal_id:
            principals[function.identity.principal_id.casefold()] = (
                "system-assigned identity"
            )
        user_assigned_identities = function.identity.user_assigned_identities or {}
        for identity_id, identity in user_assigned_identities.items():
            if identity and identity.principal_id:
                principals[identity.principal_id.casefold()] = (
                    f"user-assigned identity {identity_id.split('/')[-1]}"
                )

        admin_roles = []
        for role_assignment in (
            *iam_client.role_assignments[subscription_id].values(),
            *iam_client.subscope_role_assignments[subscription_id].values(),
        ):
            holder = principals.get(role_assignment.agent_id.casefold())
            if holder and role_assignment.role_id.casefold() in ADMIN_ROLE_IDS:
                role = iam_client.roles[subscription_id].get(
                    f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions/{role_assignment.role_id}"
                )
                admin_roles.append(
                    f"{role.name if role else role_assignment.role_id} on {role_assignment.scope} ({holder})"
                )
        return admin_roles
