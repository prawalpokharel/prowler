from dataclasses import dataclass
from typing import List

from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.authorization.v2022_04_01.models import (
    RoleAssignment as AzureRoleAssignment,
)

from prowler.lib.logger import logger
from prowler.providers.azure.azure_provider import AzureProvider
from prowler.providers.azure.lib.service.service import AzureService


class IAM(AzureService):
    def __init__(self, provider: AzureProvider):
        super().__init__(AuthorizationManagementClient, provider)
        self.roles, self.custom_roles = self._get_roles()
        # Subscriptions whose role assignments could not be listed completely,
        # so an empty or partial result there is not evidence of no assignments.
        self.role_assignments_lookup_failed: set[str] = set()
        self.role_assignments = self._get_role_assignments()
        # Subscriptions whose assignments on resource groups and resources could
        # not be listed completely.
        self.subscope_role_assignments_lookup_failed: set[str] = set()
        self.subscope_role_assignments = self._get_subscope_role_assignments()

    def _get_roles(self):
        logger.info("IAM - Getting roles...")
        builtin_roles = {}
        custom_roles = {}
        for subscription, client in self.clients.items():
            try:
                builtin_roles.update({subscription: {}})
                custom_roles.update({subscription: {}})
                all_roles = client.role_definitions.list(
                    scope=f"/subscriptions/{subscription}",
                )
                for role in all_roles:
                    if role.role_type == "CustomRole":
                        custom_roles[subscription][role.id] = Role(
                            id=role.id,
                            name=role.role_name,
                            type=role.role_type,
                            assignable_scopes=role.assignable_scopes,
                            permissions=[
                                Permission(
                                    condition=getattr(permission, "condition", ""),
                                    condition_version=getattr(
                                        permission, "condition_version", ""
                                    ),
                                    actions=getattr(permission, "actions", []),
                                )
                                for permission in getattr(role, "permissions", [])
                            ],
                        )
                    else:
                        builtin_roles[subscription][role.id] = Role(
                            id=role.id,
                            name=role.role_name,
                            type=role.role_type,
                            assignable_scopes=role.assignable_scopes,
                            permissions=role.permissions,
                        )
            except Exception as error:
                logger.error(
                    f"Subscription ID: {subscription} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
        return builtin_roles, custom_roles

    def _get_role_assignments(self):
        logger.info("IAM - Getting role assignments...")
        role_assignments = {}
        for subscription, client in self.clients.items():
            try:
                role_assignments.update({subscription: {}})
                all_role_assignments = client.role_assignments.list_for_subscription(
                    filter="atScope()"
                )
                for role_assignment in all_role_assignments:
                    role_assignments[subscription][role_assignment.id] = (
                        self._to_role_assignment(role_assignment)
                    )
            except Exception as error:
                self.role_assignments_lookup_failed.add(subscription)
                logger.error(
                    f"Subscription ID: {subscription} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
        return role_assignments

    def _get_subscope_role_assignments(self) -> dict[str, dict[str, "RoleAssignment"]]:
        """Get the role assignments below the scope of each audited subscription.

        `role_assignments` is listed with atScope(), which leaves out assignments
        on resource groups and resources. They are kept apart so that the checks
        that read `role_assignments` keep their current results.

        Returns:
            Role assignments keyed by subscription ID, then by assignment ID.
        """
        logger.info("IAM - Getting role assignments below subscription scope...")
        role_assignments = {}
        for subscription, client in self.clients.items():
            role_assignments[subscription] = {}
            subscope_prefix = f"/subscriptions/{subscription}/".casefold()
            try:
                for role_assignment in client.role_assignments.list_for_subscription():
                    if role_assignment.scope.casefold().startswith(subscope_prefix):
                        role_assignments[subscription][role_assignment.id] = (
                            self._to_role_assignment(role_assignment)
                        )
            except Exception as error:
                self.subscope_role_assignments_lookup_failed.add(subscription)
                logger.error(
                    f"Subscription ID: {subscription} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
        return role_assignments

    @staticmethod
    def _to_role_assignment(role_assignment: AzureRoleAssignment) -> "RoleAssignment":
        """Map a role assignment from the Azure SDK to the Prowler model.

        Args:
            role_assignment: Role assignment returned by the Azure SDK.

        Returns:
            The role assignment with the bare ID of its role definition.
        """
        return RoleAssignment(
            id=role_assignment.id,
            name=role_assignment.name,
            scope=role_assignment.scope,
            agent_id=role_assignment.principal_id,
            agent_type=role_assignment.principal_type,
            role_id=role_assignment.role_definition_id.split("/")[-1],
        )


@dataclass
class Permission:
    actions: List[str]
    condition: str
    condition_version: str


@dataclass
class Role:
    id: str
    name: str
    type: str
    assignable_scopes: List[str]
    permissions: List[Permission]


@dataclass
class RoleAssignment:
    """
    Represents an Azure Role Assignment.

    Attributes:
        id: The unique identifier of the role assignment.
        name: The name of the role assignment.
        scope: The scope at which the role assignment applies.
        agent_id: The principal (user, group, service principal, etc.) ID assigned the role.
        agent_type: The type of the principal. Known values: "User", "Group", "ServicePrincipal", "ForeignGroup", and "Device".
        role_id: The ID of the role definition assigned.
    """

    id: str
    name: str
    scope: str
    agent_id: str
    agent_type: str
    role_id: str
