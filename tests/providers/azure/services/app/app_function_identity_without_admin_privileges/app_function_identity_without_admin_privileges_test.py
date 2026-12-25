from unittest import mock
from uuid import uuid4

import pytest
from azure.mgmt.web.models import ManagedServiceIdentity, UserAssignedIdentity

from prowler.providers.azure.config import (
    CONTRIBUTOR_ROLE_ID,
    OWNER_ROLE_ID,
    ROLE_BASED_ACCESS_CONTROL_ADMINISTRATOR_ROLE_ID,
    USER_ACCESS_ADMINISTRATOR_ROLE_ID,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_DISPLAY,
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    set_mocked_azure_provider,
)

CHECK_PATH = "prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges"
SUBSCRIPTION_SCOPE = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}"
GROUP_SCOPE = f"{SUBSCRIPTION_SCOPE}/resourceGroups/rg"
READER_ROLE_ID = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
ROLE_NAMES = {
    CONTRIBUTOR_ROLE_ID: "Contributor",
    OWNER_ROLE_ID: "Owner",
    READER_ROLE_ID: "Reader",
    ROLE_BASED_ACCESS_CONTROL_ADMINISTRATOR_ROLE_ID: "Role Based Access Control Administrator",
    USER_ACCESS_ADMINISTRATOR_ROLE_ID: "User Access Administrator",
}


def build_identity(system_assigned=None, user_assigned=None):
    """Build the identity of a function app as the Azure SDK returns it."""
    identity = ManagedServiceIdentity()
    identity.principal_id = system_assigned
    if user_assigned:
        identity.user_assigned_identities = {}
        for name, principal_id in user_assigned.items():
            user_assigned_identity = UserAssignedIdentity()
            user_assigned_identity.principal_id = principal_id
            identity.user_assigned_identities[
                f"{GROUP_SCOPE}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}"
            ] = user_assigned_identity
    return identity


def execute_check(
    identities,
    assignments,
    subscope_assignments,
    lookup_failed=frozenset(),
    subscope_lookup_failed=frozenset(),
    role_names=ROLE_NAMES,
):
    """Run the check on the given subscriptions.

    Identities are keyed by subscription ID, then by function app name.
    Assignments are (principal ID, role ID, scope) tuples keyed by subscription ID.
    """
    with mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=set_mocked_azure_provider(),
    ):
        from prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges import (
            app_function_identity_without_admin_privileges,
        )
        from prowler.providers.azure.services.app.app_service import FunctionApp
        from prowler.providers.azure.services.iam.iam_service import (
            Role,
            RoleAssignment,
        )

    def build_assignments(items):
        return {
            subscription_id: {
                str(index): RoleAssignment(
                    id=str(index),
                    name=str(index),
                    scope=scope,
                    agent_id=principal_id,
                    agent_type="ServicePrincipal",
                    role_id=role_id,
                )
                for index, (principal_id, role_id, scope) in enumerate(
                    items.get(subscription_id, ())
                )
            }
            for subscription_id in identities
        }

    app_client = mock.MagicMock()
    app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
    app_client.functions = {
        subscription_id: {
            name: FunctionApp(
                id=name,
                name=name,
                location="West Europe",
                kind="functionapp,linux",
                function_keys={},
                environment_variables={},
                identity=identity,
                public_access=False,
                vnet_subnet_id=None,
                ftps_state="AllAllowed",
            )
            for name, identity in functions.items()
        }
        for subscription_id, functions in identities.items()
    }
    iam_client = mock.MagicMock()
    iam_client.role_assignments = build_assignments(assignments)
    iam_client.subscope_role_assignments = build_assignments(subscope_assignments)
    iam_client.role_assignments_lookup_failed = lookup_failed
    iam_client.subscope_role_assignments_lookup_failed = subscope_lookup_failed
    iam_client.roles = {
        subscription_id: {
            f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions/{role_id}": Role(
                id=role_id,
                name=name,
                type="BuiltInRole",
                assignable_scopes=[],
                permissions=[],
            )
            for role_id, name in role_names.items()
        }
        for subscription_id in identities
    }

    with (
        mock.patch(f"{CHECK_PATH}.app_client", new=app_client),
        mock.patch(f"{CHECK_PATH}.iam_client", new=iam_client),
    ):
        return app_function_identity_without_admin_privileges().execute()


def run_check(identity, assignments=(), subscope_assignments=(), **kwargs):
    """Run the check on one function app in one subscription."""
    return execute_check(
        {AZURE_SUBSCRIPTION_ID: {"function1": identity}},
        {AZURE_SUBSCRIPTION_ID: assignments},
        {AZURE_SUBSCRIPTION_ID: subscope_assignments},
        **kwargs,
    )


class Test_app_function_identity_without_admin_privileges:
    def test_app_no_subscriptions(self):
        app_client = mock.MagicMock
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges import (
                app_function_identity_without_admin_privileges,
            )

            app_client.functions = {}

            check = app_function_identity_without_admin_privileges()
            result = check.execute()
            assert len(result) == 0

    def test_app_subscription_empty(self):
        app_client = mock.MagicMock
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges import (
                app_function_identity_without_admin_privileges,
            )

            app_client.functions = {AZURE_SUBSCRIPTION_ID: {}}

            check = app_function_identity_without_admin_privileges()
            result = check.execute()
            assert len(result) == 0

    def test_app_function_no_identity(self):
        app_client = mock.MagicMock
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges import (
                app_function_identity_without_admin_privileges,
            )
            from prowler.providers.azure.services.app.app_service import FunctionApp

            function_id = str(uuid4())

            app_client.functions = {
                AZURE_SUBSCRIPTION_ID: {
                    function_id: FunctionApp(
                        id=function_id,
                        name="function1",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=None,
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="AllAllowed",
                    )
                }
            }

            check = app_function_identity_without_admin_privileges()
            result = check.execute()
            assert len(result) == 0

    def test_app_function_no_admin_roles(self):
        app_client = mock.MagicMock
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        iam_client = mock.MagicMock()
        iam_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges.app_client",
                new=app_client,
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges.iam_client",
                new=iam_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges import (
                app_function_identity_without_admin_privileges,
            )
            from prowler.providers.azure.services.app.app_service import FunctionApp
            from prowler.providers.azure.services.iam.iam_service import (
                Role,
                RoleAssignment,
            )

            function_id = str(uuid4())

            app_client.functions = {
                AZURE_SUBSCRIPTION_ID: {
                    function_id: FunctionApp(
                        id=function_id,
                        name="function1",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=mock.MagicMock(principal_id="123"),
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="AllAllowed",
                    )
                }
            }

            iam_client.role_assignments_lookup_failed = set()
            iam_client.subscope_role_assignments_lookup_failed = set()
            iam_client.role_assignments = {AZURE_SUBSCRIPTION_ID: {}}
            iam_client.subscope_role_assignments = {
                AZURE_SUBSCRIPTION_ID: {
                    "role-assignment-id-1": RoleAssignment(
                        id="role-assignment-id-1",
                        name="role-assignment-name-1",
                        scope="/subscriptions/{}/resourceGroups/rg/providers/Microsoft.Web/sites/function1".format(
                            AZURE_SUBSCRIPTION_ID
                        ),
                        agent_id="123",
                        agent_type="User",
                        role_id="role-id-1",
                    )
                }
            }

            iam_client.roles = {
                AZURE_SUBSCRIPTION_ID: {
                    "role-id-1": Role(
                        id="role-id-1",
                        name="role1",
                        type="BuiltInRole",
                        assignable_scopes=[],
                        permissions=[],
                    )
                }
            }

            check = app_function_identity_without_admin_privileges()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Function function1 from subscription {AZURE_SUBSCRIPTION_DISPLAY} has a managed identity enabled but without admin privileges."
            )
            assert result[0].resource_id == function_id
            assert result[0].resource_name == "function1"
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].location == "West Europe"

    def test_app_function_admin_roles(self):
        app_client = mock.MagicMock
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        iam_client = mock.MagicMock()
        iam_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges.app_client",
                new=app_client,
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges.iam_client",
                new=iam_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_identity_without_admin_privileges.app_function_identity_without_admin_privileges import (
                app_function_identity_without_admin_privileges,
            )
            from prowler.providers.azure.services.app.app_service import FunctionApp
            from prowler.providers.azure.services.iam.iam_service import (
                Role,
                RoleAssignment,
            )

            function_id = str(uuid4())
            function_scope = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg/providers/Microsoft.Web/sites/function1"
            app_client.functions = {
                AZURE_SUBSCRIPTION_ID: {
                    function_id: FunctionApp(
                        id=function_id,
                        name="function1",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=mock.MagicMock(principal_id="123"),
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="AllAllowed",
                    )
                }
            }

            iam_client.subscriptions = {
                AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME,
            }

            iam_client.role_assignments = {AZURE_SUBSCRIPTION_ID: {}}
            iam_client.subscope_role_assignments = {
                AZURE_SUBSCRIPTION_ID: {
                    "role-assignment-id-2": RoleAssignment(
                        id="role-assignment-id-2",
                        name="role-assignment-name-2",
                        scope=function_scope,
                        agent_id="123",
                        agent_type="User",
                        role_id=USER_ACCESS_ADMINISTRATOR_ROLE_ID,
                    )
                }
            }

            iam_client.roles = {
                AZURE_SUBSCRIPTION_ID: {
                    f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/providers/Microsoft.Authorization/roleDefinitions/{USER_ACCESS_ADMINISTRATOR_ROLE_ID}": Role(
                        id=f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/providers/Microsoft.Authorization/roleDefinitions/{USER_ACCESS_ADMINISTRATOR_ROLE_ID}",
                        name="User Access Administrator",
                        type="BuiltInRole",
                        assignable_scopes=[],
                        permissions=[],
                    ),
                }
            }

            check = app_function_identity_without_admin_privileges()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Function function1 from subscription {AZURE_SUBSCRIPTION_DISPLAY} has a managed identity enabled and it is configured with admin privileges: User Access Administrator on {function_scope} (system-assigned identity)."
            )
            assert result[0].resource_id == function_id
            assert result[0].resource_name == "function1"
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].location == "West Europe"

    @pytest.mark.parametrize(
        "role_id",
        [
            CONTRIBUTOR_ROLE_ID,
            OWNER_ROLE_ID,
            ROLE_BASED_ACCESS_CONTROL_ADMINISTRATOR_ROLE_ID,
            USER_ACCESS_ADMINISTRATOR_ROLE_ID,
        ],
    )
    def test_admin_role_on_resource_group(self, role_id):
        result = run_check(
            build_identity(system_assigned="system"),
            subscope_assignments=[("system", role_id, GROUP_SCOPE)],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Function function1 from subscription {AZURE_SUBSCRIPTION_DISPLAY} has a managed identity enabled and it is configured with admin privileges: {ROLE_NAMES[role_id]} on {GROUP_SCOPE} (system-assigned identity)."
        )

    @pytest.mark.parametrize(
        "scope",
        [
            SUBSCRIPTION_SCOPE,
            "/providers/Microsoft.Management/managementGroups/platform",
        ],
        ids=["subscription", "management_group"],
    )
    def test_user_assigned_identity_with_admin_role(self, scope):
        result = run_check(
            build_identity(
                user_assigned={
                    "reader": "user-1",
                    "deployer": "user-2",
                    "unused": "user-3",
                }
            ),
            assignments=[
                ("user-1", READER_ROLE_ID, scope),
                ("user-2", OWNER_ROLE_ID, scope),
            ],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended.endswith(
            f"with admin privileges: Owner on {scope} (user-assigned identity deployer)."
        )

    def test_admin_roles_of_every_identity_are_reported(self):
        result = run_check(
            build_identity(system_assigned="system", user_assigned={"job": "user-1"}),
            assignments=[("system", CONTRIBUTOR_ROLE_ID, SUBSCRIPTION_SCOPE)],
            subscope_assignments=[("user-1", OWNER_ROLE_ID, GROUP_SCOPE)],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended.endswith(
            f"with admin privileges: Contributor on {SUBSCRIPTION_SCOPE} (system-assigned identity), Owner on {GROUP_SCOPE} (user-assigned identity job)."
        )

    def test_admin_roles_of_other_principals_are_ignored(self):
        result = run_check(
            build_identity(system_assigned="system", user_assigned={"job": "user-1"}),
            assignments=[("someone-else", OWNER_ROLE_ID, SUBSCRIPTION_SCOPE)],
            subscope_assignments=[
                ("someone-else", OWNER_ROLE_ID, GROUP_SCOPE),
                ("user-1", READER_ROLE_ID, GROUP_SCOPE),
            ],
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    @pytest.mark.parametrize(
        "failed_lookup", ["lookup_failed", "subscope_lookup_failed"]
    )
    def test_no_finding_when_role_assignments_are_incomplete(self, failed_lookup):
        result = run_check(
            build_identity(system_assigned="system"),
            subscope_assignments=[("system", READER_ROLE_ID, GROUP_SCOPE)],
            **{failed_lookup: {AZURE_SUBSCRIPTION_ID}},
        )

        assert result == []

    def test_ids_are_compared_ignoring_case(self):
        result = run_check(
            build_identity(system_assigned="ABC", user_assigned={"job": "DEF"}),
            assignments=[("abc", OWNER_ROLE_ID.upper(), SUBSCRIPTION_SCOPE)],
            subscope_assignments=[("def", CONTRIBUTOR_ROLE_ID, GROUP_SCOPE)],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "(system-assigned identity)" in result[0].status_extended
        assert "(user-assigned identity job)" in result[0].status_extended

    @pytest.mark.parametrize(
        "resource_groups, ending",
        [
            (4, "(system-assigned identity)."),
            (6, "(system-assigned identity) and 2 more."),
        ],
    )
    def test_only_the_first_five_roles_are_named(self, resource_groups, ending):
        result = run_check(
            build_identity(system_assigned="system"),
            assignments=[("system", OWNER_ROLE_ID, SUBSCRIPTION_SCOPE)],
            subscope_assignments=[
                ("system", CONTRIBUTOR_ROLE_ID, f"{GROUP_SCOPE}{index}")
                for index in range(resource_groups)
            ],
        )

        assert len(result) == 1
        message = result[0].status_extended
        assert f"privileges: Owner on {SUBSCRIPTION_SCOPE} (" in message
        assert message.count(" on /subscriptions/") == 5
        assert message.endswith(ending)

    def test_role_id_is_reported_when_its_name_is_unknown(self):
        result = run_check(
            build_identity(system_assigned="system"),
            assignments=[("system", OWNER_ROLE_ID, SUBSCRIPTION_SCOPE)],
            role_names={},
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert f"{OWNER_ROLE_ID} on {SUBSCRIPTION_SCOPE}" in result[0].status_extended

    def test_user_assigned_identity_without_details_is_skipped(self):
        identity = build_identity(user_assigned={"deployer": "user-1"})
        identity.user_assigned_identities["empty"] = None

        result = run_check(
            identity, assignments=[("user-1", OWNER_ROLE_ID, SUBSCRIPTION_SCOPE)]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_multiple_functions_and_subscriptions(self):
        result = execute_check(
            {
                "unreadable": {
                    "clean": build_identity(system_assigned="reader"),
                    "admin": build_identity(system_assigned="owner"),
                },
                "readable": {
                    "clean": build_identity(system_assigned="reader"),
                    "no-role-here": build_identity(system_assigned="owner"),
                },
            },
            assignments={
                "unreadable": [("owner", OWNER_ROLE_ID, "/subscriptions/unreadable")]
            },
            subscope_assignments={},
            subscope_lookup_failed={"unreadable"},
        )

        assert [
            (report.subscription, report.resource_name, report.status)
            for report in result
        ] == [
            ("unreadable", "admin", "FAIL"),
            ("readable", "clean", "PASS"),
            ("readable", "no-role-here", "PASS"),
        ]
