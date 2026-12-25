from unittest.mock import MagicMock, patch

from prowler.providers.azure.config import OWNER_ROLE_ID
from prowler.providers.azure.services.iam.iam_service import IAM
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    RESOURCE_GROUP,
    set_mocked_azure_provider,
)


class Test_IAM_get_roles:
    def test_get_roles_no_resource_groups(self):
        mock_client = MagicMock()
        mock_client.role_definitions.list.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
                return_value=({}, {}),
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
                return_value={},
            ),
        ):
            iam = IAM(set_mocked_azure_provider())

        iam.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        iam.resource_groups = None

        builtin, custom = iam._get_roles()

        mock_client.role_definitions.list.assert_called_once_with(
            scope=f"/subscriptions/{AZURE_SUBSCRIPTION_ID}"
        )
        assert AZURE_SUBSCRIPTION_ID in builtin
        assert AZURE_SUBSCRIPTION_ID in custom

    def test_get_roles_with_resource_group(self):
        mock_client = MagicMock()
        mock_client.role_definitions.list.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
                return_value=({}, {}),
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
                return_value={},
            ),
        ):
            iam = IAM(set_mocked_azure_provider())

        iam.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        iam.resource_groups = {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]}

        builtin, custom = iam._get_roles()

        mock_client.role_definitions.list.assert_called_once_with(
            scope=f"/subscriptions/{AZURE_SUBSCRIPTION_ID}"
        )
        assert AZURE_SUBSCRIPTION_ID in builtin
        assert AZURE_SUBSCRIPTION_ID in custom

    def test_get_roles_empty_resource_group_for_subscription(self):
        mock_client = MagicMock()
        mock_client.role_definitions.list.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
                return_value=({}, {}),
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
                return_value={},
            ),
        ):
            iam = IAM(set_mocked_azure_provider())

        iam.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        iam.resource_groups = {AZURE_SUBSCRIPTION_ID: []}

        builtin, custom = iam._get_roles()

        mock_client.role_definitions.list.assert_called_once_with(
            scope=f"/subscriptions/{AZURE_SUBSCRIPTION_ID}"
        )
        assert AZURE_SUBSCRIPTION_ID in builtin
        assert AZURE_SUBSCRIPTION_ID in custom


class Test_IAM_get_role_assignments:
    def test_get_role_assignments_no_resource_groups(self):
        mock_client = MagicMock()
        mock_client.role_assignments = MagicMock()
        mock_client.role_assignments.list_for_subscription.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
                return_value=({}, {}),
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
                return_value={},
            ),
        ):
            iam = IAM(set_mocked_azure_provider())

        iam.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        iam.resource_groups = None

        result = iam._get_role_assignments()

        mock_client.role_assignments.list_for_subscription.assert_called_once_with(
            filter="atScope()"
        )
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_role_assignments_with_resource_group(self):
        mock_client = MagicMock()
        mock_client.role_assignments = MagicMock()
        mock_client.role_assignments.list_for_subscription.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
                return_value=({}, {}),
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
                return_value={},
            ),
        ):
            iam = IAM(set_mocked_azure_provider())

        iam.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        iam.resource_groups = {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]}

        result = iam._get_role_assignments()

        mock_client.role_assignments.list_for_subscription.assert_called_once_with(
            filter="atScope()"
        )
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_role_assignments_empty_resource_group_for_subscription(self):
        mock_client = MagicMock()
        mock_client.role_assignments = MagicMock()
        mock_client.role_assignments.list_for_subscription.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
                return_value=({}, {}),
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
                return_value={},
            ),
        ):
            iam = IAM(set_mocked_azure_provider())

        iam.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        iam.resource_groups = {AZURE_SUBSCRIPTION_ID: []}

        result = iam._get_role_assignments()

        mock_client.role_assignments.list_for_subscription.assert_called_once_with(
            filter="atScope()"
        )
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_role_assignments_marks_incomplete_read(self):
        owner_assignment = MagicMock(
            id="assignment-1",
            scope=f"/subscriptions/{AZURE_SUBSCRIPTION_ID}",
            principal_id="principal-1",
            principal_type="User",
            role_definition_id="/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
        )
        owner_assignment.name = "assignment-1"

        def pages():
            yield owner_assignment
            raise Exception("next page failed")

        mock_client = MagicMock()
        mock_client.role_assignments.list_for_subscription.return_value = pages()

        with (
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
                return_value=({}, {}),
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
                return_value={},
            ),
        ):
            iam = IAM(set_mocked_azure_provider())

        iam.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        iam.resource_groups = None

        result = iam._get_role_assignments()

        assert list(result[AZURE_SUBSCRIPTION_ID]) == ["assignment-1"]
        assert iam.role_assignments_lookup_failed == {AZURE_SUBSCRIPTION_ID}

    def test_get_role_assignments_complete_read_is_not_marked(self):
        mock_client = MagicMock()
        mock_client.role_assignments.list_for_subscription.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
                return_value=({}, {}),
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
                return_value={},
            ),
        ):
            iam = IAM(set_mocked_azure_provider())

        iam.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        iam.resource_groups = None

        result = iam._get_role_assignments()

        assert result == {AZURE_SUBSCRIPTION_ID: {}}
        assert iam.role_assignments_lookup_failed == set()


def build_role_assignment(name, scope):
    role_assignment = MagicMock(
        id=f"{scope}/providers/Microsoft.Authorization/roleAssignments/{name}",
        scope=scope,
        principal_id="principal-1",
        principal_type="ServicePrincipal",
        role_definition_id=f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_ID}",
    )
    role_assignment.name = name
    return role_assignment


def build_iam(clients):
    with (
        patch(
            "prowler.providers.azure.services.iam.iam_service.IAM._get_roles",
            return_value=({}, {}),
        ),
        patch(
            "prowler.providers.azure.services.iam.iam_service.IAM._get_role_assignments",
            return_value={},
        ),
        patch(
            "prowler.providers.azure.services.iam.iam_service.IAM._get_subscope_role_assignments",
            return_value={},
        ),
    ):
        iam = IAM(set_mocked_azure_provider())
    iam.clients = clients
    return iam


class Test_IAM_get_subscope_role_assignments:
    def test_keeps_only_assignments_below_the_subscription(self):
        subscription_scope = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}"
        group_scope = f"{subscription_scope}/resourceGroups/{RESOURCE_GROUP}"
        client = MagicMock()
        client.role_assignments.list_for_subscription.return_value = [
            build_role_assignment("root", "/"),
            build_role_assignment(
                "management-group",
                "/providers/Microsoft.Management/managementGroups/platform",
            ),
            build_role_assignment("subscription", subscription_scope),
            build_role_assignment("group", group_scope),
            build_role_assignment(
                "resource",
                f"{group_scope}/providers/Microsoft.Storage/storageAccounts/data".upper(),
            ),
        ]

        iam = build_iam({AZURE_SUBSCRIPTION_ID: client})
        result = iam._get_subscope_role_assignments()

        client.role_assignments.list_for_subscription.assert_called_once_with()
        assignments = list(result[AZURE_SUBSCRIPTION_ID].values())
        assert [assignment.name for assignment in assignments] == ["group", "resource"]
        assert assignments[0].scope == group_scope
        assert assignments[0].agent_id == "principal-1"
        assert assignments[0].agent_type == "ServicePrincipal"
        assert assignments[0].role_id == OWNER_ROLE_ID
        assert iam.subscope_role_assignments_lookup_failed == set()

    def test_incomplete_read_is_marked_and_other_subscriptions_are_kept(self):
        def pages():
            yield build_role_assignment(
                "group", f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg"
            )
            raise Exception("next page failed")

        failing_client, client = MagicMock(), MagicMock()
        failing_client.role_assignments.list_for_subscription.return_value = pages()
        client.role_assignments.list_for_subscription.return_value = [
            build_role_assignment(
                "other-group", "/subscriptions/other-subscription/resourceGroups/rg"
            )
        ]

        iam = build_iam(
            {AZURE_SUBSCRIPTION_ID: failing_client, "OTHER-SUBSCRIPTION": client}
        )
        result = iam._get_subscope_role_assignments()

        assert len(result[AZURE_SUBSCRIPTION_ID]) == 1
        assert len(result["OTHER-SUBSCRIPTION"]) == 1
        assert iam.subscope_role_assignments_lookup_failed == {AZURE_SUBSCRIPTION_ID}
        # The subscription owner count does not depend on this listing.
        assert iam.role_assignments_lookup_failed == set()

    def test_listing_is_loaded_when_the_service_is_created(self):
        def list_for_subscription(filter=None):
            if filter:
                return
            yield build_role_assignment(
                "group", f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg"
            )
            raise Exception("next page failed")

        client = MagicMock()
        client.role_assignments.list_for_subscription = list_for_subscription

        with patch.object(
            IAM, "__set_clients__", return_value={AZURE_SUBSCRIPTION_ID: client}
        ):
            iam = IAM(set_mocked_azure_provider())

        assert iam.role_assignments == {AZURE_SUBSCRIPTION_ID: {}}
        assert iam.role_assignments_lookup_failed == set()
        assert len(iam.subscope_role_assignments[AZURE_SUBSCRIPTION_ID]) == 1
        assert iam.subscope_role_assignments_lookup_failed == {AZURE_SUBSCRIPTION_ID}
