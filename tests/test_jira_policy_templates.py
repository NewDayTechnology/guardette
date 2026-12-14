import copy
import json

import httpx
import pytest
from starlette.requests import Request

import guardette.default_actions  # noqa: F401  (registers actions used by the templates)
from guardette.matching import Matcher
from guardette.policy import Policy

JIRA_DOMAIN = "example.atlassian.net"
API = "GET /ex/jira/{cloudId}/rest"
SECRET = "ghp_" + "a" * 36
CARD = "4111-1111-1111-1111"
DEVELOPMENT_FIELD = "customfield_10000"
DEFAULT_ROUTES = {
    "GET /oauth/token/accessible-resources",
    f"{API}/api/3/myself",
    f"{API}/api/3/search/jql",
    f"{API}/agile/1.0/board",
    f"{API}/agile/1.0/board/{{boardId}}/sprint",
    f"{API}/api/3/users/search",
    f"{API}/api/3/project/search",
    f"{API}/api/3/project/{{projectKey}}/version",
    f"{API}/api/3/field",
    f"{API}/api/3/status",
    f"{API}/api/3/statuscategory",
    f"{API}/api/3/issue/{{issueId:int}}",
    f"{API}/api/3/issue/{{issueIdOrKey}}/changelog",
    f"{API}/api/3/issue/{{issueIdOrKey}}/remotelink",
    f"{API}/api/3/issuetype",
    "GET /rest/dev-status/1.0/issue/detail",
}
SECRET_REGEX_ROUTES = (
    "/search/jql",
    "/issue/{issueId:int}",
    "/issue/{issueIdOrKey}/changelog",
    "/issue/{issueIdOrKey}/remotelink",
)


def _render(render_policy, **config):
    data = render_policy("jira_oauth2", jira_domain=JIRA_DOMAIN, **config)
    # Validate a copy: Policy validation pops `kind` from the action dicts it is given.
    policy = Policy(**copy.deepcopy(data))
    routes = {rule["route"] for source in data["sources"] for rule in source["rules"]}
    return data, policy, routes


def _rule(data, route_suffix):
    (rule,) = [rule for source in data["sources"] for rule in source["rules"] if rule["route"].endswith(route_suffix)]
    return rule


def _action_kinds(data, route_suffix):
    return [action["kind"] for action in _rule(data, route_suffix).get("actions", [])]


def _presidio_no_entities(request):
    if request.url.path == "/analyze":
        return httpx.Response(200, json=[])
    return httpx.Response(200, json={"text": json.loads(request.content)["text"], "items": []})


@pytest.fixture
def presidio_passthrough(monkeypatch):
    monkeypatch.setattr(
        "guardette.default_actions.presidio_anonymize.get_shared_client",
        lambda _config: httpx.AsyncClient(transport=httpx.MockTransport(_presidio_no_entities)),
    )


async def _apply(policy, route_suffix, body, action_context):
    (rule,) = [rule for source in policy.sources for rule in source.rules if rule.route.endswith(route_suffix)]
    action_context.response.json_data = body
    for action in rule.actions:
        await action.response(action_context)
    return action_context.response.json_data


def test_default_routes(render_policy):
    data, _, routes = _render(render_policy)

    assert routes == DEFAULT_ROUTES
    sources = {source["host"]: source for source in data["sources"]}
    assert sources["api.atlassian.com"]["auth"] == "oauth2_client_credentials:jira"
    assert sources[JIRA_DOMAIN]["auth"] == "basic_auth:jira"


def test_default_redaction_does_not_need_presidio(render_policy):
    data, _, _ = _render(render_policy)

    assert not any(
        action["kind"] == "presidio_anonymize"
        for source in data["sources"]
        for rule in source["rules"]
        for action in rule.get("actions", [])
    )
    search = _rule(data, "/search/jql")["actions"]
    assert "$..description" in search[0]["json_paths"]
    assert search[1]["json_paths"] == ["$..summary"]
    for route_suffix in SECRET_REGEX_ROUTES:
        assert _action_kinds(data, route_suffix)[-1] == "redact_regex", route_suffix


def test_use_presidio_redacts_text_instead_of_nulling_descriptions(render_policy):
    data, _, _ = _render(render_policy, use_presidio=True)

    search = _rule(data, "/search/jql")["actions"]
    assert [action["kind"] for action in search] == ["nullify", "presidio_anonymize", "redact_regex"]
    assert "$..description" not in search[0]["json_paths"]
    assert _action_kinds(data, "/issue/{issueId:int}") == ["nullify", "presidio_anonymize", "redact_regex"]


def test_users_search_can_be_left_out(render_policy):
    _, _, routes = _render(render_policy, include_users_search=False)

    assert routes == DEFAULT_ROUTES - {f"{API}/api/3/users/search"}


@pytest.mark.anyio
@pytest.mark.parametrize("use_presidio", [False, True])
async def test_without_pr_links_blanks_development_field_and_drops_dev_status(
    render_policy, action_context, presidio_passthrough, use_presidio
):
    data, policy, routes = _render(
        render_policy, use_presidio=use_presidio, include_pr_links=False, development_field_id=DEVELOPMENT_FIELD
    )

    assert [source["host"] for source in data["sources"]] == ["api.atlassian.com"]
    assert not any("dev-status" in route for route in routes)

    for route_suffix in ("/search/jql", "/issue/{issueId:int}"):
        issue = {"key": "PROJ-1", "fields": {"status": "ok", DEVELOPMENT_FIELD: "{pullrequest={stateCount=1}}"}}
        single = route_suffix == "/issue/{issueId:int}"
        body = await _apply(policy, route_suffix, issue if single else {"issues": [issue]}, action_context)

        fields = (body if single else body["issues"][0])["fields"]
        assert fields[DEVELOPMENT_FIELD] is None, route_suffix
        assert fields["status"] == "ok", route_suffix


@pytest.mark.parametrize(
    "config", [{}, {"development_field_id": "Development"}, {"development_field_id": "customfield_"}]
)
def test_without_pr_links_requires_a_development_field_id(render_policy, config):
    with pytest.raises(ValueError, match="development_field_id"):
        render_policy("jira_oauth2", jira_domain=JIRA_DOMAIN, include_pr_links=False, **config)


@pytest.mark.anyio
@pytest.mark.parametrize("use_presidio", [False, True])
@pytest.mark.parametrize("route_suffix", ["/search/jql", "/issue/{issueId:int}"])
async def test_issue_routes_redact_secrets(
    render_policy, action_context, presidio_passthrough, use_presidio, route_suffix
):
    _, policy, _ = _render(render_policy, use_presidio=use_presidio)
    issue = {
        "key": "PROJ-1",
        "fields": {
            "customfield_99999": {
                "type": "doc",
                "content": [{"type": "paragraph", "content": [{"type": "text", "text": f"card {CARD}"}]}],
            },
            "customfield_88888": f"plain {SECRET}",
        },
        "renderedFields": {"customfield_99999": f"<p>card {CARD}</p>"},
        "versionedRepresentations": {"summary": {"1": f"key {SECRET}"}},
    }
    single = route_suffix == "/issue/{issueId:int}"
    body = await _apply(policy, route_suffix, issue if single else {"issues": [issue]}, action_context)

    text = json.dumps(body)
    assert SECRET not in text and CARD not in text
    assert '"key": "PROJ-1"' in text


CONTENT_RULES = {
    "use_presidio": True,
    "changelog_text_field_ids": ["status", "customfield_10016"],
    "remove_comments": True,
    "remove_worklogs": True,
    "remove_sprint_goals": True,
    "remove_project_descriptions": True,
    "remove_version_descriptions": True,
    "remove_unused_user_fields": True,
}


def _user():
    return {
        "accountId": "a1",
        "emailAddress": "jane@example.com",
        "displayName": "Jane",
        "active": True,
        "avatarUrls": {"48x48": "https://example.com/a.png"},
        "accountType": "atlassian",
        "timeZone": "Europe/London",
        "locale": "en_GB",
    }


def _changelog_items():
    return [
        {"field": "status", "fieldId": "status", "from": "1", "to": "3", "fromString": "To Do", "toString": "Done"},
        {
            "field": "Story Points",
            "fieldId": "customfield_10016",
            "from": None,
            "to": None,
            "fromString": "3",
            "toString": "5",
        },
        {
            "field": "Sprint",
            "fieldId": "customfield_10020",
            "from": "1",
            "to": "2",
            "fromString": "S1",
            "toString": "S2",
        },
        {"field": "summary", "fieldId": "summary", "from": None, "to": None, "fromString": "old", "toString": "new"},
        {"field": "Link", "from": None, "to": "PROJ-2", "fromString": None, "toString": "This issue relates to PROJ-2"},
    ]


def _assert_changelog_text_kept_only_for_allowed(items):
    assert [(item["fromString"], item["toString"]) for item in items] == [
        ("To Do", "Done"),
        ("3", "5"),
        (None, None),
        (None, None),
        (None, None),
    ]
    assert [(item["field"], item["from"], item["to"]) for item in items] == [
        ("status", "1", "3"),
        ("Story Points", None, None),
        ("Sprint", "1", "2"),
        ("summary", None, None),
        ("Link", None, "PROJ-2"),
    ]


def _assert_user_trimmed(user):
    assert user == {"accountId": "a1", "emailAddress": "jane@example.com", "displayName": "Jane", "active": True}


@pytest.mark.anyio
async def test_content_rules(render_policy, action_context, presidio_passthrough):
    _, policy, _ = _render(render_policy, **CONTENT_RULES)

    changelog = await _apply(
        policy,
        "/issue/{issueIdOrKey}/changelog",
        {"values": [{"author": _user(), "items": _changelog_items()}]},
        action_context,
    )
    _assert_changelog_text_kept_only_for_allowed(changelog["values"][0]["items"])
    _assert_user_trimmed(changelog["values"][0]["author"])

    search = await _apply(
        policy,
        "/search/jql",
        {
            "issues": [
                {
                    "key": "PROJ-1",
                    "fields": {
                        "summary": "ok",
                        "assignee": _user(),
                        "comment": {"comments": [{"body": "a comment"}]},
                        "worklog": {"worklogs": [{"comment": "a worklog"}]},
                    },
                    "changelog": {"histories": [{"items": _changelog_items()}]},
                }
            ]
        },
        action_context,
    )
    issue = search["issues"][0]
    assert issue["fields"]["comment"] is None and issue["fields"]["worklog"] is None
    assert issue["fields"]["summary"] == "ok"
    _assert_user_trimmed(issue["fields"]["assignee"])
    _assert_changelog_text_kept_only_for_allowed(issue["changelog"]["histories"][0]["items"])

    sprints = await _apply(
        policy, "/board/{boardId}/sprint", {"values": [{"name": "S1", "goal": "ship"}]}, action_context
    )
    assert sprints == {"values": [{"name": "S1", "goal": None}]}

    projects = await _apply(
        policy, "/project/search", {"values": [{"name": "P", "description": "about", "lead": _user()}]}, action_context
    )
    assert projects["values"][0]["description"] is None
    _assert_user_trimmed(projects["values"][0]["lead"])

    versions = await _apply(
        policy, "/project/{projectKey}/version", {"values": [{"name": "1.0", "description": "notes"}]}, action_context
    )
    assert versions == {"values": [{"name": "1.0", "description": None}]}

    _assert_user_trimmed(await _apply(policy, "/myself", _user(), action_context))
    _assert_user_trimmed((await _apply(policy, "/users/search", [_user()], action_context))[0])


@pytest.mark.parametrize("field_ids", ["status", [], ["status", "bad id"]])
def test_rejects_invalid_changelog_text_field_ids(render_policy, field_ids):
    with pytest.raises(ValueError, match="changelog_text_field_ids"):
        render_policy("jira_oauth2", jira_domain=JIRA_DOMAIN, changelog_text_field_ids=field_ids)


CLOUD_ID = "11111111-2222-3333-4444-555555555555"


def _matches(policy, path):
    request = Request({"type": "http", "method": "GET", "path": path, "headers": [], "query_string": b""})
    return Matcher(policy).match(request, "api.atlassian.com") is not None


@pytest.mark.anyio
async def test_cloud_id_pins_routes_and_filters_sites(render_policy, action_context):
    _, policy, routes = _render(render_policy, cloud_id=CLOUD_ID)

    assert not any("{cloudId}" in route for route in routes)
    assert _matches(policy, f"/ex/jira/{CLOUD_ID}/rest/api/3/myself")
    assert not _matches(policy, "/ex/jira/99999999-2222-3333-4444-555555555555/rest/api/3/myself")

    sites = await _apply(
        policy,
        "/oauth/token/accessible-resources",
        [
            {
                "id": CLOUD_ID,
                "name": "ours",
                "url": "https://ours.example",
                "scopes": ["read:jira-work"],
                "avatarUrl": "a",
            },
            {
                "id": "99999999-2222-3333-4444-555555555555",
                "name": "other",
                "url": "https://other.example",
                "scopes": [],
            },
            {"name": "no id", "url": "https://no-id.example"},
        ],
        action_context,
    )
    assert sites == [{"id": CLOUD_ID, "name": "ours", "url": "https://ours.example", "scopes": ["read:jira-work"]}]


@pytest.mark.parametrize("cloud_id", ["not-a-cloud-id", CLOUD_ID[:-1], CLOUD_ID[:-1] + "z"])
def test_rejects_invalid_cloud_id(render_policy, cloud_id):
    with pytest.raises(ValueError, match="cloud_id"):
        render_policy("jira_oauth2", jira_domain=JIRA_DOMAIN, cloud_id=cloud_id)
