import copy
import json

import httpx
import pytest
from starlette.requests import Request

import guardette.default_actions  # noqa: F401  (registers actions used by the templates)
from guardette.matching import Matcher
from guardette.policy import Policy

JIRA_DOMAIN = "example.atlassian.net"
KINDS = ["jira_basic_auth", "jira_oauth2"]
MVP_ROUTES = {
    "jira_basic_auth": {"GET /rest/api/3/issue/{issueIdOrKey}"},
    "jira_oauth2": {"GET /ex/jira/{cloudId}/rest/api/3/issue/{issueIdOrKey}"},
}
SECRET = "ghp_" + "a" * 36


def _render(render_policy, kind, **config):
    data = render_policy(kind, jira_domain=JIRA_DOMAIN, **config)
    # Validate a copy: Policy validation pops `kind` from the action dicts it is given.
    policy = Policy(**copy.deepcopy(data))
    routes = {rule["route"] for source in data["sources"] for rule in source["rules"]}
    return data, policy, routes


@pytest.mark.parametrize("kind", KINDS)
def test_jira_templates_default_to_single_issue_route(render_policy, kind):
    data, _, routes = _render(render_policy, kind)

    assert routes == MVP_ROUTES[kind]
    assert len(data["sources"]) == 1
    actions = [action["kind"] for action in data["sources"][0]["rules"][0]["actions"]]
    assert actions == ["nullify", "presidio_anonymize", "redact_regex"]


@pytest.mark.parametrize("kind", KINDS)
def test_jira_templates_extended_routes_are_opt_in(render_policy, kind):
    _, _, routes = _render(render_policy, kind, include_extended_routes=True)

    assert MVP_ROUTES[kind] < routes
    assert any(route.endswith("/rest/api/3/search/jql") for route in routes)


def test_jira_oauth2_extended_routes_leave_out_routes_span_does_not_use(render_policy):
    _, _, routes = _render(render_policy, "jira_oauth2", include_extended_routes=True)

    for unused in ("/api/3/search", "/board/{boardId}/issue", "/statuscategory/{id}"):
        assert not any(route.endswith(unused) for route in routes), unused


def test_jira_oauth2_leaves_out_users_search_on_an_unconfirmed_assumption(render_policy):
    # ASSUMPTION (unconfirmed with Span): Span never calls users/search. If Span needs it, restore the
    # route in the jira_oauth2 template and delete this test.
    _, _, routes = _render(render_policy, "jira_oauth2", include_extended_routes=True)

    assert not any(route.endswith("/users/search") for route in routes)


def test_jira_basic_auth_extended_routes_include_dev_status(render_policy):
    _, _, routes = _render(render_policy, "jira_basic_auth", include_extended_routes=True)

    assert "GET /rest/dev-status/1.0/issue/detail" in routes


def test_jira_oauth2_extended_routes_include_dev_status_on_site_domain(render_policy):
    data, _, routes = _render(render_policy, "jira_oauth2", include_extended_routes=True)

    sources = {source["host"]: source for source in data["sources"]}
    assert sources["api.atlassian.com"]["auth"] == "oauth2_client_credentials:jira"
    assert sources[JIRA_DOMAIN]["auth"] == "basic_auth:jira"
    assert [rule["route"] for rule in sources[JIRA_DOMAIN]["rules"]] == ["GET /rest/dev-status/1.0/issue/detail"]
    assert "GET /ex/jira/{cloudId}/rest/api/3/issue/{issueIdOrKey}/remotelink" in routes
    assert "GET /ex/jira/{cloudId}/rest/api/3/issuetype" in routes


DEVELOPMENT_FIELD = "customfield_10000"
ISSUE_ROUTE_SUFFIXES = ("/issue/{issueIdOrKey}", "/issue/{issueId:int}", "/search/jql")


@pytest.mark.anyio
@pytest.mark.parametrize("extended", [False, True])
async def test_jira_oauth2_without_pr_links_blanks_development_field_and_drops_dev_status(
    render_policy, action_context, monkeypatch, extended
):
    monkeypatch.setattr(
        "guardette.default_actions.presidio_anonymize.get_shared_client",
        lambda _config: httpx.AsyncClient(transport=httpx.MockTransport(_presidio_no_entities)),
    )
    data, policy, routes = _render(
        render_policy,
        "jira_oauth2",
        include_extended_routes=extended,
        include_pr_links=False,
        development_field_id=DEVELOPMENT_FIELD,
    )

    assert [source["host"] for source in data["sources"]] == ["api.atlassian.com"]
    assert not any("dev-status" in route for route in routes)

    issue_rules = [
        rule for source in policy.sources for rule in source.rules if rule.route.endswith(ISSUE_ROUTE_SUFFIXES)
    ]
    assert len(issue_rules) == (3 if extended else 1)
    for rule in issue_rules:
        issue = {
            "key": "SA-1",
            "fields": {"summary": "ok", DEVELOPMENT_FIELD: "{pullrequest={state=MERGED, stateCount=1}}"},
        }
        single = rule.route.endswith(("/issue/{issueIdOrKey}", "/issue/{issueId:int}"))
        action_context.response.json_data = issue if single else {"issues": [issue]}
        for action in rule.actions:
            await action.response(action_context)

        body = action_context.response.json_data
        fields = (body if single else body["issues"][0])["fields"]
        assert fields[DEVELOPMENT_FIELD] is None, rule.route
        assert fields["summary"] == "ok", rule.route


@pytest.mark.parametrize(
    "config", [{}, {"development_field_id": "Development"}, {"development_field_id": "customfield_"}]
)
def test_jira_oauth2_without_pr_links_requires_a_development_field_id(render_policy, config):
    with pytest.raises(ValueError, match="development_field_id"):
        render_policy(
            "jira_oauth2", jira_domain=JIRA_DOMAIN, include_extended_routes=True, include_pr_links=False, **config
        )


def _presidio_no_entities(request):
    if request.url.path == "/analyze":
        return httpx.Response(200, json=[])
    return httpx.Response(200, json={"text": json.loads(request.content)["text"], "items": []})


def _issue():
    return {
        "fields": {"summary": f"key {SECRET}"},
        "versionedRepresentations": {
            "summary": {"1": f"key {SECRET}"},
            "description": {"1": {"type": "doc", "content": [{"type": "text", "text": SECRET}]}},
        },
    }


@pytest.mark.anyio
@pytest.mark.parametrize("kind", KINDS)
async def test_issue_routes_do_not_leak_versioned_representations(render_policy, kind, action_context, monkeypatch):
    monkeypatch.setattr(
        "guardette.default_actions.presidio_anonymize.get_shared_client",
        lambda _config: httpx.AsyncClient(transport=httpx.MockTransport(_presidio_no_entities)),
    )
    _, policy, _ = _render(render_policy, kind, include_extended_routes=True)
    issue_rules = [
        rule
        for source in policy.sources
        for rule in source.rules
        if rule.route.endswith(("/issue/{issueIdOrKey}", "/api/3/search", "/search/jql", "/board/{boardId}/issue"))
    ]
    assert len(issue_rules) == {"jira_basic_auth": 4, "jira_oauth2": 2}[kind]

    for rule in issue_rules:
        single = rule.route.endswith("/issue/{issueIdOrKey}")
        action_context.response.json_data = _issue() if single else {"issues": [_issue()]}
        for action in rule.actions:
            await action.response(action_context)

        assert SECRET not in json.dumps(action_context.response.json_data), rule.route


@pytest.mark.anyio
@pytest.mark.parametrize("kind", KINDS)
async def test_issue_routes_redact_secrets_in_unlisted_custom_fields(render_policy, kind, action_context, monkeypatch):
    monkeypatch.setattr(
        "guardette.default_actions.presidio_anonymize.get_shared_client",
        lambda _config: httpx.AsyncClient(transport=httpx.MockTransport(_presidio_no_entities)),
    )
    _, policy, _ = _render(render_policy, kind, include_extended_routes=True)
    card = "4111-1111-1111-1111"
    custom = {
        "customfield_99999": {
            "type": "doc",
            "content": [
                {
                    "type": "paragraph",
                    "content": [
                        {"type": "text", "text": f"card {card}"},
                        {"type": "hardBreak"},
                        {"type": "text", "text": SECRET},
                    ],
                }
            ],
        },
        "customfield_88888": f"plain {SECRET}",
    }
    issue_rules = [
        rule
        for source in policy.sources
        for rule in source.rules
        if rule.route.endswith(("/issue/{issueIdOrKey}", "/api/3/search", "/search/jql"))
    ]

    for rule in issue_rules:
        issue = {
            "key": "SA-1",
            "fields": copy.deepcopy(custom),
            "renderedFields": {"customfield_99999": f"<p>card {card}</p>"},
        }
        single = rule.route.endswith("/issue/{issueIdOrKey}")
        action_context.response.json_data = issue if single else {"issues": [issue]}
        for action in rule.actions:
            await action.response(action_context)

        body = json.dumps(action_context.response.json_data)
        assert SECRET not in body and card not in body, rule.route
        assert '"key": "SA-1"' in body


CONTENT_RULES = {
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
            "fieldId": "customfield_10004",
            "from": "1",
            "to": "2",
            "fromString": "S1",
            "toString": "S2",
        },
        {"field": "summary", "fieldId": "summary", "from": None, "to": None, "fromString": "old", "toString": "new"},
        {"field": "Link", "from": None, "to": "SA-2", "fromString": None, "toString": "This issue relates to SA-2"},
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
        ("Link", None, "SA-2"),
    ]


def _assert_user_trimmed(user):
    assert user == {"accountId": "a1", "emailAddress": "jane@example.com", "displayName": "Jane", "active": True}


async def _apply(policy, route_suffix, body, action_context):
    (rule,) = [rule for source in policy.sources for rule in source.rules if rule.route.endswith(route_suffix)]
    action_context.response.json_data = body
    for action in rule.actions:
        await action.response(action_context)
    return action_context.response.json_data


@pytest.mark.anyio
async def test_jira_oauth2_content_rules(render_policy, action_context, monkeypatch):
    monkeypatch.setattr(
        "guardette.default_actions.presidio_anonymize.get_shared_client",
        lambda _config: httpx.AsyncClient(transport=httpx.MockTransport(_presidio_no_entities)),
    )
    _, policy, _ = _render(render_policy, "jira_oauth2", include_extended_routes=True, **CONTENT_RULES)

    changelog = await _apply(
        policy,
        "/issue/{issueIdOrKey}/changelog",
        {"values": [{"author": _user(), "items": _changelog_items()}]},
        action_context,
    )
    _assert_changelog_text_kept_only_for_allowed(changelog["values"][0]["items"])
    _assert_user_trimmed(changelog["values"][0]["author"])

    issue = await _apply(
        policy,
        "/issue/{issueIdOrKey}",
        {
            "key": "SA-1",
            "fields": {
                "summary": "ok",
                "assignee": _user(),
                "comment": {"comments": [{"body": "a comment"}]},
                "worklog": {"worklogs": [{"comment": "a worklog"}]},
            },
            "changelog": {"histories": [{"items": _changelog_items()}]},
        },
        action_context,
    )
    assert issue["fields"]["comment"] is None and issue["fields"]["worklog"] is None
    assert issue["fields"]["summary"] == "ok"
    _assert_user_trimmed(issue["fields"]["assignee"])
    _assert_changelog_text_kept_only_for_allowed(issue["changelog"]["histories"][0]["items"])

    search = await _apply(
        policy,
        "/search/jql",
        {
            "issues": [
                {"fields": {"comment": {"comments": []}}, "changelog": {"histories": [{"items": _changelog_items()}]}}
            ]
        },
        action_context,
    )
    assert search["issues"][0]["fields"]["comment"] is None
    _assert_changelog_text_kept_only_for_allowed(search["issues"][0]["changelog"]["histories"][0]["items"])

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


@pytest.mark.parametrize("field_ids", ["status", [], ["status", "bad id"]])
def test_jira_oauth2_rejects_invalid_changelog_text_field_ids(render_policy, field_ids):
    with pytest.raises(ValueError, match="changelog_text_field_ids"):
        render_policy("jira_oauth2", jira_domain=JIRA_DOMAIN, changelog_text_field_ids=field_ids)


CLOUD_ID = "11111111-2222-3333-4444-555555555555"


def _matches(policy, path):
    request = Request({"type": "http", "method": "GET", "path": path, "headers": [], "query_string": b""})
    return Matcher(policy).match(request, "api.atlassian.com") is not None


@pytest.mark.anyio
async def test_jira_oauth2_cloud_id_pins_routes_and_filters_sites(render_policy, action_context):
    _, policy, routes = _render(render_policy, "jira_oauth2", include_extended_routes=True, cloud_id=CLOUD_ID)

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
def test_jira_oauth2_rejects_invalid_cloud_id(render_policy, cloud_id):
    with pytest.raises(ValueError, match="cloud_id"):
        render_policy("jira_oauth2", jira_domain=JIRA_DOMAIN, cloud_id=cloud_id)
