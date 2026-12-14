import copy
import json

import httpx
import pytest

import guardette.default_actions  # noqa: F401  (registers actions used by the templates)
from guardette.policy import Policy

JIRA_DOMAIN = "example.atlassian.net"
SINGLE_ISSUE_ROUTE = "GET /rest/api/3/issue/{issueIdOrKey}"
SECRET = "ghp_" + "a" * 36


def _render(render_policy, **config):
    data = render_policy("jira_basic_auth", jira_domain=JIRA_DOMAIN, **config)
    # Validate a copy: Policy validation pops `kind` from the action dicts it is given.
    policy = Policy(**copy.deepcopy(data))
    routes = {rule["route"] for source in data["sources"] for rule in source["rules"]}
    return data, policy, routes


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


def test_defaults_to_single_issue_route(render_policy):
    data, _, routes = _render(render_policy)

    assert routes == {SINGLE_ISSUE_ROUTE}
    actions = [action["kind"] for action in data["sources"][0]["rules"][0]["actions"]]
    assert actions == ["nullify", "presidio_anonymize", "redact_regex"]


def test_extended_routes_are_opt_in(render_policy):
    _, _, routes = _render(render_policy, include_extended_routes=True)

    assert {SINGLE_ISSUE_ROUTE, "GET /rest/api/3/search/jql", "GET /rest/dev-status/1.0/issue/detail"} <= routes


@pytest.mark.anyio
async def test_issue_routes_do_not_leak_versioned_representations(render_policy, action_context, presidio_passthrough):
    _, policy, _ = _render(render_policy, include_extended_routes=True)
    issue_rules = [
        rule
        for source in policy.sources
        for rule in source.rules
        if rule.route.endswith(("/issue/{issueIdOrKey}", "/api/3/search", "/search/jql", "/board/{boardId}/issue"))
    ]
    assert len(issue_rules) == 4

    for rule in issue_rules:
        issue = {
            "fields": {"summary": f"key {SECRET}"},
            "versionedRepresentations": {"summary": {"1": f"key {SECRET}"}},
        }
        single = rule.route.endswith("/issue/{issueIdOrKey}")
        action_context.response.json_data = issue if single else {"issues": [issue]}
        for action in rule.actions:
            await action.response(action_context)

        assert SECRET not in json.dumps(action_context.response.json_data), rule.route


@pytest.mark.anyio
async def test_issue_routes_redact_secrets_in_unlisted_custom_fields(
    render_policy, action_context, presidio_passthrough
):
    _, policy, _ = _render(render_policy, include_extended_routes=True)
    issue_rules = [
        rule
        for source in policy.sources
        for rule in source.rules
        if rule.route.endswith(("/issue/{issueIdOrKey}", "/api/3/search", "/search/jql"))
    ]

    for rule in issue_rules:
        issue = {"key": "PROJ-1", "fields": {"customfield_88888": f"plain {SECRET}"}}
        single = rule.route.endswith("/issue/{issueIdOrKey}")
        action_context.response.json_data = issue if single else {"issues": [issue]}
        for action in rule.actions:
            await action.response(action_context)

        body = json.dumps(action_context.response.json_data)
        assert SECRET not in body, rule.route
        assert '"key": "PROJ-1"' in body
