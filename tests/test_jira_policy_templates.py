import copy
import json

import httpx
import pytest

import guardette.default_actions  # noqa: F401  (registers actions used by the templates)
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
