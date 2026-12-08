from guardette.actions import Action, ActionContext, action_registry


@action_registry.register("nullify_unless")
class NullifyUnlessAction(Action):
    """Null `keys` on each object matched by `json_paths`, unless its `match_key` value is in `allowed`.

    An object without `match_key` counts as not allowed, so its values are nulled. JSONPath filters
    cannot express this: a filter such as `[?(@.fieldId != "status")]` skips objects that lack the key.
    """

    json_paths: list[str]
    match_key: str
    allowed: list[str]
    keys: list[str]

    async def response(self, ctx: ActionContext):
        allowed = set(self.allowed)
        for path in self.json_paths:
            for match in ctx.get_json_path_expr(path).find(ctx.response.json_data):
                obj = match.value
                if not isinstance(obj, dict) or obj.get(self.match_key) in allowed:
                    continue
                for key in self.keys:
                    if key in obj:
                        obj[key] = None
