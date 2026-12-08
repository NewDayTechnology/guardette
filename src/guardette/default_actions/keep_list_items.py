from guardette.actions import Action, ActionContext, action_registry


@action_registry.register("keep_list_items")
class KeepListItemsAction(Action):
    """Keep only the items of each list matched by `json_paths` whose `match_key` value is in `allowed`.

    Items without `match_key`, and items that are not objects, are removed. JSONPath filters cannot
    express this: a filter such as `[?(@.id != "x")]` skips items that lack the key.
    """

    json_paths: list[str]
    match_key: str
    allowed: list[str]

    async def response(self, ctx: ActionContext):
        allowed = set(self.allowed)
        for path in self.json_paths:
            for match in ctx.get_json_path_expr(path).find(ctx.response.json_data):
                items = match.value
                if isinstance(items, list):
                    items[:] = [
                        item for item in items if isinstance(item, dict) and item.get(self.match_key) in allowed
                    ]
