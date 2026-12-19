"""Tool: vibescan_rules — List all available detection rules."""

import json
import re
import sys


def _description(cls: type) -> str:
    """First line of the rule module's docstring, without its 'Rule 3-A: ' / 'ClassName - ' prefix."""
    doc = (sys.modules[cls.__module__].__doc__ or "").strip()
    first_line = doc.split("\n", 1)[0]
    return re.sub(r"^(Rule [\w-]+: |\w+ - )", "", first_line)


def run() -> str:
    """List all VibeScan detection rules with descriptions."""
    from vibescan.rules import get_all_rules

    rules_data = []
    for rule in get_all_rules():
        cls = type(rule)
        rules_data.append({
            "id": cls.__name__,
            "name": getattr(rule, "name", cls.__name__),
            "description": getattr(rule, "description", "") or _description(cls),
        })

    return json.dumps({"rules": rules_data, "total": len(rules_data)}, default=str)
