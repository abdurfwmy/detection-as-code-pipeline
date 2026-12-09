"""Match one event (a dict) against one selection."""
import re

MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}


def _lower(v):
    return v.lower() if isinstance(v, str) else v


def split_field(key):
    """'CommandLine|contains|all' -> ('CommandLine', ['contains', 'all'])"""
    field, *mods = key.split("|")
    unknown = [m for m in mods if m not in MODIFIERS]
    if unknown:
        raise ValueError(f"unknown modifier {unknown[0]!r} in {key!r}")
    return field, mods


def _one(value, expected, mods):
    """Does a single event value satisfy a single expected value?"""
    if "re" in mods:
        return isinstance(value, str) and re.search(str(expected), value, re.IGNORECASE) is not None
    if expected is None:
        return value is None
    if isinstance(value, str) and isinstance(expected, str):
        v, e = value.lower(), expected.lower()
        if "contains" in mods:
            return e in v
        if "startswith" in mods:
            return v.startswith(e)
        if "endswith" in mods:
            return v.endswith(e)
        return v == e
    return _lower(value) == _lower(expected)


def field_matches(event, key, expected):
    field, mods = split_field(key)
    value = event.get(field)
    values = expected if isinstance(expected, list) else [expected]
    if expected is not None and value is None:
        return False
    check = all if "all" in mods else any
    return check(_one(value, e, mods) for e in values)


def selection_matches(event, selection):
    """A mapping means AND across fields. A list of mappings means OR."""
    if isinstance(selection, list):
        return any(selection_matches(event, s) for s in selection)
    if isinstance(selection, dict):
        return all(field_matches(event, k, v) for k, v in selection.items())
    raise ValueError("selection must be a mapping or a list of mappings")
