"""Bounded, duplicate-free version-1 policy parsing. Trusted configuration only."""
import json
import re

MAX_BYTES = 256 * 1024
MAX_INTEGER = 9_007_199_254_740_991
_LABEL = re.compile(r"[A-Za-z0-9_.:/@-]{1,128}\Z", re.ASCII)


class ConfigurationError(ValueError):
    """Invalid local configuration. Messages intentionally omit configuration data."""


def label(value):
    return type(value) is str and _LABEL.fullmatch(value) is not None


def integer(value, low=1, high=MAX_INTEGER):
    return type(value) is int and low <= value <= high


def operation(value):
    return value in ("http.request", "tool.call")


def _invalid(*_args):
    raise ConfigurationError("invalid policy")


def _fields(obj, allowed):
    if type(obj) is not dict or not obj.keys() <= set(allowed):
        _invalid()


def parse_policy(raw, application):
    """Never accept an already decoded dict: duplicate names would be lost."""
    try:
        if type(raw) is bytes:
            if len(raw) > MAX_BYTES:
                _invalid()
            raw = raw.decode("utf-8", errors="strict")
        if type(raw) is not str or len(raw) > MAX_BYTES or len(raw.encode("utf-8")) > MAX_BYTES:
            _invalid()
        # Reject excessive nesting before invoking the native recursive parser.
        depth, quoted, escaped = 0, False, False
        for char in raw:
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char in "[{":
                depth += 1
                if depth > 17:
                    _invalid()
            elif char in "]}":
                depth -= 1
        def pairs(items):
            obj = {}
            for name, value in items:
                if name in obj:
                    _invalid()
                obj[name] = value
            return obj
        def number(token):
            if len(token.lstrip("-")) > 16:
                _invalid()
            result = int(token)
            if abs(result) > MAX_INTEGER:
                _invalid()
            return result
        p = json.loads(raw, object_pairs_hook=pairs, parse_int=number,
                       parse_float=_invalid, parse_constant=_invalid)
        remaining = 65_536
        def walk(value, depth=0):
            nonlocal remaining
            remaining -= 1
            if depth > 16 or remaining < 0:
                _invalid()
            if type(value) is dict:
                remaining -= len(value)
                if remaining < 0:
                    _invalid()
                for child in value.values():
                    walk(child, depth + 1)
            elif type(value) is list:
                for child in value:
                    walk(child, depth + 1)
        walk(p)
        _fields(p, ("version", "application", "generation", "not_before", "expires_at", "mode", "blocked", "rules", "rate"))
        if (not integer(p.get("version"), 1, 1) or p.get("application") != application
                or not integer(p.get("generation")) or not integer(p.get("not_before"))
                or not integer(p.get("expires_at"), p["not_before"] + 1)
                or p.get("mode") not in ("enforce", "observe")):
            _invalid()
        for key, maximum in (("rules", 1024), ("blocked", 4096)):
            if p.get(key) is None:
                p[key] = []
            if type(p[key]) is not list or len(p[key]) > maximum:
                _invalid()
        rate = p.get("rate")
        _fields(rate, ("limit", "window_seconds", "max_subjects"))
        for key, maximum in (("limit", 1_000_000), ("window_seconds", 3600), ("max_subjects", 10_000)):
            if not integer(rate.get(key), 1, maximum):
                _invalid()
        blocked = set()
        for b in p["blocked"]:
            _fields(b, ("tenant", "kind", "id"))
            if not label(b.get("tenant")) or not label(b.get("id")) or b.get("kind") not in ("subject", "agent", "credential"):
                _invalid()
            key = b["tenant"], b["kind"], b["id"]
            if key in blocked:
                _invalid()
            blocked.add(key)
        rules, ids = {}, set()
        for r in p["rules"]:
            _fields(r, ("id", "effect", "operation", "action", "resource", "scope"))
            if (not all(label(r.get(k)) for k in ("id", "action", "resource"))
                    or r["id"] in ids or not operation(r.get("operation"))
                    or r.get("effect") not in ("allow", "deny")
                    or (r["effect"] == "allow" and not label(r.get("scope")))
                    or (r["effect"] == "deny" and r.get("scope") not in (None, ""))):
                _invalid()
            ids.add(r["id"])
            rules.setdefault((r["operation"], r["action"], r["resource"]), []).append(r)
        p["blocked"], p["rules"] = blocked, rules
        return p
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise ConfigurationError("invalid policy") from None
