"""Cached, validated loader for editable JSON rule packs under core/rules/."""

import json
import os
import re
import threading

RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
_cache_lock = threading.Lock()
_rule_cache = {}


def load_rule_pack(filename, default=None):
    """
    Load and cache a JSON rule pack by filename from core/rules/.
    Returns `default` if missing, unreadable, or invalid JSON so scans never crash.
    """
    path = os.path.join(RULES_DIR, filename)
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return default if default is not None else []

    with _cache_lock:
        cached = _rule_cache.get(filename)
        if cached and cached[0] == mtime:
            return cached[1]

    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return default if default is not None else []

    with _cache_lock:
        _rule_cache[filename] = (mtime, data)
    return data


def compile_regex_rules(rules, pattern_key="pattern"):
    """Safely compile regex entries from a rule list, skipping any invalid regex."""
    compiled = []
    for entry in rules or []:
        if not isinstance(entry, dict):
            continue
        raw = entry.get(pattern_key)
        if not isinstance(raw, str) or not raw:
            continue
        flags = re.IGNORECASE if entry.get("ignore_case") else 0
        try:
            item = dict(entry)
            item["compiled"] = re.compile(raw, flags)
            compiled.append(item)
        except re.error:
            continue
    return compiled


def list_rule_packs():
    """Return metadata for all JSON rule packs currently available on disk."""
    packs = []
    try:
        names = sorted(name for name in os.listdir(RULES_DIR) if name.endswith(".json"))
    except OSError:
        return packs
    for name in names:
        data = load_rule_pack(name, default=None)
        if isinstance(data, list):
            count = len(data)
        elif isinstance(data, dict):
            count = sum(len(v) if isinstance(v, (list, dict)) else 1 for v in data.values())
        else:
            count = 0
        packs.append({"file": name, "entries": count, "valid": data is not None})
    return packs
