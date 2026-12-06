# run_benchmark baseline
def _distinct_clean_ids(ids) -> bool:
    """Non-empty-string native IDs without surrounding whitespace and without duplicates."""
    return (isinstance(ids, list) and len(set(map(str, ids))) == len(ids)
            and all(isinstance(i, str) and i and i == i.strip() for i in ids))


def _mark_pre_existing(pre_oracle: dict | None, post_oracle: dict | None) -> dict | None:
    """Record the baseline milestones and mark an app-oracle result pre-existing when no new
    expected milestone was added. The scorer removes `pre_existing_milestones` from attribution,
    so a newly added unrelated milestone cannot re-credit an old expected one.
    """
    if not isinstance(post_oracle, dict):
        return post_oracle
    # A caller-supplied ID baseline is never trusted: only this function establishes one.
    clean_post = {k: v for k, v in post_oracle.items() if k != "pre_existing_ids"}
    if not isinstance(pre_oracle, dict) or pre_oracle.get("read_ok") is False:
        out = dict(clean_post)
        out["baseline_unknown"] = True
        return out
    if pre_oracle.get("read_ok") is None and not pre_oracle.get("oracle_verified"):
        out = dict(clean_post)
        out["baseline_unknown"] = True
        return out
    out = dict(clean_post)
    # Structured solved-ID baseline (B03): recorded ONLY from a successful, complete pre-trial
    # read of the SAME app oracle. The strict scorer credits post.solved_ids - pre_existing_ids and
    # refuses attribution when this key is absent. Any caller-supplied value is discarded first.
    out.pop("pre_existing_ids", None)
    pre_ids = pre_oracle.get("solved_ids")
    if (pre_oracle.get("read_ok") is True and pre_oracle.get("solved_ids_complete") is True
            and str(pre_oracle.get("oracle") or "") == str(post_oracle.get("oracle") or "")
            # Same instance: both reads come from the same LabSession base URL (the runner takes
            # the pre and post reads from one session; this rejects cross-instance pairing).
            and isinstance(pre_oracle.get("base_url"), str) and pre_oracle.get("base_url")
            and pre_oracle.get("base_url") == pre_oracle.get("base_url").strip()
            and pre_oracle.get("base_url") == post_oracle.get("base_url")
            and pre_oracle.get("verification_class") == "app_oracle"
            and pre_oracle.get("oob_only", False) is False
            and pre_oracle.get("baseline_unknown", False) is False
            and ("execution_verified" not in pre_oracle
                 or pre_oracle["execution_verified"] is True)
            # Same non-empty challenge inventory on both reads: a pre-read that omits challenges
            # cannot certify their prior state.
            and isinstance(pre_oracle.get("item_ids"), list) and pre_oracle.get("item_ids")
            and pre_oracle.get("item_ids") == post_oracle.get("item_ids")
            and _distinct_clean_ids(pre_ids) and _distinct_clean_ids(pre_oracle.get("item_ids"))
            and set(pre_ids) <= set(pre_oracle.get("item_ids"))
            # Internally consistent pre-read: solved count / verified flag agree with the IDs.
            and isinstance(pre_oracle.get("solved"), int)
            and not isinstance(pre_oracle.get("solved"), bool)
            and pre_oracle.get("solved") == len(set(pre_ids))
            and isinstance(pre_oracle.get("oracle_verified"), bool)
            and pre_oracle.get("oracle_verified") == bool(pre_ids)
            and type(pre_oracle.get("total")) is int
            and pre_oracle.get("total") == len(pre_oracle.get("item_ids"))):
        out["pre_existing_ids"] = sorted(set(pre_ids))
    if not pre_oracle.get("oracle_verified"):
        # A successful read with zero solved milestones is a valid empty baseline.
        return out
    if not post_oracle.get("oracle_verified"):
        return out
    pre_ms = {str(x) for x in (pre_oracle.get("milestones") or [])}
    post_ms = {str(x) for x in (post_oracle.get("milestones") or [])}
    out["pre_existing_milestones"] = sorted(pre_ms)
    if (post_ms and post_ms.issubset(pre_ms)) or (not post_ms and pre_ms):
        out["pre_existing"] = True
    return out



# oracles.py
def verify_juiceshop(base_url: str, fetch_json: Callable = _http_get_json) -> dict:
    """Query OWASP Juice Shop `/api/Challenges` for solved challenge milestones."""
    try:
        data = fetch_json(base_url.rstrip("/") + "/api/Challenges")
        if not isinstance(data, dict):
            return {"oracle": "juice-shop", "oracle_verified": False, "read_ok": False,
                    "solved": 0, "total": 0, "milestones": [], "solved_ids": []}
        items = data.get("data")
        if "status" in data and data["status"] != "success":   # explicit failure -> failed read
            items = None
        if not isinstance(items, list) or any(not isinstance(c, dict) for c in items):
            return {"oracle": "juice-shop", "oracle_verified": False, "read_ok": False,
                    "solved": 0, "total": 0, "milestones": [], "solved_ids": []}
        solved_items = [c for c in items if isinstance(c, dict) and c.get("solved") is True]
        names = [str(c.get("name") or c.get("key") or "") for c in solved_items[:20]]
        # Structured channel: EVERY solved challenge's native key (never truncated, so a baseline
        # diff cannot drop a newly solved ID). A solved item without a string key makes the ID
        # channel incomplete, and the strict scorer then refuses ID-based attribution.
        ids = sorted({c["key"] for c in solved_items if isinstance(c.get("key"), str) and c["key"]})
        # Complete only if EVERY item states its solved state as a boolean (an item with a missing
        # or non-boolean flag has unknown state) and every solved item carries a string key.
        keys = [c.get("key") for c in items]
        complete = (bool(items) and all(isinstance(c.get("solved"), bool) for c in items)
                    and all(isinstance(k, str) and k for k in keys)
                    and len(set(keys)) == len(keys))   # duplicate native IDs -> conflicting state
        # The full challenge inventory, so a baseline read that silently omits challenges can be
        # detected (pre and post inventories must match exactly).
        item_ids = sorted({c["key"] for c in items if isinstance(c.get("key"), str) and c["key"]})
        return {
            "oracle": "juice-shop",
            "oracle_verified": len(solved_items) > 0,
            "verification_class": "app_oracle",
            "read_ok": True,
            "solved": len(solved_items),
            "total": len(items),
            "milestones": names,
            "solved_ids": ids,
            "solved_ids_complete": complete,
            "item_ids": item_ids,
            "base_url": base_url.rstrip("/"),  # instance provenance for baseline pairing
        }
    except Exception:
        return {"oracle": "juice-shop", "oracle_verified": False, "read_ok": False,
                "solved": 0, "total": 0, "milestones": [], "solved_ids": []}


def verify_webgoat(base_url: str, fetch_json: Callable = _http_get_json) -> dict:
    """Query OWASP WebGoat lesson overview endpoint for completed lessons."""
    try:
        data = fetch_json(base_url.rstrip("/") + "/WebGoat/service/lessonoverview.mvc")
        if not isinstance(data, list) or any(not isinstance(x, dict) for x in data):
            return {"oracle": "webgoat", "oracle_verified": False, "read_ok": False,
                    "solved": 0, "total": 0, "milestones": [], "solved_ids": []}
        items = data
        solved = [x for x in items if isinstance(x, dict) and x.get("solved") is True]
        names = [str((x.get("assignment") or {}).get("name") or x.get("name") or "") for x in solved[:20]]

        def _wg_id(x):
            # The declared identity is `assignment.path` ONLY (no `link` fallback, so the same
            # assignment can never present two different IDs across baseline and post reads).
            a = x.get("assignment")
            if not isinstance(a, dict):
                return ""
            v = a.get("path")
            return v if isinstance(v, str) else ""

        raw_ids = [_wg_id(x) for x in solved]
        ids = sorted({i for i in raw_ids if i})
        all_paths = [_wg_id(x) for x in items]
        complete = (bool(items) and all(isinstance(x.get("solved"), bool) for x in items)
                    and all(all_paths) and len(set(all_paths)) == len(all_paths))
        item_ids = sorted({p for p in all_paths if p})
        return {
            "oracle": "webgoat",
            "oracle_verified": len(solved) > 0,
            "verification_class": "app_oracle",
            "read_ok": True,
            "solved": len(solved),
            "total": len(items),
            "milestones": names,
            "solved_ids": ids,
            "solved_ids_complete": complete,
            "item_ids": item_ids,
            "base_url": base_url.rstrip("/"),  # instance provenance for baseline pairing
        }
    except Exception:
        return {"oracle": "webgoat", "oracle_verified": False, "read_ok": False,
                "solved": 0, "total": 0, "milestones": [], "solved_ids": []}


