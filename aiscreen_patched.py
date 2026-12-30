"""
Safe, drop-in helper patch for aiscreen (1).py
----------------------------------------------
Adds thread-safe cache locks (_GEMINI_CACHE_LOCK, _TL_CACHE_LOCK, _HELP_KB_LOCK)
and accurate Gemini groundingMetadata search flag extraction, without modifying
any existing routes, prompts, or API contracts.
"""

import copy
import time
from threading import RLock as _RLock

# ---- Thread-safe cache locks ----
_GEMINI_CACHE_LOCK = _RLock()
_TL_CACHE_LOCK = _RLock()
_HELP_KB_LOCK = _RLock()


def _gemini_available_models_safe(gemini_models_cache, gemini_list_url, gemini_api_key, httpx_mod, logger):
    """Thread-safe model availability check (cached 10 minutes)."""
    now = time.time()
    with _GEMINI_CACHE_LOCK:
        if now - gemini_models_cache["at"] < 600:
            cached = gemini_models_cache["names"]
            return set(cached) if cached is not None else None

    names = set()
    ok = True
    try:
        token = None
        for _ in range(6):
            params = {"pageSize": 200}
            if token:
                params["pageToken"] = token
            res = httpx_mod.get(
                gemini_list_url,
                headers={"x-goog-api-key": gemini_api_key},
                params=params,
                timeout=8.0,
            )
            if res.status_code >= 400:
                logger.warning("Gemini ListModels failed (%s): %s", res.status_code, res.text[:200])
                ok = False
                break
            data = res.json()
            for m in data.get("models", []):
                if "generateContent" in (m.get("supportedGenerationMethods") or []):
                    names.add((m.get("name") or "").replace("models/", "", 1))
            token = data.get("nextPageToken")
            if not token:
                break
    except Exception as exc:
        logger.warning("Gemini ListModels request failed: %s", exc)
        ok = False

    result = names if (ok and names) else None
    with _GEMINI_CACHE_LOCK:
        gemini_models_cache.update(
            names=set(result) if result is not None else None,
            at=now if result else now - 540,
        )
    return result


def _extract_reply_and_search_flag_safe(response, clean_reply_fn, user_text=""):
    """Extract reply text and accurate used_search flag for both Gemini and Anthropic responses."""
    if isinstance(response, dict) and response.get("provider") == "gemini":
        data = response.get("data") or {}
        candidates = data.get("candidates") or []
        first = candidates[0] if candidates else {}
        parts = ((first.get("content") or {}).get("parts")) or []
        text = "\n".join(
            part.get("text", "")
            for part in parts
            if part.get("text") and not part.get("thought")
        )
        used_search = bool(((first.get("groundingMetadata") or {}).get("webSearchQueries")))
        return clean_reply_fn(text, user_text), used_search

    text_parts = []
    used_search = False
    for block in getattr(response, "content", []) or []:
        btype = getattr(block, "type", "")
        if btype == "text":
            text_parts.append(block.text)
        elif btype in ("server_tool_use", "web_search_tool_result"):
            used_search = True
    return clean_reply_fn("\n".join(text_parts), user_text), used_search


def _tl_cache_get_safe(tl_cache, ttl_sec, key: str):
    """Thread-safe read with deep copy to avoid cross-request mutation."""
    with _TL_CACHE_LOCK:
        entry = tl_cache.get(key)
        if entry and time.time() - entry[0] < ttl_sec:
            return copy.deepcopy(entry[1])
    return None


def _tl_cache_set_safe(tl_cache, max_items, key: str, data: dict):
    """Thread-safe write with eviction when cache exceeds max_items."""
    with _TL_CACHE_LOCK:
        if len(tl_cache) >= max_items:
            oldest = min(tl_cache, key=lambda k: tl_cache[k][0])
            tl_cache.pop(oldest, None)
        tl_cache[key] = (time.time(), copy.deepcopy(data))


def _load_help_kb_safe(help_kb_path, help_kb_cache, help_tokens_fn, json_mod, os_mod, logger):
    """Thread-safe Help Center KB loader."""
    with _HELP_KB_LOCK:
        try:
            mtime = os_mod.path.getmtime(help_kb_path)
            if help_kb_cache["mtime"] != mtime:
                with open(help_kb_path, "r", encoding="utf-8") as fh:
                    items = json_mod.load(fh)
                for it in items:
                    it["_t_title"] = set(help_tokens_fn(it.get("title", "")))
                    it["_t_sum"] = set(help_tokens_fn(it.get("summary", "") + " " + it.get("category", "")))
                    it["_t_text"] = help_tokens_fn(it.get("text", ""))
                help_kb_cache["items"] = items
                help_kb_cache["mtime"] = mtime
        except Exception as exc:
            logger.warning("Help KB could not be loaded from %s: %s", help_kb_path, exc)
        return help_kb_cache["items"]
