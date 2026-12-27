"""AI Catalog trust manifests on the TSUNAGI board (parse "batch_ai_catalog_referee"): ai-catalog-trust-v0, in three groups.

The board scores them itself. It reads the corpus pinned beside this file (expected/ai-catalog-trust-v0.json, sha256 pinned
below, built by tools/ai_catalog_trust/build_corpus.py from tools/ai_catalog_trust/SPEC.md), writes each case without its
answer (@in) as [{"name", "case"}], and compares what the implementation wrote (@out) with the corpus:

  ai-catalog-trust-v0/endorsement   {"manifests": ["publisher" | "contributor" | "none", ...]}, one word per trust manifest
  ai-catalog-trust-v0/extensions    the same, with "extensions": {"<key>": "match" | "failed" | "not_selected"}
  ai-catalog-trust-v0/catalog       {"catalog": "operator" | "none"}

In the first group {"manifests": "refused"} says that the reader refused the whole document. No manifest of a refused
document counts, so it reads as "none" for each. A pass shows that a checker, on these cases, lets a manifest count exactly
when the AI Catalog specification at 579333f lets it. It says nothing about how the checker fetches, because every byte it
may read is handed to it, nor about what the specification leaves open (SPEC.md lists it).
"""
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "ai-catalog-trust-v0"
FILE = os.path.join(HERE, "expected", NAME + ".json")
SHA256 = "42e66915c79b5330d31b918dec0b4758f00e1e77a15b167c838287ec8a23c89b"
SCHEMA = "hs-tsunagi-ai-catalog-trust-corpus-v0"
CORPORA = {NAME + "/endorsement": 129, NAME + "/extensions": 12, NAME + "/catalog": 12}
MANIFEST_WORDS = ("publisher", "contributor", "none")
EXTENSION_WORDS = ("match", "failed", "not_selected")
CATALOG_WORDS = ("operator", "none")
SHOWN = ("group", "now", "catalog", "served", "ask")   # what a case is handed over with; its note and section stay here


def load(name):
    """({case id: expected answer}, [{"name", "case"}]) of one group, from the pinned bytes."""
    if name not in CORPORA:
        raise ValueError("no such corpus: %s" % name)
    with open(FILE, "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("%s is not the pinned corpus" % FILE)
    corpus = json.loads(raw)
    if corpus["schema"] != SCHEMA:
        raise ValueError("%s has another schema" % FILE)
    group = name.split("/")[1]
    chosen = [c for c in corpus["cases"] if c["group"] == group]
    cases = {c["id"]: c["expected"] for c in chosen}
    batch = [{"name": c["id"], "case": {k: c[k] for k in SHOWN if k in c}} for c in chosen]
    if len(cases) != CORPORA[name] or len(batch) != len(cases):
        raise ValueError("%s holds %d cases, not %d" % (name, len(batch), CORPORA[name]))
    return cases, batch


def _words(value, count, known):
    return isinstance(value, list) and len(value) == count and all(isinstance(w, str) and w in known for w in value)


def _answer(a, want):
    """(answer, None) for an answer in the group's shape, otherwise (None, what is wrong with it)."""
    if not isinstance(a, dict):
        return None, ("missing" if a is None else "not an answer object")
    if "error" in a:
        return None, "error: " + str(a["error"])[:160]
    if set(a) != set(want):
        return None, "not {%s}" % ", ".join(sorted(want))
    if "catalog" in want:
        if not (isinstance(a["catalog"], str) and a["catalog"] in CATALOG_WORDS):
            return None, "catalog is not one of " + ", ".join(CATALOG_WORDS)
        return a, None
    count = len(want["manifests"])
    if a["manifests"] == "refused" and "extensions" not in want:
        return {"manifests": ["none"] * count}, None
    if not _words(a["manifests"], count, MANIFEST_WORDS):
        return None, "manifests is not %d of %s" % (count, ", ".join(MANIFEST_WORDS))
    if "extensions" in want:
        e = a["extensions"]
        if not isinstance(e, dict) or set(e) != set(want["extensions"]) or not _words(list(e.values()), len(e), EXTENSION_WORDS):
            return None, "extensions does not give each key that was asked for one of " + ", ".join(EXTENSION_WORDS)
    return a, None


def _word(a):
    if "catalog" in a:
        return a["catalog"]
    return "+".join(a["manifests"]) + "".join("; %s: %s" % (k, a["extensions"][k]) for k in sorted(a.get("extensions", {})))


def score(name, cases, result, total):
    per, n = {}, 0
    ok_out = isinstance(result, dict)
    for k, want in cases.items():
        got, problem = _answer(result.get(k) if ok_out else None, want)
        good = got is not None and got == want
        n += good
        e = {"ok": good, "result": None if got is None else _word(got), "reason": None, "want": _word(want)}
        if got is None:
            e["problem"] = problem
        per[k] = e
    out = {"reproduced": n, "of": len(cases), "expected_total": total, "per_vector": per, "scored_by": "board"}
    extra = sorted(set(result) - set(cases))[:20] if ok_out else []
    if extra:
        out["extra_cases"] = extra
    if result is None:
        out["problem"] = "the implementation wrote no readable output file"
    elif not ok_out:
        out["problem"] = "the output file is not a JSON object keyed by case name"
    return out
