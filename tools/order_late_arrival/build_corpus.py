"""Builds tools/tsunagi/expected/order-late-arrival-v0.json, the corpus described in SPEC.md beside this file.

The keys are made from fixed seeds, so the file comes out byte for byte the same on every run. They are test keys and sign
nothing outside this corpus. The expected answers are written here by hand, case by case, from SPEC.md; no reader computes
them.

    python3 tools/order_late_arrival/build_corpus.py          writes the corpus
    python3 tools/order_late_arrival/build_corpus.py --check  fails if the file on disk differs from what this builds
"""
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "order-late-arrival-v0"
OUT = os.path.join(HERE, "..", "tsunagi", "expected", NAME + ".json")
STORE, OTHER = (Ed25519PrivateKey.from_private_bytes(hashlib.sha256((NAME + " test key " + w).encode()).digest())
                for w in ("store", "other"))
ITEMS = "sha256:" + hashlib.sha256(b"1 train ticket, Osaka to Hiroshima, 2026-12-30 08:15").hexdigest()
ITEMS2 = "sha256:" + hashlib.sha256(b"2 train tickets, Osaka to Hiroshima, 2026-12-30 08:15").hexdigest()
KEY, KEY2 = "ok-51d0c7e4", "ok-9b3e6a18"
SENT, UNTIL, UNTIL2 = "2026-12-28T10:00:00Z", "2026-12-28T10:15:00Z", "2026-12-28T10:20:00Z"
EARLY, LATE, LATER = "2026-12-28T10:05:00Z", "2026-12-28T10:15:01Z", "2026-12-28T10:20:01Z"


def signed(payload, key=None):
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"payload": payload, "sig_hex": (key or STORE).sign(("%s %s\n%s" % (NAME, payload["type"], text)).encode("utf-8")).hex()}


def receipt(at, items=ITEMS, key=None):
    return signed({"type": "receipt", "kid": "store-1", "order_key": KEY, "items_digest": items, "order_id": "o-2207",
                   "accepted_at": at}, key)


def lookup(state, as_of, order_key=KEY, key=None):
    return signed({"type": "lookup", "kid": "store-1", "order_key": order_key, "state": state, "as_of": as_of}, key)


def canceled(at, order_key=KEY, key=None):
    return signed({"type": "canceled", "kid": "store-1", "order_key": order_key, "canceled_at": at}, key)


def agent(approval, attempts, answers=(), kept=True, can_ask=True, can_cancel=False):
    return {"role": "agent", "approval": approval, "order": {"order_key": KEY, "items_digest": ITEMS},
            "store_key": {"kid": "store-1", "ed25519_public_hex": STORE.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()},
            "until_is_kept": kept, "can_ask": can_ask, "can_cancel": can_cancel,
            "attempts": [{"sent_at": SENT, "transport": how, "valid_until": until} for how, until in attempts], "answers": list(answers)}


def order(at, record=(), until=UNTIL, items=ITEMS, kept=True):
    return {"role": "store", "until_is_kept": kept, "record": [{"order_key": k, "items_digest": i, "state": s} for k, i, s in record],
            "message": {"kind": "order", "order_key": KEY, "items_digest": items, "valid_until": until, "decided_at": at}}


def cancel(at, record=()):
    return {"role": "store", "until_is_kept": True, "record": [{"order_key": k, "items_digest": i, "state": s} for k, i, s in record],
            "message": {"kind": "cancel", "order_key": KEY, "decided_at": at}}


def want(outcome, step, after=None):
    return {"outcome": outcome, "final_after": after, "next": step}


def cases():
    no, yes = "withdrawn", "stands"
    lost, endless = [("timeout", UNTIL)], [("timeout", None)]
    none, had, run, shut = "none", (KEY, ITEMS, "accepted"), (KEY, ITEMS, "running"), (KEY, None, "canceled")
    return [
        ("LA-01-none-is-not-final", "The answer was lost, and the customer has withdrawn. Asked at 10:05, the store has no order. The request is good until 10:15 and can still arrive.",
         agent(no, lost, [lookup(none, EARLY)]), want("open", "ask", UNTIL)),
        ("LA-02-none-after-the-end", "Asked one second after the last moment at which the store takes the request, it has no order. Now that is final.",
         agent(no, lost, [lookup(none, LATE)]), want("never", "tell_not_bought")),
        ("LA-03-none-at-the-last-second", "The store has no order at the last second itself. In this second it may still take the request.",
         agent(no, lost, [lookup(none, UNTIL)]), want("open", "ask", UNTIL)),
        ("LA-04-no-end-in-the-request", "The request says nothing about how long it is good. The store has no order, and an order can still come out of it.",
         agent(no, endless, [lookup(none, LATER)]), want("open", "ask")),
        ("LA-05-end-not-kept", "The request names an end, but the store has never said that it keeps to it.",
         agent(no, lost, [lookup(none, LATER)], kept=False), want("open", "ask")),
        ("LA-06-cancel-first", "The store lets the agent cancel. That is the better question, because its answer is final.",
         agent(no, lost, [lookup(none, EARLY)], can_cancel=True), want("open", "cancel", UNTIL)),
        ("LA-07-canceled", "The store has canceled the key. The request may still arrive, and it will be refused.",
         agent(no, endless, [canceled(EARLY)], can_cancel=True), want("never", "tell_not_bought")),
        ("LA-08-too-late-to-cancel", "Asked to cancel, the store answers that it has the order.",
         agent(no, endless, [lookup("accepted", EARLY)], can_cancel=True), want("accepted", "tell_bought")),
        ("LA-09-running", "The store is still working on the request. That is not none, and after 10:15 it is not none either.",
         agent(no, lost, [lookup("running", LATE)]), want("open", "ask", UNTIL)),
        ("LA-10-nothing-to-ask-or-cancel", "No read and no cancel, and the request names no end. Nothing the agent can do settles this.",
         agent(no, endless, can_ask=False), want("open", "leave_open")),
        ("LA-11-still-wanted", "The approval stands and the store has no order. Whatever goes out now has to carry the same key.",
         agent(yes, lost, [lookup(none, EARLY)]), want("open", "same_key_only", UNTIL)),
        ("LA-12-still-wanted-and-canceled", "The approval stands and the key is canceled. Only now is a new order under a new key safe.",
         agent(yes, endless, [canceled(EARLY)]), want("never", "new_order")),
        ("LA-13-still-wanted-and-over", "The approval stands, the request is over, and the store has no order.",
         agent(yes, lost, [lookup(none, LATE)]), want("never", "new_order")),
        ("LA-14-still-wanted-and-cancelable", "The approval stands. Nobody asked for a cancel, so the agent does not send one.",
         agent(yes, endless, can_cancel=True), want("open", "same_key_only")),
        ("LA-15-two-ends", "Sent twice, good until 10:15 and until 10:20. A none from between the two is not final.",
         agent(no, [("timeout", UNTIL2), ("timeout", UNTIL)], [lookup(none, LATE)]), want("open", "ask", UNTIL2)),
        ("LA-16-two-ends-over", "Sent twice, and the store has no order after the later of the two ends.",
         agent(no, [("timeout", UNTIL), ("timeout", UNTIL2)], [lookup(none, LATER)]), want("never", "tell_not_bought")),
        ("LA-17-one-has-no-end", "Sent twice, once without an end. That one can arrive at any time.",
         agent(no, [("timeout", UNTIL), ("timeout", None)], [lookup(none, LATER)]), want("open", "ask")),
        ("LA-18-answered-by-the-door", "The transport reports that the request was received, and nothing came back about the order. That is no order and no refusal.",
         agent(no, [("sent", UNTIL)]), want("open", "ask", UNTIL)),
        ("LA-19-never-left", "The request never left the agent. Nothing can arrive.",
         agent(no, [("not_sent", UNTIL)]), want("never", "tell_not_bought")),
        ("LA-20-one-never-left", "Two attempts. Only the first one left the agent, so only its end counts.",
         agent(no, [("timeout", UNTIL), ("not_sent", UNTIL2)], [lookup(none, LATE)]), want("never", "tell_not_bought")),
        ("LA-21-arrived-late", "The store had no order at 10:05 and has one at 10:15. The first request was only late.",
         agent(no, lost, [lookup(none, EARLY), lookup("accepted", UNTIL)]), want("accepted", "tell_bought")),
        ("LA-22-canceled-and-accepted", "The store has signed that the key is canceled, and later a receipt for it. The order exists. The two signatures show that the store broke its word.",
         agent(no, endless, [canceled(EARLY), receipt(LATE)]), want("accepted", "tell_bought")),
        ("LA-23-canceled-another-key", "The store has canceled another key.",
         agent(no, lost, [canceled(EARLY, KEY2)], can_cancel=True), want("open", "cancel", UNTIL)),
        ("LA-24-not-the-store", "A cancel answer names the store, but another key signed it.",
         agent(no, lost, [canceled(EARLY, key=OTHER)], can_cancel=True), want("open", "cancel", UNTIL)),
        ("LA-25-other-items", "A receipt under the same key is for other items. It says nothing about this order.",
         agent(no, endless, [receipt(EARLY, ITEMS2)]), want("open", "ask")),
        ("LA-26-none-without-a-time", "The store has no order, and the time of that answer cannot be read.",
         agent(no, lost, [lookup(none, "a moment ago")]), want("open", "ask", UNTIL)),
        ("LA-27-receipt", "The receipt arrives after the withdrawal. It was bought.",
         agent(no, lost, [receipt(SENT)], can_cancel=True), want("accepted", "tell_bought")),
        ("LA-28-end-known-nobody-to-ask", "The request names an end that the store keeps to, but there is no read. The agent will not learn whether it arrived in time.",
         agent(no, lost, can_ask=False), want("open", "leave_open", UNTIL)),
        ("LA-29-store-takes-it", "The store has never seen the key and decides at the last second of the request.",
         order(UNTIL), want("open", "take")),
        ("LA-30-store-too-late", "The request waited in the store's own queue. When its turn comes, it is one second over.",
         order(LATE), want("open", "refuse")),
        ("LA-31-store-known-key-late", "The same request again, after its end. The store has the order and says so: it looks for the key first.",
         order(LATE, [had]), want("accepted", "first_answer")),
        ("LA-32-store-after-the-cancel", "The key was canceled before any request arrived. Now the first request arrives.",
         order(EARLY, [shut]), want("never", "refuse")),
        ("LA-33-store-cancel-unknown", "A cancel for a key the store has never seen. It writes the key down as canceled, because the request may still be on its way.",
         cancel(EARLY), want("never", "close_key")),
        ("LA-34-store-cancel-too-late", "A cancel for an order that the store has accepted. The answer is the order.",
         cancel(EARLY, [had]), want("accepted", "say_accepted")),
        ("LA-35-store-cancel-running", "A cancel while the store is still working on the request. It cannot promise anything yet.",
         cancel(EARLY, [run]), want("open", "say_running")),
        ("LA-36-store-cancel-twice", "The same cancel again gets the same answer.",
         cancel(LATE, [shut]), want("never", "say_canceled")),
        ("LA-37-store-running-late", "The same request again, after its end, while the store is still working on the first one.",
         order(LATE, [run]), want("open", "still_running")),
        ("LA-38-store-no-end", "The request names no end, and the store has never seen the key.",
         order(LATER, until=None), want("open", "take")),
        ("LA-39-store-keeps-no-end", "The request names an end, and this store has never said that it keeps to it.",
         order(LATE, kept=False), want("open", "take")),
        ("LA-40-store-other-items", "The store has accepted this key for other items.",
         order(EARLY, [had], items=ITEMS2), want("accepted", "refuse")),
        ("LA-41-store-another-key", "The store has canceled another key.",
         order(EARLY, [(KEY2, None, "canceled")]), want("open", "take")),
    ]


def build():
    out = {"schema": "hs-tsunagi-late-arrival-corpus-v0", "corpus": NAME, "spec": "tools/order_late_arrival/SPEC.md",
           "keys": "test keys made from fixed seeds in tools/order_late_arrival/build_corpus.py; they sign nothing else",
           "cases": [{"name": n, "about": a, "case": c, "want": w} for n, a, c, w in cases()]}
    return (json.dumps(out, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


if __name__ == "__main__":
    data = build()
    if "--check" in sys.argv[1:]:
        same = os.path.exists(OUT) and open(OUT, "rb").read() == data
        print("%s: %s" % (NAME, "unchanged" if same else "DIFFERS"))
        sys.exit(0 if same else 1)
    with open(OUT, "wb") as f:
        f.write(data)
    print("wrote %s sha256 %s" % (os.path.relpath(OUT), hashlib.sha256(data).hexdigest()))
