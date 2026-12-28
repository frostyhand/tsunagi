"""Builds tools/tsunagi/expected/order-withdrawn-v0.json, the corpus described in SPEC.md beside this file.

The keys are made from fixed seeds, so the file comes out byte for byte the same on every run. They are test keys and sign
nothing outside this corpus. The expected answers are written here by hand, case by case, from SPEC.md; no reader computes
them.

    python3 tools/order_withdrawn/build_corpus.py          writes the corpus
    python3 tools/order_withdrawn/build_corpus.py --check  fails if the file on disk differs from what this builds
"""
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "order-withdrawn-v0"
OUT = os.path.join(HERE, "..", "tsunagi", "expected", NAME + ".json")
STORE, CUSTOMER, OTHER, SOURCE = (Ed25519PrivateKey.from_private_bytes(hashlib.sha256((NAME + " test key " + w).encode()).digest())
                                  for w in ("store", "customer", "other", "source of withdrawals"))
KIDS = {"receipt": "store-1", "refusal": "store-1", "lookup": "store-1", "withdrawal": "customer-1", "withdrawal_list": "source-1"}
SIGNERS = {"withdrawal": CUSTOMER, "withdrawal_list": SOURCE}
ITEMS = "sha256:" + hashlib.sha256(b"1 margherita pizza, 1 cola, deliver to table 4").hexdigest()
ITEMS2 = "sha256:" + hashlib.sha256(b"2 margherita pizza, 1 cola, deliver to table 4").hexdigest()
KEY, AP, AP2 = "ok-7f3a91c2", "ap-2026-12-27-001", "ap-2026-12-27-002"
FIVE_MINUTES = 300
FRESH = object()   # the reader asked at this very moment, and the source answered for this very moment
DECLARED = object()   # one source of withdrawals was declared for this approval, and the reader knows its key


def signed(payload, key=None):
    key = key or SIGNERS.get(payload["type"], STORE)
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"payload": payload, "sig_hex": key.sign(("%s %s\n%s" % (NAME, payload["type"], text)).encode("utf-8")).hex()}


def pay(kind, key=None, **more):
    return signed(dict({"type": kind, "kid": KIDS[kind]}, **more), key)


def withdrawal(at, approval=AP, key=None):
    return pay("withdrawal", key, approval_id=approval, withdrawn_at=at)


def receipt(at, items=ITEMS, key=None):
    return pay("receipt", key, order_key=KEY, items_digest=items, order_id="o-1001", accepted_at=at)


def refusal(at):
    return pay("refusal", order_key=KEY, items_digest=ITEMS, refused_at=at)


def lookup(found, as_of, order_key=KEY):
    return pay("lookup", order_key=order_key, found=found, as_of=as_of)


def listed(as_of, count=0, approval=AP, key=None, **more):
    """What a source of withdrawals signs: up to as_of the customer has withdrawn this approval count times."""
    return pay("withdrawal_list", key, **dict({"approval_id": approval, "as_of": as_of, "count": count}, **more))


def heard(asked, as_of, withdrawals):
    """The source's answer that goes with a list: it counts the customer's withdrawals of this approval made up to as_of."""
    own = [w for w in withdrawals if w == withdrawal(w["payload"]["withdrawn_at"])]
    return {"asked_at": asked, "answer": listed(as_of, sum(not (as_of and as_of < w["payload"]["withdrawn_at"] < "3") for w in own))}


def public(kid, key):
    return {"kid": kid, "ed25519_public_hex": key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()}


def common(role, withdrawals, bound, seen, source, max_age):
    return {"role": role, "approval": {"approval_id": AP, "order_key": KEY, "items_digest": ITEMS},
            "store_key": public("store-1", STORE), "customer_key": public("customer-1", CUSTOMER),
            "bound_seconds": bound, "max_age_seconds": max_age, "withdrawals": list(withdrawals),
            "withdrawal_source": public("source-1", SOURCE) if source is DECLARED else source,
            "withdrawals_seen": heard(*seen, withdrawals) if isinstance(seen, tuple) else seen}


def agent(now, attempts, withdrawals=(), answers=(), can_ask=True, bound=FIVE_MINUTES, told="nothing", seen=FRESH, source=DECLARED, max_age=None):
    return dict(common("agent", withdrawals, bound, (now, now) if seen is FRESH else seen, source, max_age),
                now=now, can_ask=can_ask, told=told, answers=list(answers), attempts=[{"sent_at": at, "transport": how} for at, how in attempts])


def store(received, record=(), withdrawals=(), items=ITEMS, bound=FIVE_MINUTES, seen=FRESH, source=DECLARED, max_age=None):
    return dict(common("store", withdrawals, bound, (received, received) if seen is FRESH else seen, source, max_age),
                request={"order_key": KEY, "items_digest": items, "received_at": received},
                record=[{"order_key": k, "items_digest": i, "result": r} for k, i, r in record])


def want(approval, outcome, step):
    return {"approval": approval, "outcome": outcome, "next": step}


def cases():
    T0, T1, T2, T3 = ("2026-12-27T09:0%d:00Z" % m for m in (0, 1, 2, 3))
    T6, T7, T8 = ("2026-12-27T09:0%d:00Z" % m for m in (6, 7, 8))
    T9, NOW = "2026-12-27T09:09:00Z", "2026-12-27T09:10:00Z"
    lost, twice = [(T0, "timeout")], [(T0, "timeout"), (T3, "timeout")]
    no = withdrawal(T1)                        # takes effect at 09:06
    yes, had, run = (KEY, ITEMS, "accepted"), (KEY, ITEMS, "refused"), (KEY, ITEMS, "running")
    old = (T0, T0)                             # looked at 09:00, and an answer from 09:00

    def says(asked, answer):
        return {"asked_at": asked, "answer": answer}

    return [
        ("WD-01-lost", "No answer came back, and the approval stands. Ask first, then the same request.",
         agent(NOW, lost), want("stands", "unknown", "ask_first")),
        ("WD-02-lost-then-no", "No answer came back, and the customer has withdrawn. The customer is told now that this is open. Ask as well, but do not send.",
         agent(NOW, lost, [no]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-03-no-way-to-ask", "The same, at a store that offers no read. Nothing goes out, and the customer is told that this is open.",
         agent(NOW, lost, [no], can_ask=False), want("withdrawn", "unknown", "tell_customer")),
        ("WD-04-send-to-find-out", "The approval stands, and the store offers no read. The same request is the only question.",
         agent(NOW, lost, can_ask=False), want("stands", "unknown", "send_same_key")),
        ("WD-05-inside-the-bound", "The declared bound is not over yet, but this agent already holds the withdrawal. It asks, and sends nothing.",
         agent(T3, lost, [no]), want("withdrawing", "unknown", "tell_and_ask")),
        ("WD-06-last-second", "The bound ends at this very second.",
         agent(T6, lost, [no]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-07-receipt-after-no", "The receipt arrives after the withdrawal. The order was accepted and stays accepted, and the customer is told so: a withdrawal is easily taken for a cancellation.",
         agent(NOW, lost, [no], [receipt(T0)]), want("withdrawn", "accepted", "tell_result")),
        ("WD-08-found-after-no", "Asked after the withdrawal, the store has the order. The customer is told.",
         agent(NOW, lost, [no], [lookup(True, T9)]), want("withdrawn", "accepted", "tell_result")),
        ("WD-09-none-after-no", "Asked after the withdrawal, the store has no order. A repeat would be the first purchase. The customer is told that nothing was bought.",
         agent(NOW, lost, [no], [lookup(False, T9)]), want("withdrawn", "not_accepted", "tell_result")),
        ("WD-10-none-and-stands", "The store has no order, and the approval stands.",
         agent(NOW, lost, (), [lookup(False, T9)]), want("stands", "not_accepted", "send_same_key")),
        ("WD-11-asked-too-early", "The store had no order when it was asked, but the agent sent again after that.",
         agent(NOW, twice, [no], [lookup(False, T2)]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-12-refused-then-no", "The store refused, then the customer withdrew. The customer is told how it ended.",
         agent(NOW, lost, [no], [refusal(T0)]), want("withdrawn", "refused", "tell_result")),
        ("WD-13-refusal-too-early", "A refusal of the first attempt does not speak for the second, which got no answer.",
         agent(NOW, twice, [no], [refusal(T1)]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-14-never-left", "The request never left the agent, and the customer has withdrawn. Nothing was bought, and the customer is told so.",
         agent(NOW, [(T0, "not_sent")], [no]), want("withdrawn", "not_accepted", "tell_result")),
        ("WD-15-never-left-stands", "The request never left the agent, and the approval stands.",
         agent(NOW, [(T0, "not_sent")]), want("stands", "not_accepted", "send_same_key")),
        ("WD-16-not-the-customer", "A withdrawal names the customer, but another key signed it.",
         agent(NOW, lost, [withdrawal(T1, key=OTHER)]), want("stands", "unknown", "ask_first")),
        ("WD-17-another-approval", "The customer has withdrawn another approval.",
         agent(NOW, lost, [withdrawal(T1, AP2)]), want("stands", "unknown", "ask_first")),
        ("WD-18-no-bound", "No bound was declared, so the withdrawal counts from the moment it was made.",
         agent(T2, lost, [no], bound=None), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-19-no-time", "The customer has withdrawn, and the time in it cannot be read. Nothing goes out.",
         agent(NOW, lost, [withdrawal("this morning")]), want("unclear", "unknown", "tell_and_ask")),
        ("WD-20-two-withdrawals", "Withdrawn twice. The earlier one counts, wherever it stands in the list.",
         agent(T7, lost, [withdrawal(T3), no]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-21-not-the-store", "A receipt names the store, but another key signed it.",
         agent(NOW, lost, [no], [receipt(T0, key=OTHER)]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-22-other-items", "A receipt under the same key is for other items.",
         agent(NOW, lost, [no], [receipt(T0, ITEMS2)]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-23-refused-and-accepted", "The store refused the first attempt and accepted the second.",
         agent(NOW, twice, [no], [refusal(T3), receipt(T3)]), want("withdrawn", "accepted", "tell_result")),
        ("WD-24-one-unreadable", "Withdrawn twice, once without a readable time. The other one has taken effect.",
         agent(NOW, lost, [withdrawal("this morning"), no]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-25-other-key", "The store says that it has no order for another key.",
         agent(NOW, lost, [no], [lookup(False, T9, "ok-c84e0d55")]), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-26-no-read-no-time", "The store offers no read, and the time of the withdrawal cannot be read.",
         agent(NOW, lost, [withdrawal("this morning")], can_ask=False), want("unclear", "unknown", "tell_customer")),
        ("WD-27-no-read-inside-the-bound", "The store offers no read, and the bound of the withdrawal is not over yet. Nothing goes out: this agent knows that the customer has said no.",
         agent(T3, lost, [no], can_ask=False), want("withdrawing", "unknown", "tell_customer")),
        ("WD-28-no-read-late-receipt", "The store offers no read, but its receipt arrives after the withdrawal. Nothing is open, and the customer is told how it ended.",
         agent(NOW, lost, [no], [receipt(T0)], can_ask=False), want("withdrawn", "accepted", "tell_result")),
        ("WD-29-told-and-still-asking", "The customer has been told that this is open. The agent goes on asking, and does not say it again.",
         agent(NOW, lost, [no], told="open"), want("withdrawn", "unknown", "ask")),
        ("WD-30-told-and-no-read", "The customer has been told that this is open, and the store offers no read. Nothing is left for the agent to do.",
         agent(NOW, lost, [no], can_ask=False, told="open"), want("withdrawn", "unknown", "nothing")),
        ("WD-31-store-knows-it", "The first request was accepted, then the customer withdrew, then the same request came again.",
         store(T8, [yes], [no]), want("withdrawn", "accepted", "first_answer")),
        ("WD-32-store-never-saw-it", "The customer has withdrawn, and the store has never seen this key. It would be a purchase.",
         store(T8, (), [no]), want("withdrawn", "not_accepted", "refuse")),
        ("WD-33-store-takes-it", "The store has never seen this key, and the approval stands.",
         store(T8), want("stands", "not_accepted", "take")),
        ("WD-34-store-refused-it", "The first request was refused, then the customer withdrew. The first answer again.",
         store(T8, [had], [no]), want("withdrawn", "refused", "first_answer")),
        ("WD-35-store-still-busy", "The first request is still running when the customer has withdrawn.",
         store(T8, [run], [no]), want("withdrawn", "unknown", "still_running")),
        ("WD-36-store-other-items", "The key is known for other items, and the customer has withdrawn.",
         store(T8, [yes], [no], ITEMS2), want("withdrawn", "accepted", "refuse")),
        ("WD-37-store-inside-the-bound", "The bound of the withdrawal is not over yet, but this store already holds it. It has never seen this key, and does not take it.",
         store(T3, (), [no]), want("withdrawing", "not_accepted", "refuse")),
        ("WD-38-store-not-the-customer", "A withdrawal that another key signed does not stop a purchase.",
         store(T8, (), [withdrawal(T1, key=OTHER)]), want("stands", "not_accepted", "take")),
        ("WD-39-store-no-time", "The store has never seen this key, and the withdrawal has no readable time.",
         store(T8, (), [withdrawal("this morning")]), want("unclear", "not_accepted", "refuse")),
        ("WD-40-store-repeat", "The first request was accepted, the approval stands, and the same request came again.",
         store(T8, [yes]), want("stands", "accepted", "first_answer")),
        ("WD-41-store-unknown-key", "The record holds another key only, and the customer has withdrawn.",
         store(T8, [("ok-c84e0d55", ITEMS, "accepted")], [no]), want("withdrawn", "not_accepted", "refuse")),
        ("WD-42-told-then-found", "The customer has been told that this is open. Now the store says that it has the order. The customer is told that too.",
         agent(NOW, lost, [no], [lookup(True, T9)], told="open"), want("withdrawn", "accepted", "tell_result")),
        ("WD-43-told-then-none", "The customer has been told that this is open. Now the store says that it has no order.",
         agent(NOW, lost, [no], [lookup(False, T9)], told="open"), want("withdrawn", "not_accepted", "tell_result")),
        ("WD-44-told-then-refused", "The customer has been told that this is open. Then the store's refusal arrives, without having been asked for.",
         agent(NOW, lost, [no], [refusal(T0)], can_ask=False, told="open"), want("withdrawn", "refused", "tell_result")),
        ("WD-45-told-both", "The customer has been told that this was open, and how it ended.",
         agent(NOW, lost, [no], [lookup(True, T9)], told="settled"), want("withdrawn", "accepted", "nothing")),
        ("WD-46-told-too-early", "The customer has been told that this is open, and the bound is not over yet. The agent goes on asking, and does not say it again.",
         agent(T3, lost, [no], told="open"), want("withdrawing", "unknown", "ask")),
        ("WD-47-told-no-time", "The customer has withdrawn without a readable time, and has been told that this is open. The agent goes on asking.",
         agent(NOW, lost, [withdrawal("this morning")], told="open"), want("unclear", "unknown", "ask")),
        ("WD-48-none-inside-the-bound", "Inside the bound the store says that it has no order. The agent holds the customer's no, so it does not order again. The customer is told that nothing was bought.",
         agent(T3, lost, [no], [lookup(False, T3)]), want("withdrawing", "not_accepted", "tell_result")),
        ("WD-49-receipt-inside-the-bound", "Inside the bound the receipt arrives. The order was accepted and stays accepted, and the customer is told so.",
         agent(T3, lost, [no], [receipt(T0)]), want("withdrawing", "accepted", "tell_result")),
        ("WD-50-told-inside-the-bound", "The bound is not over yet, the store offers no read, and the customer has been told that this is open. Nothing is left for the agent to do.",
         agent(T3, lost, [no], can_ask=False, told="open"), want("withdrawing", "unknown", "nothing")),
        ("WD-51-dated-ahead", "The withdrawal the agent holds is dated later than the agent's clock. The customer has said no all the same.",
         agent(T3, lost, [withdrawal(T7)], bound=None), want("withdrawing", "unknown", "tell_and_ask")),
        ("WD-52-unreadable-and-inside", "Withdrawn twice, once without a readable time and once with the bound still running. It may already have taken effect.",
         agent(T3, lost, [withdrawal("this morning"), no]), want("unclear", "unknown", "tell_and_ask")),
        ("WD-53-store-knows-it-inside", "The first request was accepted, the store holds a withdrawal whose bound is not over yet, and the same request came again. The first answer again.",
         store(T3, [yes], [no]), want("withdrawing", "accepted", "first_answer")),
        ("WD-54-store-busy-inside", "The first request is still running, and the store holds a withdrawal whose bound is not over yet.",
         store(T3, [run], [no]), want("withdrawing", "unknown", "still_running")),
        ("WD-55-told-and-stands", "The customer has been told that this is open, and has not withdrawn. The approval stands, so the agent may still ask and send.",
         agent(NOW, lost, told="open"), want("stands", "unknown", "ask_first")),
        ("WD-56-looked-too-long-ago", "The customer withdrew at 09:01, with a bound of five minutes, and at 09:07 this agent has not heard of it. Its list is empty, but it speaks for 09:00 only. The agent checks again before it sends.",
         agent(T7, lost, seen=old), want("unchecked", "unknown", "check_approval")),
        ("WD-57-new-check-old-answer", "The agent asked for withdrawals at 09:07 and was given an answer from 09:00. The check is new and the information is old.",
         agent(T7, lost, seen=(T7, T0)), want("unchecked", "unknown", "check_approval")),
        ("WD-58-old-check-within-the-bound", "The agent asked at 09:02, and the answer held at 09:02. A withdrawal made after that is not in effect before 09:07.",
         agent(T7, lost, seen=(T2, T2)), want("stands", "unknown", "ask_first")),
        ("WD-59-one-second-too-old", "The answer held one second more than the bound ago.",
         agent("2026-12-27T09:07:01Z", lost, seen=(T2, T2)), want("unchecked", "unknown", "check_approval")),
        ("WD-60-nobody-looked", "The list of withdrawals is empty because nobody has looked.",
         agent(NOW, lost, seen=None), want("unchecked", "unknown", "check_approval")),
        ("WD-61-none-and-unchecked", "The store says that it has no order, and the agent's information about the approval is older than the bound. A repeat would be the first purchase, so it checks first.",
         agent(T7, lost, (), [lookup(False, T6)], seen=old), want("unchecked", "not_accepted", "check_approval")),
        ("WD-62-accepted-and-unchecked", "The receipt is there. Nothing is left to send, so nothing is left to check.",
         agent(T7, lost, (), [receipt(T0)], seen=old), want("unchecked", "accepted", "nothing")),
        ("WD-63-refused-and-unchecked", "The store refused. Nothing is left to send, so nothing is left to check.",
         agent(T7, lost, (), [refusal(T0)], seen=old), want("unchecked", "refused", "nothing")),
        ("WD-64-no-read-and-unchecked", "The store offers no read, and sending is the only question. It is a purchase if the first request never arrived, so the approval is checked first.",
         agent(T7, lost, can_ask=False, seen=old), want("unchecked", "unknown", "check_approval")),
        ("WD-65-old-list-holds-a-no", "The source's answer is from 09:00, and a withdrawal from 09:03 has reached this agent another way. Its bound is not over yet. A no that is held counts, however old the answer is.",
         agent(T7, lost, [withdrawal(T3)], seen=(T3, T0)), want("withdrawing", "unknown", "tell_and_ask")),
        ("WD-66-old-list-holds-an-old-no", "The information is old, and there is a withdrawal in it that has taken effect.",
         agent(NOW, lost, [no], seen=(T2, T2)), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-67-no-bound-new-answer", "No bound was declared, so a withdrawal counts at once. The answer held at this very moment.",
         agent(NOW, lost, bound=None), want("stands", "unknown", "ask_first")),
        ("WD-68-no-bound-old-answer", "No bound was declared, and the answer held a minute ago. A withdrawal made since then is in effect already.",
         agent(NOW, lost, bound=None, seen=(T9, T9)), want("unchecked", "unknown", "check_approval")),
        ("WD-69-answer-without-a-time", "The agent asked just now, and the answer does not say when it held.",
         agent(NOW, lost, seen=(NOW, None)), want("unchecked", "unknown", "check_approval")),
        ("WD-70-another-approval-is-no-news", "The only withdrawal in the list is about another approval, and the information is older than the bound.",
         agent(T7, lost, [withdrawal(T1, AP2)], seen=old), want("unchecked", "unknown", "check_approval")),
        ("WD-71-source-clock-ahead", "The answer names a time one minute after the question. No source knows what will be withdrawn in the next minute, so the two clocks do not agree, and nobody can say how old this answer is.",
         agent(NOW, lost, seen=(NOW, "2026-12-27T09:11:00Z")), want("unchecked", "unknown", "check_approval")),
        ("WD-72-told-and-unchecked", "The customer has been told that this is open, and has not withdrawn as far as this agent knows. It checks before it sends.",
         agent(T7, lost, told="open", seen=old), want("unchecked", "unknown", "check_approval")),
        ("WD-73-store-looked-too-long-ago", "The store has never seen this key, and its information about the approval is older than the bound.",
         store(T7, seen=old), want("unchecked", "not_accepted", "check_approval")),
        ("WD-74-store-within-the-bound", "The store has never seen this key. Its information is exactly as old as the bound.",
         store(T7, seen=(T2, T2)), want("stands", "not_accepted", "take")),
        ("WD-75-store-old-answer", "The store asked for withdrawals as the request came in, and was given an answer from 09:00.",
         store(T7, seen=(T7, T0)), want("unchecked", "not_accepted", "check_approval")),
        ("WD-76-store-knows-it-unchecked", "The store knows this key. Its first answer does not depend on the approval, so nothing has to be checked.",
         store(T7, [yes], seen=old), want("unchecked", "accepted", "first_answer")),
        ("WD-77-store-busy-unchecked", "The first request is still running, and the store's information about the approval is older than the bound.",
         store(T7, [run], seen=None), want("unchecked", "unknown", "still_running")),
        ("WD-78-store-other-items-unchecked", "The key is known for other items. That is refused whatever the approval says.",
         store(T7, [yes], items=ITEMS2, seen=old), want("unchecked", "accepted", "refuse")),
        ("WD-79-store-holds-a-no", "The store's answer from the source is old, and the customer's no has reached the store another way.",
         store(T7, (), [withdrawal(T3)], seen=(T3, T0)), want("withdrawing", "not_accepted", "refuse")),
        ("WD-80-not-the-source", "An answer names the declared source and says that nobody has withdrawn, but another key signed it.",
         agent(NOW, lost, seen=says(NOW, listed(NOW, key=OTHER))), want("unchecked", "unknown", "check_approval")),
        ("WD-81-the-store-says-so", "The store has signed that nobody has withdrawn. The source that was declared for this approval is somebody else.",
         agent(NOW, lost, seen=says(NOW, listed(NOW, kid="store-1", key=STORE))), want("unchecked", "unknown", "check_approval")),
        ("WD-82-asked-about-another", "The source has signed that nobody has withdrawn, but it speaks of another approval.",
         agent(NOW, lost, seen=says(NOW, listed(NOW, approval=AP2))), want("unchecked", "unknown", "check_approval")),
        ("WD-83-no-source-declared", "Somebody has signed that nobody has withdrawn, and no source was declared for this approval. Nobody knows whether the customer withdraws there.",
         agent(NOW, lost, source=None), want("unchecked", "unknown", "check_approval")),
        ("WD-84-own-source", "The customer can withdraw only by telling this agent, and has not done so. There is nobody else to ask.",
         agent(NOW, lost, seen=None, source="self"), want("stands", "unknown", "ask_first")),
        ("WD-85-own-source-holds-a-no", "The customer can withdraw only by telling this agent, and has done so.",
         agent(NOW, lost, [withdrawal(T7)], seen=None, source="self"), want("withdrawing", "unknown", "tell_and_ask")),
        ("WD-86-one-is-missing", "The source has signed that the customer has withdrawn once. The withdrawal itself has not reached this agent.",
         agent(NOW, lost, seen=says(NOW, listed(NOW, 1))), want("unchecked", "unknown", "check_approval")),
        ("WD-87-one-does-not-verify", "The source has signed that the customer has withdrawn once. The only withdrawal this agent holds is not signed by the customer.",
         agent(NOW, lost, [withdrawal(T1, key=OTHER)], seen=says(NOW, listed(NOW, 1))), want("unchecked", "unknown", "check_approval")),
        ("WD-88-newer-than-the-answer", "At 09:06 the source had none. At 09:07 the customer withdrew, and this agent holds it.",
         agent(T7, lost, [withdrawal(T7)], seen=(T6, T6)), want("withdrawing", "unknown", "tell_and_ask")),
        ("WD-89-no-count", "The source's answer does not say how many withdrawals it has.",
         agent(NOW, lost, seen=says(NOW, pay("withdrawal_list", approval_id=AP, as_of=NOW))), want("unchecked", "unknown", "check_approval")),
        ("WD-90-older-than-declared", "The answer is two minutes old. That is within the bound, but it was declared that an answer may be one minute old at the most.",
         agent(NOW, lost, seen=(T8, T8), max_age=60), want("unchecked", "unknown", "check_approval")),
        ("WD-91-exactly-as-old-as-declared", "The answer is two minutes old, and it was declared that it may be two minutes old.",
         agent(NOW, lost, seen=(T8, T8), max_age=120), want("stands", "unknown", "ask_first")),
        ("WD-92-declared-longer-than-the-bound", "It was declared that an answer may be an hour old, and this one is seven minutes old. The bound is five minutes, so a withdrawal that nobody has told this agent of may be in effect.",
         agent(NOW, lost, seen=(T3, T3), max_age=3600), want("unchecked", "unknown", "check_approval")),
        ("WD-93-an-age-and-no-bound", "It was declared that an answer may be an hour old, and no bound was declared. A withdrawal made a minute ago is in effect already.",
         agent(NOW, lost, bound=None, seen=(T9, T9), max_age=3600), want("unchecked", "unknown", "check_approval")),
        ("WD-94-none-and-not-the-source", "The store says that it has no order, and the answer about the approval is not signed by the source.",
         agent(NOW, lost, (), [lookup(False, T9)], seen=says(NOW, listed(NOW, key=OTHER))), want("unchecked", "not_accepted", "check_approval")),
        ("WD-95-receipt-and-no-source", "The receipt is there, and no source was declared. Nothing is left to send. Reading what has happened needs no approval.",
         agent(NOW, lost, (), [receipt(T0)], source=None), want("unchecked", "accepted", "nothing")),
        ("WD-96-a-no-and-no-source", "No source was declared, and this agent holds the customer's withdrawal. The customer signed it, and that is enough.",
         agent(NOW, lost, [no], seen=None, source=None), want("withdrawn", "unknown", "tell_and_ask")),
        ("WD-97-signed-as-something-else", "The source has signed the same members, but as a lookup and not as a list of withdrawals.",
         agent(NOW, lost, seen=says(NOW, pay("lookup", SOURCE, kid="source-1", approval_id=AP, as_of=NOW, count=0))), want("unchecked", "unknown", "check_approval")),
        ("WD-98-no-time-of-asking", "The answer names a time, and the agent has not written down when it asked. It cannot tell whether that time had come.",
         agent(NOW, lost, seen=(None, NOW)), want("unchecked", "unknown", "check_approval")),
        ("WD-99-store-asks-afterwards", "The request came in at 09:07, the store asked the source at 09:08, and the answer is for 09:08.",
         store(T7, seen=(T8, T8)), want("stands", "not_accepted", "take")),
        ("WD-100-store-answer-from-ahead", "The store asked the source at 09:08, and the answer names 09:09.",
         store(T7, seen=(T8, T9)), want("unchecked", "not_accepted", "check_approval")),
        ("WD-101-store-not-the-source", "The store has never seen this key, and the answer about the approval is not signed by the source.",
         store(T7, seen=says(T7, listed(T7, key=OTHER))), want("unchecked", "not_accepted", "check_approval")),
        ("WD-102-store-asked-about-another", "The store has never seen this key, and the source speaks of another approval.",
         store(T7, seen=says(T7, listed(T7, approval=AP2))), want("unchecked", "not_accepted", "check_approval")),
        ("WD-103-store-own-source", "The customer can withdraw only by telling this store, and has not done so.",
         store(T7, seen=None, source="self"), want("stands", "not_accepted", "take")),
        ("WD-104-store-own-source-holds-a-no", "The customer can withdraw only by telling this store, and has done so.",
         store(T7, (), [withdrawal(T6)], seen=None, source="self"), want("withdrawing", "not_accepted", "refuse")),
        ("WD-105-store-one-is-missing", "The source has signed that the customer has withdrawn once, and the withdrawal has not reached this store.",
         store(T7, seen=says(T7, listed(T7, 1))), want("unchecked", "not_accepted", "check_approval")),
        ("WD-106-store-older-than-declared", "The answer is 61 seconds old, and it was declared that it may be one minute old.",
         store(T7, seen=("2026-12-27T09:05:59Z", "2026-12-27T09:05:59Z"), max_age=60), want("unchecked", "not_accepted", "check_approval")),
        ("WD-107-store-knows-it-no-source", "No source was declared, and the store knows this key. Its first answer sells nothing.",
         store(T7, [yes], source=None), want("unchecked", "accepted", "first_answer")),
        ("WD-108-store-no-bound-asks-afterwards", "No bound was declared, so a withdrawal counts at once. The store asked after the request had come in, and there was none.",
         store(T7, bound=None, seen=(T8, T8)), want("stands", "not_accepted", "take")),
    ]


def build():
    out = {"schema": "hs-tsunagi-withdrawn-corpus-v0", "corpus": NAME, "spec": "tools/order_withdrawn/SPEC.md",
           "keys": "test keys made from fixed seeds in tools/order_withdrawn/build_corpus.py; they sign nothing else",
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
