"""Builds tools/tsunagi/expected/order-record-holder-v0.json, the corpus described in SPEC.md beside this file.

RH-01 to RH-05 are fed8eb-arch's, from aaif/wg-agentic-commerce#17: their bytes, their public key and their signature, copied as
published. This file cannot sign with their key and does not need to. The other cases use a test key made from a fixed seed,
so the file comes out byte for byte the same on every run. The expected answers are written here by hand from SPEC.md.

    python3 tools/order_record_holder/build_corpus.py          writes the corpus
    python3 tools/order_record_holder/build_corpus.py --check  fails if the file on disk differs from what this builds
"""
import base64
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "order-record-holder-v0"
OUT = os.path.join(HERE, "..", "tsunagi", "expected", NAME + ".json")

THEIR_BYTES = b'{"case":"fictional-case-001","terms":"dummy-revision-1","outcome":"synthetic-only"}'
THEIR_PUBLIC = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
THEIR_SIGNATURE = ("049556184522846ed4c485c90b41ba3a74291284d86881c0957f6f6b8647e195"
                 "67abaaf487e365b0a62771bcdc94c3c38bcfbf5ac7a920e56ec90af040870a0c")

OURS, STRANGER = (Ed25519PrivateKey.from_private_bytes(hashlib.sha256((NAME + " test " + w).encode()).digest())
                  for w in ("signer", "stranger"))
TEXT = '{"order":"o-1001","for":"1 margherita pizza, 1 café au lait","outcome":"accepted"}'
RECORD, REVISED = TEXT.encode("utf-8"), TEXT.replace("accepted", "refused").encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def returned(raw, sig=None, key=OURS):
    return {"reply": "returned", "bytes_base64": base64.b64encode(raw).decode(), "sig_hex": sig or key.sign(raw).hex()}


NOT_FOUND, SILENT = {"reply": "not_found"}, {"reply": "no_answer"}


def theirs(*replies):
    return {"signer": {"ed25519_public_hex": THEIR_PUBLIC}, "named_sha256": sha(THEIR_BYTES), "replies": list(replies)}


def ours(*replies, named=sha(RECORD)):
    return {"signer": {"ed25519_public_hex": OURS.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()},
            "named_sha256": named, "replies": list(replies)}


def want(holder, copy):
    shown = copy == "valid"
    return {"holder": holder, "copy": copy, "record": "shown" if shown else "unknown", "next": "use_it" if shown else "ask_again"}


def flipped(raw):
    return bytes([raw[0] ^ 1]) + raw[1:]


def cases():
    good, sig = returned(RECORD), OURS.sign(RECORD).hex()
    return [
        ("RH-01-returned", "The holder returns the record.", theirs(returned(THEIR_BYTES, THEIR_SIGNATURE)), want("returned", "valid")),
        ("RH-02-silent", "The same record and the same dispute. The holder does not answer.", theirs(SILENT), want("no_answer", "none")),
        ("RH-03-not-found", "The same dispute. The holder says that it has no such record.", theirs(NOT_FOUND), want("not_found", "none")),
        ("RH-04-changed-bytes", "The record comes back with one bit changed.",
         theirs(returned(flipped(THEIR_BYTES), THEIR_SIGNATURE)), want("returned", "invalid")),
        ("RH-05-changed-signature", "The record comes back with one bit of its signature changed.",
         theirs(returned(THEIR_BYTES, flipped(bytes.fromhex(THEIR_SIGNATURE)).hex())), want("returned", "invalid")),
        ("RH-06-silent-then-returned", "No answer at first. Asked again, the holder returns the record.",
         ours(SILENT, good), want("returned", "valid")),
        ("RH-07-returned-then-silent", "The holder returned the record, and does not answer when it is asked again.",
         ours(good, SILENT), want("returned", "valid")),
        ("RH-08-not-found-then-returned", "The holder had no such record, and then it had.", ours(NOT_FOUND, good), want("returned", "valid")),
        ("RH-09-silent-then-not-found", "No answer, and then no such record.", ours(SILENT, NOT_FOUND), want("not_found", "none")),
        ("RH-10-changed-then-returned", "A changed copy first, then the record.",
         ours(returned(flipped(RECORD), sig), good), want("returned", "valid")),
        ("RH-11-another-record", "The holder returns another record of the same signer. It is signed, and it is not the one in dispute.",
         ours(returned(REVISED)), want("returned", "other")),
        ("RH-12-another-signer", "The right bytes, signed by somebody else.", ours(returned(RECORD, key=STRANGER)), want("returned", "invalid")),
        ("RH-13-no-digest", "Nobody wrote the digest down. One signed record came back.", ours(good, named=None), want("returned", "valid")),
        ("RH-14-no-digest-two-records", "Nobody wrote the digest down, and two different signed records came back.",
         ours(good, returned(REVISED), named=None), want("returned", "other")),
        ("RH-15-no-digest-twice-the-same", "Nobody wrote the digest down, and the same signed record came back twice.",
         ours(good, good, named=None), want("returned", "valid")),
        ("RH-16-utf-16", "The same text comes back as UTF-16, as some shells write it. These are not the bytes that were signed.",
         ours(returned(b"\xff\xfe" + TEXT.encode("utf-16-le"), sig)), want("returned", "invalid")),
        ("RH-17-byte-order-mark", "The same text comes back with a byte order mark in front.",
         ours(returned(b"\xef\xbb\xbf" + RECORD, sig)), want("returned", "invalid")),
        ("RH-18-written-anew", "The same JSON comes back, written anew with its members in another order.",
         ours(returned(json.dumps(json.loads(TEXT), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"), sig)),
         want("returned", "invalid")),
        ("RH-19-no-signature", "The right bytes come back without a signature.",
         ours({"reply": "returned", "bytes_base64": good["bytes_base64"], "sig_hex": ""}), want("returned", "invalid")),
        ("RH-20-never-asked", "Nobody has asked the holder yet.", ours(), want("no_answer", "none")),
        ("RH-21-another-then-silent", "Another record of the same signer first, then no answer.",
         ours(returned(REVISED), SILENT), want("returned", "other")),
        ("RH-22-another-and-the-right-one", "Another record of the same signer, and then the one in dispute.",
         ours(returned(REVISED), good), want("returned", "valid")),
    ]


def build():
    out = {"schema": "hs-tsunagi-record-holder-corpus-v0", "corpus": NAME, "spec": "tools/order_record_holder/SPEC.md",
           "from": "RH-01 to RH-05: fed8eb-arch in aaif/wg-agentic-commerce#17, with a public test key of their own that is no identity",
           "keys": "the other test keys are made from fixed seeds in tools/order_record_holder/build_corpus.py; they sign nothing else",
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
