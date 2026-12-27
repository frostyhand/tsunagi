# order-record-holder-v0: the one who keeps the record does not answer

Two sides argue about an order. A signed record of it was made when the order was placed, and somebody else keeps it: the
store, a payment service, an archive. One side asks for it. What does the reader know when the record comes back, when it comes
back changed, and when nothing comes back at all?

fed8eb-arch made the first pair for aaif/wg-agentic-commerce#17: the same bytes, the same signature and the same dispute, once
with a holder who returns the record and once with a holder who stays silent. A reader that calls the second one invalid is
wrong. Nothing was read, so nothing was found to be wrong. Cases RH-01 to RH-05 are fed8eb-arch's, with their bytes, their public
key and their signature as published.

A record that nobody returns does not show that the order failed, and it is no permission to order again.

## Inputs

A case is one JSON object.

- `signer`: `{ed25519_public_hex}`, 64 lower-case hexadecimal digits. The key that signed the record, known to both sides
  before the dispute.
- `named_sha256`: the SHA-256 of the record's bytes, written down by both sides before the dispute, 64 lower-case hexadecimal
  digits, or null when nobody wrote it down.
- `replies`: a list with one entry for every time the holder was asked:
  - `{"reply": "returned", "bytes_base64", "sig_hex"}`: something came back;
  - `{"reply": "not_found"}`: the holder says that it has no such record;
  - `{"reply": "no_answer"}`: nothing came back in time.

`bytes_base64` is standard Base64 with its padding. `sig_hex` is 128 lower-case hexadecimal digits, an Ed25519 signature over
the bytes as they are. The bytes are not parsed, not decoded and not written anew: the same text in another encoding, or the
same JSON with another space in it, is another record.

## Rules

1. A copy is something the holder returned. It is
   - `invalid` when its signature does not verify over its bytes under `signer`, or cannot be read;
   - otherwise `other` when `named_sha256` is a digest and the bytes have a different one. The signer signed it, but it is not
     the record that the two sides mean;
   - otherwise `valid`.
2. `holder`: `returned` when any reply returned something, otherwise `not_found` when any reply said so, otherwise `no_answer`.
   With no reply at all it is `no_answer`.
3. `copy`: the best copy that came back, in the order `valid`, `other`, `invalid`; `none` when nothing was returned. A later
   silence does not take a valid copy back.
4. `record`: `shown` when `copy` is `valid`, otherwise `unknown`. A changed copy says something about that copy, not about the
   record.
5. `next`: `use_it` when the record is shown, otherwise `ask_again` (this holder later, or another one who keeps a copy).

The answer for a case is `{holder, copy, record, next}`.

When `named_sha256` is null and two valid copies with different bytes came back, the signer has signed two records and nobody
wrote down which one counts. Then `copy` is `other`, `record` is `unknown` and `next` is `ask_again`.

## Who else has run it

lumirosh ran the readers of this corpus at commit 6e34106, 22 of 22, and says so in aaif/wg-agentic-commerce#17.

## What a pass shows

That the checker, on these cases, keeps "the holder did not answer" and "the holder has no such record" apart from "the record
is invalid", reads the bytes as they came, and does not take another signed record for the one in dispute. It does not show
that a holder keeps its records, who the signer is, nor that what a valid record says is true.
