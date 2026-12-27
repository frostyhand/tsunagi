# ai-catalog-trust-v0: when does a trust manifest count?

An AI Catalog lists agents, tools and skills. Next to an entry stand trust manifests: signed statements by the publisher, or by
somebody else who has looked at the artifact. A reader has to decide, for each of them, whether it counts for this entry. If two
readers decide differently, the same catalog is trusted in one place and refused in the other.

The rules are in the AI Catalog specification. This corpus puts them into 153 cases, so that two readers can be compared without
asking either of them.

- Specification: [Agent-Card/ai-catalog](https://github.com/Agent-Card/ai-catalog) at `579333fa`, `specification/ai-catalog.md`,
  version 0.9, the release candidate for 1.0. Agentic Resource Discovery 1.0 builds its entries on this same commit.
- The specification is under CC BY 4.0. No text of it is copied into the cases; each case names the section that decides it.
- Not part of that project, and not its official test suite.

## Inputs

A case is one JSON object.

- `group`: `endorsement`, `extensions` or `catalog`, see below.
- `now`: the time at which the reader decides. The reader uses no clock tolerance.
- `catalog`: the catalog as text, exactly as it was served. Read it as text: a few cases are about how the JSON is written.
- `served`: `{url: body}`, what comes back from each URL. A URL that is not in it returns nothing. The reader fetches nothing
  else. The bytes of a body are its UTF-8 bytes.
- `ask`: in the group `extensions`, the names of the entry extensions the answer has to speak about.

Every name is under `.example`. The keys are test keys made from fixed seeds, and every signature is deterministic, so
`build_corpus.py` writes the same bytes on every run.

## Answers

**`endorsement`**, 129 cases: `{"manifests": [...]}`, one word for each trust manifest of the first entry, in its order.

- `publisher`: the manifest counts for this entry, and its signer is the publisher the entry's `urn:air` identifier names.
- `contributor`: it counts for this entry, and its signer is somebody else, or the identifier names no publisher.
- `none`: it does not count. Why, is up to the reader: a wrong signature, an unknown profile, a DID document that cannot be
  fetched and an artifact with another digest all end here.

A reader that refuses the whole document answers `{"manifests": "refused"}`, which reads as `none` for each.

**`extensions`**, 12 cases: the same, with `"extensions": {"<name>": ...}` for each name in `ask`, about the first manifest.

- `match`: the manifest counts, it selects this extension, and the digest is the extension's.
- `failed`: the manifest selects it and it cannot be confirmed, for any reason.
- `not_selected`: the manifest does not select it.

**`catalog`**, 12 cases: `{"catalog": "operator"}` when the catalog's own signature counts and its signer is the catalog's
`host.identifier`, otherwise `{"catalog": "none"}`.

## What decides

| Section of the specification | Cases |
|---|---|
| Entry Release Coverage | identifier, type, version, digest and URL of the subject equal the entry's, as text; a digest or a URL is there; both hold when both are there |
| Verifying Artifact Integrity | the bytes at the URL, or inline data in canonical form, have the digest |
| Signed Payload and JWS Construction | what is signed (everything but the object's own `signature.jws` and `additionalSignatures`), RFC 8785, the detached form, `typ`, `b64`, `crit` |
| Signature Acceptance and Time | times are compared as instants; from `issuedAt` on, and before `expiresAt` |
| Profile Selection | `did-web-v1` by its exact name, and no other rule in its place |
| The `did:web` Signer Profile, with its subsections | the form of the DID, ES256, `kid`, no key from the header, the DID document, `assertionMethod`, one method, its controller, its key |
| Contributor Identity | the signer is the contributor |
| Independent Contributions and Updates | one manifest does not change what another says |
| The `did:web` Publisher Profile | who is the publisher |
| Extension Digest Verification | the group `extensions` |
| Catalog Snapshot Coverage, The `did:web` Catalog Profile | the group `catalog` |

Three cases rest on a text the specification refers to: `lowercase-t-z` and `issued-short-hour` on RFC 3339, section 5.6, and
`jws-newline` on RFC 7515, section 2, which allows no line break in base64url.

## What the specification leaves open

These are not in the corpus, because a reader may go either way or because the text does not say.

1. A member that stands twice. A reader may refuse the document, or it keeps the last one. The corpus only holds cases in which
   both lead to the same answer.
2. A small tolerance for clocks is allowed. The cases `issued-now` and `expires-now` need a reader without one.
3. Is a digest with capital hexadecimal digits refused, or read as the same digest? The format says lower case; no sentence says
   what a reader does with the other.
4. RFC 3339 mentions a space between date and time for readability. Is `2026-12-01 09:00:00Z` a time here? And second 60?
5. The last character of a base64url text can carry bits that nobody uses. Is a signature in which they are not zero refused?
6. When one manifest is not even well formed (its `signature` is a number, say), does only this one not count, or may the whole
   document be refused? "Consumers evaluate each manifest independently" speaks for the first; a typed parser does the second.
7. Is `URN:AIR:` the standard `urn:air` syntax? RFC 8141 compares both parts without case.

## What a pass shows

That the reader, on these cases, lets a manifest count exactly when the specification at `579333fa` lets it. It does not show how
the reader fetches: every byte is handed to it, so its address checks, redirects, sizes and time limits are not tested here. It
says nothing about whether a claim in a manifest is true, nor about cases this corpus does not contain.

## Files

- `build_corpus.py` writes `tools/tsunagi/expected/ai-catalog-trust-v0.json`. The expected answers are written there by hand.
- `reader.py` and `reader.mjs` are two readers, written from the specification without each other's code. One refuses a member
  that stands twice, the other keeps the last one.
- `selftest.py` runs both on every case, runs 98 wrong readers that each break one rule and have to be caught by the case named
  beside them, and compares the two readers on several thousand damaged cases.

A reader by anyone else is welcome as a row: `tools/tsunagi/README.md` has the batch form.
