# Terms frozen at dispatch: a reader, its wrong readers, and a run against another fixture

An agent sends a payment request with the digest of the terms the buyer approved. Afterwards the seller may change the
offer: a new price, a new destination, a withdrawn offer. Whether the payment settled those terms has to be read from
the terms whose digest left with the request, not from the offer as it is now and not from a copy someone edited later.

`terms-frozen-4.cjs` is a small reader of that question with 33 cases. fed8eb-arch wrote another fixture of the same
question in Python (17 cases) and posted it on
[aaif/wg-agentic-commerce#17](https://github.com/aaif/wg-agentic-commerce/issues/17) on 2026-12-26 at 16:30:57Z.
`cross.py` runs the two against each other: their cases through our reader, our cases through their `verify`, and the
bytes of the digest in Python and in Node.js.

| File | What it is |
| --- | --- |
| `terms-frozen-4.cjs` | The reader and its 33 cases. `node terms-frozen-4.cjs` prints `33/33 passed`. sha256 `cbb281a5...b3a1bf`. |
| `wrong_readers.py` | 28 readers, each with one line of the reader changed. Each must fail one of the 33 cases. |
| `mine.cjs` | Lets Python call the reader: its cases, `assess` on mapped cases, and the RFC 8785 form of JSON lines. |
| `cross.py` | The run against the other fixture. |
| `selftest.py` | All of the above without the other fixture, with a stand-in for it. `tsunagi-preview` runs it. |

```
node terms-frozen-4.cjs                  # 33/33 passed
python3 -I wrong_readers.py              # wrong readers: 28, missed: 0
python3 -I selftest.py                   # 0 failed
```

## What the reader asks

The digest covers the whole terms object written as RFC 8785 (sorted keys, no spaces), and the record must hold the
digest that left with the request. The payment must match the payer, destination, token and chain of those terms, be
final, and belong to the same attempt. The mode, `exact` or `minimum`, is declared in the terms and never assumed.
Two rules came with the third version. An amount of zero or less never settles, on either side: with `exact` a zero
paid against a zero owed is no payment, and with `minimum` a minimum of zero or below is met by nothing at all. Terms
that hold an unpaired surrogate (a UTF-16 code unit between U+D800 and U+DFFF without its other half), in a key or in a
value, are refused before any digest is made: RFC 8785 section 3.2.2.2 makes them an error, and writers do not agree on
their bytes (Node.js writes such a unit as a `\u` escape, Python's `json.dumps` with `ensure_ascii=False` gives text
that cannot be encoded as UTF-8). A full pair above U+FFFF is fine. minia2auk found both on
aaif/wg-agentic-commerce#17: the second version answered `settled` to amounts of zero and below zero.

The fourth version writes the digest text member by member. A JavaScript object lists names that look like array
indices, such as `"2"` and `"10"`, first and in number order, whatever order they were added in. So sorting the keys
into a new object and calling `JSON.stringify` on it, as the third version did, puts `"2"` before `"10"`, which is not
the order of RFC 8785 section 3.2.3. fed8eb-arch pointed this out on the same thread. The three new cases carry a `sent`
digest written by a separate Python program that sorts keys by their UTF-16 code units, not by this file: names that
look like numbers, the same one level down, and one name above U+FFFF beside one at U+E000. A fixture that makes both
the digest and its check with one helper cannot see this kind of error. Three of the 28 wrong readers are this mistake
and its neighbours: the third version's `canon`, keys sorted by code point, and keys sorted only at the top level.

## Running it against the other fixture

The other fixture has no licence, so it is not in this repository. Save the Python block of that comment yourself,
unchanged, and name its path. `cross.py` reads the file's sha256 before anything of it runs; if it is not
`2af7f300adf80a9a1d132224428252d02c06e70d847523f78cfde4aee892bb50`, it says so and runs nothing (exit status 3). The
file is code this project did not write, so run the harness with the network cut, for example on macOS:

```
sandbox-exec -p '(version 1)(allow default)(deny network*)' python3 -I cross.py --theirs PATH --out result.json
```

It then checks that their file prints the report hash they posted (`46ad245d...d59a`), runs both ways, and prints the
sha256 of the whole result. On 2026-12-27 that was `be1e4229972b9db04a399cdf038a7a8176f4835f26ee14cfb424e6a1b0ca050e`,
the same with each of Python 3.9 to 3.14 on each of Node.js 18, 20, 22 and 24. Exit status 0 means the same result.

What it said on 2026-12-27:

- Their 17 cases through our reader: the same on "paid" in 17. Their `CANCELLED` and `HOLD_TERMS_DRIFT` are `unknown` here.
- Our 33 cases through their `verify`: the same in 24. Three are a payment to another destination, a record of another
  attempt, and a payment not final yet: their proof has no place for destination, attempt or finality. Four have an
  amount of zero or less, which their `verify` answers `MATCH`. Two hold an unpaired surrogate in a member their terms
  have no place for, so the mapping leaves it out and their `verify` never sees it. The three new cases are the same
  there only because their terms have no place for the extra names either.
- The digest of their 8 terms objects is the same 64 hex digits in Node.js. Of 8,000 made-up terms, the bytes are the
  same for printable ASCII and control characters (2,000 of 2,000 each), and for none with U+007F or a character
  outside ASCII, because their digest writes JSON with `ensure_ascii=True`; with `ensure_ascii=False` all 2,000 are the
  same. `100.0`, `1e-7` and an integer above 2^53 come out apart. So do two pairs of keys with one above U+FFFF (beside
  U+FF5E, and beside U+E000): RFC 8785 sorts keys by UTF-16 code units, as Node.js does here, and Python's `sort_keys`
  sorts by code points. Names that look like numbers come out the same, at the top and one level down: `sort_keys`
  puts `"10"` before `"2"`, and so does `mine.cjs`, which writes member by member.

## Earlier versions

The first version had its digest over five named payment fields; their case `revision_drift` showed that it could not
tell an own copy at another revision from the frozen terms. The second version (sha256 `d2390ece...4dc10`, result
`3c70bd06...9fce`) fixed that and answered `settled` to amounts of zero or less. The third version (sha256
`f2194b0b...a1d1be`, result `04091b2e...4211`) fixed that and sorted keys into a new object, so names that look like
numbers came out in number order. None is kept here: each answers a case wrongly that the fourth version has, and the
wrong readers "digest over five named fields only", "no check that amounts are above zero" and "sorts the keys into a
new object (the third version)" are those mistakes, one line each.
