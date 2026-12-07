# Reply Verifier

Version: 1.1.0

`verify-reply` checks the Bitcoin signature of a Koinvote reply: that the
reply's plaintext was signed by the key of the address that replied, or, for a
multisig address, by as many of its keys as it requires. It checks
single-signature and multisig replies with the same code the Koinvote backend
uses to accept them. If you give it the answer's original text, it also checks
that the SHA-256 written in the plaintext is the hash of that answer. Given a
receipt file, it checks the server's signature on the receipt and the reply
signature inside it.

It works entirely offline: it opens no network connection, looks for no
updates and sends nothing anywhere.

## Build

You need Go 1.21 or later. The tool asks for Go 1.26; with an older Go, the
`go` command downloads Go 1.26 by itself the first time (this is what Go does
by default since 1.21). Building the first time also downloads the Go modules
listed in `go.mod` from proxy.golang.org, checked against `go.sum`. Running
the tool needs no network.

```
git clone https://github.com/koinvote/event-verifier.git
cd event-verifier
git pull
cd reply-verifier
go build -o verify-reply .
./verify-reply
```

On Windows, build with `go build -o verify-reply.exe .`. Typing and pasting
into the questions has not been tested in a Windows console.

## Try it first

Four sample replies are included. Each file holds the four answers, one per
line:

```
./verify-reply < examples/multisig-2of3.txt     # a 2-of-3 multisig reply (P2WSH)
./verify-reply < examples/multisig-tr-2of3.txt  # a 2-of-3 multisig reply (P2TR, multi_a)
./verify-reply < examples/multisig-15of15.txt   # a 15-of-15 multisig reply, the longest signature
./verify-reply < examples/single-bip137.txt     # a single-signature reply (P2PKH, BIP-137)
```

All four must print `Verification passed.` If any does not, the build is
wrong: stop and report it, rather than concluding anything about a reply.

The keys behind these samples are public test keys and their addresses hold
nothing.

## Usage

Run it and paste what it asks for, from the reply card: the address, the
plaintext and the signature, then the answer's original text, or Enter to
skip it.

```
$ ./verify-reply
Bitcoin address: bc1q…
Plaintext: koinvote.com | type:single | SHA256(85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e) | 01JGOLDEN00000000000000001 | 1765000000 | a1B2c3D4e5
Signature: ful…
Answer text (optional, press Enter to skip): Yes

Verification passed.
Signature: valid. This address is a 2-of-3 multisig; the signature contains 2 valid signatures over exactly this plaintext.
Answer: matches. Its SHA-256 (85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e) is the one in the plaintext.
```

White space before and after each line you type is removed. Enter on an
empty line asks the same question again, except for the answer, which is
optional. Ctrl-C cancels. With input redirected from a file or a pipe, the
tool asks nothing and reads one line per question.

Flags:

- `--signature-file <file>` reads the signature from a text file instead of
  asking for it. The file must hold the signature only, on one line.
- `--answer-file <file>` reads the answer's text from a file instead of
  asking for it: an answer with line breaks cannot be typed on one line.
  Windows line endings (CR LF) are read as LF, which is what the site sends.
- `--receipt <file>` checks a receipt file downloaded after replying (see
  [Receipts](#receipts)). The address, plaintext and signature are taken
  from the receipt; only the answer is asked for.
- `--receipt-pubkey <key>` with `--receipt`: the server's public key
  (Base64) to check the receipt with, instead of the built-in list.
- `--version` prints the version and the backend commit its checks come from.

The files may be up to 65,536 bytes; a UTF-8 byte order mark at the start is
ignored.

## Output and exit status

The first line is the verdict, and the lines under it say what each check
found.

| Verdict | Meaning | Exit status |
|---|---|---|
| `Verification passed.` | Every check made passed. | 0 |
| `Verification failed.` | A check was made and failed: the signature, the answer or the receipt is not right. | 1 |
| `Could not verify.` | Something could not be checked, and nothing failed: the input is missing, cut off or not what was expected. The line under it says what. | 2 |

The tool also exits with 2 after a mistake on the command line, with 130 when
cancelled with Ctrl-C, and with 143 or 129 when terminated or hung up while
asking.

When a signature is not valid, a `Detail:` line under it gives the reason the
verification code returned.

An answer left empty is not checked (`Answer: not checked.`), and the verdict
is about the signature alone. An answer that does not match fails the
verification: enter the answer exactly as it was written, in its original
language. If the reply page shows a translation, switch to the original
first.

## What "passed" means

The signature was made with the key of this address (for a multisig address,
with as many of its keys as it requires) over exactly this plaintext. If the
answer matched, the hash in the plaintext is the SHA-256 of the answer you
entered: for a single-choice event the option's text, for an open-ended event
the answer without leading or trailing white space.

It does not check anything else, in particular not:

- the address's balance, or the event's state and deadline;
- whether the reply is still the address's current one (an older reply
  replaced by a newer one from the same address still has a valid signature);
- which to_sign version a multisig request asked for (BIP-322 allows 0 and 2,
  and both are accepted);
- the limit on replies per day;
- whether the server received the reply. A receipt shows that.

A plaintext that is not in the Koinvote format
(`koinvote.com | type:… | SHA256(…) | …`) can still have a valid signature;
the tool then says so and cannot check an answer against it.

## Accepted signatures

The same as the Koinvote backend, on Bitcoin mainnet:

| Address | Signature |
|---|---|
| `1…` (P2PKH) | BIP-137 |
| `3…` (P2SH-P2WPKH) | BIP-137 |
| `bc1q…`, 42 characters (P2WPKH) | BIP-137, or BIP-322 simple |
| `bc1p…` (P2TR) | BIP-137, or BIP-322 simple made of a single key-path Schnorr signature (a script-path spend is refused; for multisig, see below) |
| `bc1q…`, 62 characters (P2WSH), or `3…` (P2SH-P2WSH, P2SH): an m-of-n multisig | BIP-322 full, starting with `ful`: a standard `OP_CHECKMULTISIG` script with 1 <= m <= n <= 15 and compressed keys, signed by exactly m of the keys |
| `bc1p…` (P2TR): an m-of-n multisig, from 1.1.0 | BIP-322 full, starting with `ful`: a script-path spend of a single leaf (leaf version `0xc0`) holding a `multi_a` script with 1 <= m <= n <= 15 and x-only keys, signed by exactly m of the keys; each signature 64 bytes, or 65 ending in SIGHASH_ALL |

A multisig signature is also refused when it is made over the non-standard
form Trezor signs (an `OP_RETURN OP_0` output), and when it sets a time lock
(nLockTime or nSequence).

The address must be written exactly as the reply card shows it: a `bc1`
address in lowercase.

## Long signatures

A terminal's standard line editing takes about 1,024 bytes on a line on macOS
(about 4,096 on Linux), and a 15-of-15 multisig signature is about 2,280
characters. So the tool reads what you type itself, with no such limit: paste
the signature as it is.

A line of 4,096 characters or more cannot be a signature Koinvote accepts, and
is reported as too long or cut off. If that happens, or a pasted signature
seems to have been cut, save it in a text file and run
`./verify-reply --signature-file <file>`.

## Receipts

After a reply the site offers a receipt to download,
`koinvote-receipt-<event>.json`. It is signed by the server with Ed25519.

```
./verify-reply --receipt koinvote-receipt-<event>.json
```

checks that the server's signature on the receipt is valid, that the
receipt's fields are exactly what the server signed, and then the reply
signature in it, as above.

The tool knows the public keys koinvote.com publishes, by key ID:

| Key ID | Public key (Base64) |
|---|---|
| `kvpub_1` | `ED/kBYrzVcJp07jrGCMvRMvgSeJjdgidkiLF1TWVMyo=` |
| `kvpub_2` | `zpZeJrbkCI41aIbFIKJqHjg1Hs4jgMNaA9W2wHQPXSs=` |

These are listed on the site's verification page and at
`https://koinvote.com/api/v1/receipt/pub-keys`. If the site has started using
a key that is not in this table, the tool says so: copy the key from the
verification page and run again with `--receipt-pubkey <key>`. Receipts from
Koinvote's test site are checked the same way, with the key the test site's
verification page lists.

## Where the rules come from

`internal/pkg/multisig` and `internal/pkg/signature` are byte-for-byte copies
of the Koinvote backend's two verification packages, tests and test data
included, from the backend commit recorded in `BACKEND_COMMIT`. Their tests
run here as well: the published BIP-322 test vectors, signatures from hardware
and camera wallets, and the backend's own test vectors. `internal/config` is a
stand-in that only declares the types those copies read. Do not edit any of
them by hand.

The rest is this tool's own: `check` (which of the backend's functions to
call, and what their results mean), `cli` (questions, files and output) and
`main.go`.

## For maintainers

- **Sync** with the backend commit the production site runs:
  `scripts/sync-from-backend.sh <backend checkout>`. The checkout must be
  clean. The script copies the two packages, sets the module versions the
  backend records, writes `BACKEND_COMMIT`, and builds and tests this module.
  Then raise the version (below) in `main.go` (`toolVersion`) and on this
  README's `Version:` line.
  Each sync also adds a row to `releases` in `main_test.go`, which the tests
  check.
- **Check** before every release, and paste the output into the pull request:
  `scripts/sync-from-backend.sh --check <backend checkout>`. It writes nothing.
- **The drift alarm**: `internal/pkg/multisig/reply_verifier_manifest_test.go`
  (one of the copies) holds the SHA-256 of every copied file and the version
  of every module they build against. It fails here when a copy is edited or
  a module version differs from the backend's, and in the backend when the
  backend changes them. Never regenerate its manifest here: never run
  `UPDATE_GOLDEN=1` on this module. The one allowed use is the receipt
  fixtures, `UPDATE_GOLDEN=1 go test ./check -run TestReceiptFixturesUpToDate`,
  after an intended change to them. A pull request that changes the manifest
  without changing `BACKEND_COMMIT` is wrong.
- **Versions**: PATCH for wording, documents and input handling that do not
  change any result; MINOR when the tool starts accepting something it
  refused (for example bc1p multisig, 1.1.0); MAJOR when it stops accepting
  something it accepted, or the receipt format changes. Every sync raises the
  version.
