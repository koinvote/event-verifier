# Reply Verifier

Version: 1.2.1

`verify-reply` checks the Bitcoin signature of a Koinvote reply: that the
reply's plaintext was signed by the key of the address that replied, or, for a
multisig address, by as many of its keys as it requires. It checks
single-signature and multisig replies with the same code the Koinvote backend
uses to accept them. It also checks the answer the plaintext names, if you
give it what that answer was made from. A reply plaintext comes in one of two
formats, and the tool says which:

- the first format names the answer by the SHA-256 of the answer's original
  text, which you can give it;
- the second format, from 1.2.0, names the answer together with the question
  it answers: the SHA-256 of one line holding the event's title, description,
  type, options and the answer. Give it that line (the SHA-256 preimage) and
  it checks the line and prints the question it binds.

Given a receipt file, it checks the server's signature on the receipt and the
reply signature inside it.

The first line of what it prints is the verdict, and the last line is the
verdict again, except when you type or paste the input in a terminal window,
the questions and the result are both shown in a terminal window whose width
the tool can find, and every line of the result is the tool's own words (see
[Output and exit status](#output-and-exit-status)): read the verdict there,
whatever the lines between hold.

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

Eight sample replies are included. Each file holds the address, the
plaintext and the signature, one per line, and on its fourth line the answer
(for the second format, the SHA-256 preimage) when it has one. Read from a
file, the answer is checked when the file holds one; the fourth line of
`single-bip137.txt` is empty, and it prints `Answer: not checked.`:

```
./verify-reply < examples/multisig-2of3.txt       # a 2-of-3 multisig reply (P2WSH)
./verify-reply < examples/multisig-tr-2of3.txt    # a 2-of-3 multisig reply (P2TR, multi_a)
./verify-reply < examples/multisig-15of15.txt     # a 15-of-15 multisig reply, the longest signature
./verify-reply < examples/single-bip137.txt       # a single-signature reply (P2PKH, BIP-137)
./verify-reply < examples/single-v1-account.txt   # a single-signature reply that also asks to log in (account:login)
./verify-reply < examples/single-v2.txt           # the second format: a single-choice question
./verify-reply < examples/single-v2-open.txt      # the second format: an open question, an answer of two lines
./verify-reply < examples/multisig-v2-2of3.txt    # the second format: a 2-of-3 multisig reply (P2WSH)
```

All eight must print `Verification passed.` If any does not, the build is
wrong: stop and report it, rather than concluding anything about a reply.

The keys behind these samples are public test keys and their addresses hold
nothing.

## Usage

Run it and paste what it asks for, from the reply card: the address, the
plaintext and the signature. When you paste into its questions without
`--answer`, the tool reads only the lines it asks for: a fourth line (the
answer) pasted together with the other three is not read, and the result says
nothing about it; the answer is checked only with `--answer` (see
[Checking the answer](#checking-the-answer)) or a file flag for it.

```
$ ./verify-reply
Bitcoin address: bc1qc6pqvurhmcpgkvw6k2e3dhexhyegg6yy8w3g6xptxmgtnd8mjaqstvtr22
Plaintext: koinvote.com | type:single | SHA256(85a39ab345d67 … (156 characters)
Signature: fulAAAAAAABAYkPn5tkTJeyiI/A+yTxOLFniCqnK86Rf7P/Xg … (427 characters)

Verification passed.
Signature: valid. This address is a 2-of-3 multisig; the signature contains 2
  valid signatures over exactly this plaintext.
```

Each answer you paste stays on its question's row. A line longer than the
row holds is read whole; once you press Enter the row shows its start and,
after `…`, its length: the number of characters the tool read, which you can
compare with what you copied (the plaintext above is 156 characters, the
signature 427). While you type past the end of the row, it shows `…` and the
end of the line instead, so that what you type last stays in sight.

In the result the tool breaks its own long lines at spaces to fit the
window, as above: the further rows of a line are indented two spaces more
than its first (see [Output and exit status](#output-and-exit-status)).

For a second-format plaintext the fourth question, asked with `--answer`, is

```
SHA-256 preimage:
```

Paste the line from the reply's plaintext page, copied with its copy button.
It starts with `{"v":"koinvote-answer-v2",` and is one line however long the
question is. The result then shows the question the line binds, for you to
compare with the event page:

```
Verification passed.
Signature: valid. It was made with this address's key over exactly this
  plaintext (BIP-137).
Plaintext: a Koinvote reply in the second format: it names the answer together
  with the question it answers.
Answer: matches. The SHA-256 of the preimage
  (5a18fc8db8f2b30029990f7912284322d1b598759820b30ed88a963919bb75d6) is the one
  in the plaintext.
  Question, as signed:
    title: "Is this the sample reply of the second format?"
    description: "A sample for reply-verifier, signed with a public test key."
    type: "single"
    option 1: "Yes"
    option 2: "No"
    answer: "Yes" (option 1)
  Compare these with the event page: this tool does not connect to the site.
Verification passed.
```

The title, description and options are written by whoever created the event,
so the tool shows them in a way their text cannot pass for its own lines:

- The question is shown only when the reply's signature (and the receipt,
  with `--receipt`) verified. Otherwise the `Answer:` line says whether the
  line matches, and a line in place of the question says it is not shown.
- Under a question shown this way the verdict is printed again as the last
  line, so the line left at the bottom of the screen is always the tool's.
- Each value is shown as the line writes it: in quotes, with its escapes
  kept (a line break is `\n`, a quote `\"`). A value longer than one line
  holds is broken by the tool, and each further line of it starts with
  `        | `. The tool counts each printable ASCII character as one column
  and every other character as two, which is as wide as any terminal draws
  one, and keeps such a value within the first 80 columns of every line it
  is on, so counted. A terminal 80 columns wide or wider therefore never
  folds a value's text to the start of a row.
- Characters that cannot be seen, that look like nothing or like a space, or
  that reorder the text around them are shown as `\u{XXXX}` (for example
  `\u{200B}`, `\u{202E}`, `\u{3000}`), and so is a space at the start or the
  end of a value or next to another space (`\u{20}`), and a combining mark
  that starts a value. The hash is of the line as given.

In a window narrower than 80 columns the tool, when it can find the
window's width W, breaks values into lines of at most W - 20 columns (20 at
least) that end within W columns, keeps the echo within W - 1 columns,
breaks its own lines to that width as described under
[Output and exit status](#output-and-exit-status), and prints one of these
lines right after the verdict, itself broken the same way: the first when
the verdict is printed again as the last line, the second when it is printed
once.

```
Note: this window is narrower than 80 columns, so long lines wrap. The first and the last line are the result.
Note: this window is narrower than 80 columns, so long lines wrap. The first line is the result.
```

In a window of 20 columns or more a value's text still cannot start a row.
In a window narrower than a question's prompt, what you paste there is not
shown at all; after Enter only its length is. When the width cannot be
found, lines are laid out for 80 columns and the tool's own lines are not
broken, and in a narrower window a value's text may then start a row: read
such a result in a wider window. The result is laid out for the window it is
printed to, the questions and what you paste for the window of the prompts,
each as it was when the tool started.

Every other text the tool did not write itself is shown the same way: in
quotes, with the same escapes, and on lines of its own when it does not fit
the line it is named on. That is the receipt's version, algorithm and key ID
when the tool does not accept them, the address and plaintext a receipt holds,
shown on the terminal before the result in receipt mode when you run the tool
by hand (unless it stops before, as the receipt cannot be checked or a file
given with it cannot be read, is empty or is too large), the reason under a
signature that is not valid (`Detail:`, which may name addresses), a file name
in the message for a file that cannot be read, and what was typed on the
command line in a message about a mistake there.

While you paste, characters that cannot be seen, or that a terminal could
take as a control, are shown as `?`; what is read is not changed. A line
longer than its prompt's row holds is read whole, and shown on that one row
as described above, as in `… (729 characters)`.

White space before and after each line you type is removed, except for the
preimage, which is taken as it is. Enter on an empty line asks the same
question again. Ctrl-C cancels. With input redirected from a file or a pipe,
the tool asks nothing and reads one line for each input, in the order above:
the address, the plaintext, the signature and the answer, or fewer when a
file flag or a receipt stands for some of them. Without `--answer` the
answer's line may be missing or empty, and the answer is then not checked;
with `--answer` it must be there, as the other lines must. Anything after
them is not used, and the tool prints its result as soon as it has the lines
it needs.

Flags:

- `--signature-file <file>` reads the signature from a text file instead of
  asking for it. The file must hold the signature only, on one line.
- `--answer` checks the answer too, and requires it: on a terminal the tool
  asks for it after the other questions (see
  [Checking the answer](#checking-the-answer)). Not together with
  `--answer-file` or `--preimage-file`, which give the answer from a file.
- `--answer-file <file>` reads the answer's text from a file instead of
  asking for it: an answer with line breaks cannot be typed on one line.
  Windows line endings (CR LF) are read as LF, which is what the site sends.
  For a first-format plaintext only.
- `--preimage-file <file>`
  reads the SHA-256 preimage line from a file, byte for byte, instead of
  asking for it. Only a UTF-8 byte order mark at the start and one line
  break at the end of the file are dropped (LF or CR LF); nothing else is
  changed or trimmed. For a
  second-format plaintext only, and not together with `--answer-file` or
  `--answer`. Use it
  whenever the line holds unusual characters: in a terminal the delete key
  sends the same byte as the character U+007F, so a line holding it cannot
  be pasted as it is, and invisible characters may be lost when a line is
  selected and copied by hand. The tool says to use it when a pasted line
  does not match.
- `--receipt <file>` checks a receipt file downloaded after replying (see
  [Receipts](#receipts)). The address, plaintext and signature are taken from
  the receipt. On a terminal the tool first shows the address and the
  plaintext the receipt holds, so that you can tell which reply it checks
  (unless it stops before, as the receipt cannot be checked or a file given
  with it cannot be read, is empty or is too large), and asks nothing more;
  with `--answer` it asks the fourth question only: the answer's text, or for
  a second-format plaintext the SHA-256 preimage.
- `--receipt-pubkey <key>` with `--receipt`: the server's public key
  (Base64) to check the receipt with, instead of the built-in list.
- `--version` prints the version and the backend commit its checks come from.

The files may be up to 65,536 bytes; a UTF-8 byte order mark at the start is
ignored. For `--preimage-file` the 65,536 bytes are of the preimage itself,
without the byte order mark and the final line break. A pasted preimage may
be up to 65,536 bytes too; it is not held to the 4,096 characters of the
other lines (see [Long signatures](#long-signatures)).

### Checking the answer

Run it with `--answer` to check the answer too. The tool then asks one
question more, after the others, and which one depends on the plaintext's
format: for the first format the answer's original text (`Answer text:`),
for the second the SHA-256 preimage (`SHA-256 preimage:`, see above). The
question must be answered: Enter on an empty line asks it again, as at the
other questions.

```
$ ./verify-reply --answer
Bitcoin address: bc1qc6pqvurhmcpgkvw6k2e3dhexhyegg6yy8w3g6xptxmgtnd8mjaqstvtr22
Plaintext: koinvote.com | type:single | SHA256(85a39ab345d67 … (156 characters)
Signature: fulAAAAAAABAYkPn5tkTJeyiI/A+yTxOLFniCqnK86Rf7P/Xg … (427 characters)
Answer text: Yes

Verification passed.
Signature: valid. This address is a 2-of-3 multisig; the signature contains 2
  valid signatures over exactly this plaintext.
Plaintext: a Koinvote reply in the first format: it names the answer by the
  answer's own SHA-256.
Answer: matches. Its SHA-256
  (85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e) is the one
  in the plaintext.
```

With input from a file or a pipe the answer's line is read without
`--answer` too, when there is one; with `--answer` it must be there.

## Output and exit status

The first line is the verdict, and the lines under it say what each check
found. The last line is the verdict again, unless three things hold: you run
the tool by hand (its input is typed or pasted in a terminal), its questions
and its result are both shown in a terminal window whose width the tool can
find (as when you run it in a terminal window and redirect nothing), and
every line of the result is the tool's own words, as in the examples under
[Usage](#usage) that show no question. Then the verdict is printed once, as
the first line. So it is repeated last under any line that shows text that
came in (the question's values, a `Detail:`, a receipt's value, a file
name), when the input comes from a file or a pipe, and when the questions or
the result go to a file, a pipe or a terminal whose width cannot be found.

| Verdict | Meaning | Exit status |
|---|---|---|
| `Verification passed.` | Every check made passed. | 0 |
| `Verification failed.` | A check was made and failed: the signature, the answer or the receipt is not right. | 1 |
| `Could not verify.` | Something could not be checked, and nothing failed: the input is missing, cut off or not what was expected. The line under it says what. | 2 |

The tool also exits with 2 after a mistake on the command line, with 130 when
cancelled with Ctrl-C, and with 143 or 129 when terminated or hung up while
asking.

On a terminal whose width the tool can find, the long lines of the result
that are the tool's own words are broken at spaces into rows of at most 79
columns (W - 1 in a window of W columns under 80), each further row indented
two spaces more than the first; a hash longer than a row is left whole on a
row of its own. The lines that name text that came in (the question's
values, a `Detail:`, a receipt's value, a file name) are laid out as
described under [Usage](#usage) and are not broken at spaces; one that has
the tool's words after such a value may still be folded by the window. When
the output goes to a file or another program, or the window's width cannot
be found, no line is broken. For example,
`./verify-reply < examples/multisig-2of3.txt > result.txt` writes

```
Verification passed.
Signature: valid. This address is a 2-of-3 multisig; the signature contains 2 valid signatures over exactly this plaintext.
Plaintext: a Koinvote reply in the first format: it names the answer by the answer's own SHA-256.
Answer: matches. Its SHA-256 (85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e) is the one in the plaintext.
Verification passed.
```

When a signature is not valid, a `Detail:` line under it gives the reason the
verification code returned, in quotes and written as other text that came in
is: the reason may name addresses, the one given and the one the signature's
key makes. A long reason goes on over further lines that start with
`        | `.

For a Koinvote reply plaintext, a `Plaintext:` line says which of the two
formats it is in, and whether it also asks to log in with the address
(`account:login`) or to add the address to the signer's account
(`account:bind`). It is information only and does not change the verdict.
When you run the tool by hand it is printed only when the answer is checked
too.

When the answer is not given, it is not checked, and the verdict is about the
signature alone. Run by hand without `--answer` or a file flag for the answer,
the result then says nothing about the answer: it has no `Plaintext:` line and
no `Answer:` line. From a file or a pipe, when the answer's line is missing or
empty, the result says `Answer: not checked.`. For a plaintext in neither
Koinvote format, a `Note:` line says so in either case. An answer that does
not match fails the verification: enter the answer exactly as it was written,
in its original language. If the reply page shows a translation, switch to the
original first. A preimage fails when its SHA-256 is not the one in the
plaintext, and also when it is not written exactly the way Koinvote writes
that line, even if its SHA-256 matches; the tool then says what is wrong with
it.

## What "passed" means

The signature was made with the key of this address (for a multisig address,
with as many of its keys as it requires) over exactly this plaintext.

If the answer was checked:

- **First format**: the hash in the plaintext is the SHA-256 of the answer you
  entered: for a single-choice event the option's text, for an open-ended
  event the answer without leading or trailing white space. The plaintext does
  not say which question the answer was for.
- **Second format**: the hash in the plaintext is the SHA-256 of the line you
  gave, and that line is the one way Koinvote writes a question and its
  answer, holding exactly the title, description, type, options and answer
  the tool prints. So the signature covers that question and that answer,
  and no other.

The tool works offline and cannot see the event: whether the printed question
is the event's is for you to check, by comparing it with the event page. For
the same reason it does not know which of the two formats the event uses: a
reply in the first format passes even for an event that uses the second,
though the site does not accept such a reply.

It does not check anything else, in particular not:

- the address's balance, or the event's state and deadline;
- whether the reply is still the address's current one (an older reply
  replaced by a newer one from the same address still has a valid signature);
- which to_sign version a multisig request asked for (BIP-322 allows 0 and 2,
  and both are accepted);
- the limit on replies per day;
- whether the server received the reply. A receipt shows that.

A plaintext that is in neither Koinvote format
(`koinvote.com | type:single | SHA256(…) | …`, or
`koinvote.com | type:reply | answer:SHA256(…) | …`) can still have a valid
signature; the tool then says so and cannot check an answer against it.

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
of the Koinvote backend's two verification packages, and
`internal/pkg/replytext` of the package that reads reply plaintexts and writes
the second format's preimage line, tests and test data included, from the
backend commit recorded in `BACKEND_COMMIT`. Their tests run here as well: the
published BIP-322 test vectors, signatures from hardware and camera wallets,
and the backend's own test vectors, among them the vectors of the second
format that the site checks against too. `internal/config` is a stand-in that
only declares the types those copies read. Do not edit any of them by hand.

The rest is this tool's own: `check` (which of the backend's functions to
call, and what their results mean), `cli` (questions, files and output) and
`main.go`.

## Changes in 1.2.1

- On a terminal the tool asks for the address, the plaintext and the signature
  only, and prints the result as soon as it has them; anything more pasted at
  once is not read. With `--answer` it asks the fourth question as well, which
  must then be answered. With input from a file or a pipe the answer's line is
  read as in 1.2.0, and `--answer` makes it required.
- Run by hand without the answer (no `--answer` and no file flag for it), the
  result says nothing about the answer: no `Plaintext:` line, no account line
  under it and no `Answer: not checked.`.
- Run by hand, with the questions and the result shown in a terminal window
  whose width the tool can find, the verdict is printed again as the last line
  only when the result shows text the tool did not write itself (the question,
  a `Detail:`, a receipt's value, a file name); a result of the tool's own
  words only has it once, as the first line. In a window narrower than 80
  columns the `Note:` line then says that the first line is the result.
  Otherwise, as in 1.2.0, the last line is the verdict again.
- In receipt mode on a terminal the tool shows the address and the plaintext
  the receipt holds before the result, whether or not a question follows (with
  `--answer-file` or `--preimage-file` too), as 1.2.0 showed them before its
  fourth question. It stops before showing them when the receipt cannot be
  checked or a file given with it cannot be read, is empty or is too large.
- The usage text (`--help`) is laid out within 80 columns.
- On a terminal whose width it can find, the tool breaks the long lines of the
  result that are its own words at spaces to fit the window, where the window
  used to fold them in the middle of a word. The lines that name text that
  came in are laid out as in 1.2.0. When neither the input nor the output is a
  terminal, the result is the one 1.2.0 writes for the same input and
  flags.

## Changes in 1.2.0

- Plaintexts of the second format are read, and their answer is checked
  through the SHA-256 preimage (`--preimage-file`, or the fourth question).
- The output has more lines: a `Plaintext:` line for a Koinvote reply
  plaintext, and the verdict repeated as the last line.
- The reason under a signature that is not valid (`Detail:`) is in quotes,
  written as other text that came in is, and may go on over more than one
  line.
- The echo of what you paste or type takes one row only: a long line shows
  its start and its length once you press Enter, and its end while you
  type. In a window narrower than 80 columns the output is laid out for it
  and a `Note:` line says so.
- Text from a receipt, a file name or the command line is shown in quotes,
  with the escapes the question's values have, and on lines of its own when
  it is long. For a receipt's version, algorithm or key ID the tool does not
  accept, at most 64 characters of it are shown, then `…`. 1.1.0 showed
  these values as Go writes a quoted string, in full, and the receipt's
  address and plaintext as they were.
- A first-format plaintext with an account part (`| account:login` or
  `| account:bind` at the end) is now read as a Koinvote reply plaintext, and
  its answer is checked. With an answer given, 1.1.0 said it could not check
  it and exited with 2; 1.2.0 exits with 0 or 1, as the answer matches or
  not.

## For maintainers

- **Sync** with the backend commit the production site runs:
  `scripts/sync-from-backend.sh <backend checkout>`. The checkout must be
  clean. The script copies the three packages, sets the module versions the
  backend records, writes `BACKEND_COMMIT`, and builds and tests this module.
  Then raise the version (below) in `main.go` (`toolVersion`) and on this
  README's `Version:` line.
  Each release adds a row to `releases` in `main_test.go`, which the tests
  check; a release without a sync has the same backend commit and manifest
  SHA-256 as the row before it.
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
