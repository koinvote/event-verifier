package cli_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/multisig"
	"koinvote/internal/pkg/signature"
)

// Spec §7 C-31: the four examples of §2.10, exactly.
func TestRunSpecExamples(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	k := qrSig(t, "krux-44-0-0")
	yes := "85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e"
	no := "1ea442a134b2a184bd5d40104401f2a37fbc09ccf3f4bc9da161c6099be3691d"
	if sha("Yes") != yes || sha("No") != no || r.AnswerHash != yes {
		t.Fatal("the hashes quoted in spec §2.10 do not match the data")
	}

	got := run(t, nil, lines(r.Address, r.Plaintext, r.Full, "Yes"))
	expect(t, "2-of-3, answer Yes", got,
		"Verification passed.\n"+
			"Signature: valid. This address is a 2-of-3 multisig; the signature contains 2 valid signatures over exactly this plaintext.\n"+
			"Plaintext: a Koinvote reply in the first format: it names the answer by the answer's own SHA-256.\n"+
			"Answer: matches. Its SHA-256 (85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e) is the one in the plaintext.\n", 0)

	got = run(t, nil, lines(r.Address, r.Plaintext, r.Full, "No"))
	expect(t, "2-of-3, answer No", got,
		"Verification failed.\n"+
			"Signature: valid. This address is a 2-of-3 multisig; the signature contains 2 valid signatures over exactly this plaintext.\n"+
			"Plaintext: a Koinvote reply in the first format: it names the answer by the answer's own SHA-256.\n"+
			"Answer: does NOT match. Its SHA-256 is 1ea442a134b2a184bd5d40104401f2a37fbc09ccf3f4bc9da161c6099be3691d; the plaintext names 85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e.\n"+
			"  Enter the answer exactly as written in its original language; if the page shows a translation, switch to the original first.\n", 1)

	got = run(t, nil, lines(k.Address, k.Message, k.Signature, ""))
	expect(t, "single BIP-137, no answer", got,
		"Verification passed.\n"+
			"Signature: valid. It was made with this address's key over exactly this plaintext (BIP-137).\n"+
			"Plaintext: a Koinvote reply in the first format: it names the answer by the answer's own SHA-256.\n"+
			"Answer: not checked.\n", 0)

	cut := ("ful" + strings.Repeat("A", 4096))[:4096]
	got = run(t, nil, lines(r.Address, r.Plaintext, cut, ""))
	expect(t, "signature cut off at 4096", got,
		"Could not verify.\n"+
			"Signature: too long or cut off (4096 characters were read). Save it in a text file and run: ./verify-reply --signature-file <file>\n", 2)
}

// Spec §7 C-32: at least one case for every S-, AN- and N- line of §2.8.3,
// with the Detail line of the vendored error under every NotValid signature.
func TestRunEverySignatureLine(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	open := golden(t, "r-wsh-v0-open")
	k44 := qrSig(t, "krux-44-0-0")
	c44 := qrSig(t, "coldcard-44-0-0")
	k84 := qrSig(t, "krux-84-0-0")
	k86 := qrSig(t, "krux-86-0-0")
	hwAddr, hwMsg, hwSig := helloWorld(t)

	t.Run("S-SS-OK BIP-322", func(t *testing.T) {
		expect(t, "P2WPKH simple", run(t, nil, lines(hwAddr, hwMsg, hwSig, "")), v0+ssOK("BIP-322")+anSkip+nFmt, 0)
	})
	t.Run("S-SS-OK BIP-137 P2TR", func(t *testing.T) {
		expect(t, "krux-86", run(t, nil, lines(k86.Address, k86.Message, k86.Signature, "")), v0+ssOK("BIP-137")+pV1+anSkip, 0)
	})
	t.Run("S-SS-MISMATCH", func(t *testing.T) {
		err := singleErr(t, c44.Address, k44.Message, k44.Signature)
		if !errors.Is(err, signature.ErrAddressMismatch) {
			t.Fatalf("case is not an address mismatch: %v", err)
		}
		expect(t, "krux-44 signature, coldcard-44 address", run(t, nil, lines(c44.Address, k44.Message, k44.Signature, "")),
			v1+ssMismatch+detail(err)+pV1+anSkip, 1)
	})
	t.Run("S-SS-INVALID", func(t *testing.T) {
		err := singleErr(t, k44.Address, k44.Message, "not-a-signature")
		expect(t, "not base64", run(t, nil, lines(k44.Address, k44.Message, "not-a-signature", "")), v1+ssInvalid+detail(err)+pV1+anSkip, 1)

		err = singleErr(t, r.Address, k84.Message, k84.Signature)
		expect(t, "single signature for a P2WSH address", run(t, nil, lines(r.Address, k84.Message, k84.Signature, "")), v1+ssInvalid+detail(err)+pV1+anSkip, 1)
	})
	t.Run("S-SS-LONG", func(t *testing.T) {
		expect(t, "1,025 characters", run(t, nil, lines(k44.Address, k44.Message, strings.Repeat("A", 1025), "")), v1+ssLong+pV1+anSkip, 1)
	})
	t.Run("S-MS-TREZOR", func(t *testing.T) {
		c := trezorFull(t)
		_, err := fullErr(t, c.Address, c.Message, c.FullTrezor, multisig.ErrTrezorVariant)
		expect(t, "Trezor 6a00", run(t, nil, lines(c.Address, c.Message, c.FullTrezor, "")), v1+msTrezor+detail(err)+anSkip+nFmt, 1)
	})
	t.Run("S-MS-TIMELOCK", func(t *testing.T) {
		v := bipVectorOf(t, generatedPath, "full", "p2wsh-multisig-2of2", "")
		_, err := fullErr(t, v.Address, v.Message, v.Signatures[0], multisig.ErrTimeLockNotAllowed)
		expect(t, "official 2-of-2", run(t, nil, lines(v.Address, v.Message, v.Signatures[0], "")), v1+msTimeLock+detail(err)+anSkip+nFmt, 1)
	})
	t.Run("S-MS-TYPE", func(t *testing.T) {
		// A bc1p address is a multisig address from backend d9b0271 on
		// (TestRunTaprootAddressNoLongerUnsupported); P2WPKH and P2PKH are
		// not.
		for _, a := range []string{k84.Address, k44.Address} {
			_, err := fullErr(t, a, r.Plaintext, r.Full, multisig.ErrUnsupportedScriptType)
			expect(t, "full signature, address "+a, run(t, nil, lines(a, r.Plaintext, r.Full, "")), v1+msType+detail(err)+pV1+anSkip, 1)
		}
	})
	t.Run("S-MS-ADDR", func(t *testing.T) {
		other := golden(t, "r-sh-v0-single")
		script := mustHex(t, other.ScriptHex)
		full := editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { w[3] = script; return w })
		_, err := fullErr(t, r.Address, r.Plaintext, full, multisig.ErrAddressMismatch)
		expect(t, "another wallet's template", run(t, nil, lines(r.Address, r.Plaintext, full, "")), v1+msAddr+detail(err)+pV1+anSkip, 1)
	})
	t.Run("S-MS-TEMPLATE", func(t *testing.T) {
		full := editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { w[3][len(w[3])-2] = 0x52; return w })
		_, err := fullErr(t, r.Address, r.Plaintext, full, multisig.ErrTemplateInvalid)
		expect(t, "OP_2 for OP_3", run(t, nil, lines(r.Address, r.Plaintext, full, "")), v1+msTemplate+detail(err)+pV1+anSkip, 1)
	})
	t.Run("S-MS-FEW", func(t *testing.T) {
		full := editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { return wire.TxWitness{w[0], w[1], w[3]} })
		res, err := fullErr(t, r.Address, r.Plaintext, full, multisig.ErrNotEnoughSignatures)
		if res.M != 2 || res.N != 3 {
			t.Fatalf("FullResult %+v", res)
		}
		expect(t, "one of two signatures", run(t, nil, lines(r.Address, r.Plaintext, full, "Yes")),
			v1+"Signature: NOT valid. It does not contain the 2 signatures this 2-of-3 multisig requires.\n"+detail(err)+pV1+anOK(r.AnswerHash), 1)
		if msFew(2, 3) != "Signature: NOT valid. It does not contain the 2 signatures this 2-of-3 multisig requires.\n" {
			t.Fatal("msFew")
		}
	})
	t.Run("S-MS-STRICT", func(t *testing.T) {
		full := editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { w[1][len(w[1])-1] = 0x02; return w })
		_, err := fullErr(t, r.Address, r.Plaintext, full, multisig.ErrSignatureNotStrict)
		expect(t, "sighash 0x02", run(t, nil, lines(r.Address, r.Plaintext, full, "")), v1+msStrict+detail(err)+pV1+anSkip, 1)
	})
	t.Run("S-MS-INVALID", func(t *testing.T) {
		_, err := fullErr(t, r.Address, open.Plaintext, r.Full, multisig.ErrSignatureInvalid)
		expect(t, "another reply's plaintext", run(t, nil, lines(r.Address, open.Plaintext, r.Full, "")), v1+msInvalid+detail(err)+pV1+anSkip, 1)
	})
	t.Run("S-MS-MALFORMED", func(t *testing.T) {
		// SPEC-AMBIGUITY: S-MS-MALFORMED has a hint line and, like every
		// NotValid signature line with an error, a Detail line (§2.8.3).
		// Their order is not stated; the hint is taken as part of the line's
		// text and the Detail line comes after it.
		for i, full := range []string{"fulAAAA", "ful!", editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { return wire.TxWitness{w[0], w[1], w[2], w[2], w[3]} })} {
			_, err := fullErr(t, r.Address, r.Plaintext, full, multisig.ErrMalformedSignature)
			expect(t, fmt.Sprintf("malformed #%d", i), run(t, nil, lines(r.Address, r.Plaintext, full, "")), v1+msMalformed+msMalformedTip+detail(err)+pV1+anSkip, 1)
		}
	})
	// S-MS-OTHER is not reachable through the CLI: VerifyFull's only errors
	// that wrap no listed sentinel need nil network parameters, and the tool
	// always passes mainnet. check's TestClassifyMultisig* cover the class.

	t.Run("S-CUT", func(t *testing.T) {
		expect(t, "4,096 characters, not ful", run(t, nil, lines(k44.Address, k44.Message, strings.Repeat("A", 4096), "")), v2+sCut(4096), 2)
	})

	t.Run("AN-OK open", func(t *testing.T) {
		expect(t, "open answer", run(t, nil, lines(open.Address, open.Plaintext, open.Full, open.Answer)), v0+msOK(2, 3, 2)+pV1+anOK(open.AnswerHash), 0)
	})
	t.Run("AN-NO single", func(t *testing.T) {
		expect(t, "single, wrong", run(t, nil, lines(r.Address, r.Plaintext, r.Full, "Yes!")), v1+msOK(2, 3, 2)+pV1+anNO(sha("Yes!"), r.AnswerHash, false), 1)
	})
	t.Run("AN-NO open", func(t *testing.T) {
		expect(t, "open, wrong", run(t, nil, lines(open.Address, open.Plaintext, open.Full, "multisig")), v1+msOK(2, 3, 2)+pV1+anNO(sha("multisig"), open.AnswerHash, true), 1)
	})
	t.Run("AN-FMT and N-FMT", func(t *testing.T) {
		expect(t, "no answer", run(t, nil, lines(hwAddr, hwMsg, hwSig, "")), v0+ssOK("BIP-322")+anSkip+nFmt, 0)
		expect(t, "answer x", run(t, nil, lines(hwAddr, hwMsg, hwSig, "x")), v2+ssOK("BIP-322")+anFmt, 2)
	})
	t.Run("AN-CUT", func(t *testing.T) {
		expect(t, "answer of 4,096 characters", run(t, nil, lines(r.Address, r.Plaintext, r.Full, strings.Repeat("Y", 4096))), v2+anCut(4096), 2)
	})
	t.Run("NotValid signature and a matching answer", func(t *testing.T) {
		_, err := fullErr(t, r.Address, open.Plaintext, r.Full, multisig.ErrSignatureInvalid)
		expect(t, "V1 wins over a match", run(t, nil, lines(r.Address, open.Plaintext, r.Full, open.Answer)), v1+msInvalid+detail(err)+pV1+anOK(open.AnswerHash), 1)
	})
	t.Run("NotValid signature and AN-FMT", func(t *testing.T) {
		err := singleErr(t, k44.Address, hwMsg, k44.Signature)
		got := run(t, nil, lines(k44.Address, hwMsg, k44.Signature, "x"))
		line := ssInvalid
		if errors.Is(err, signature.ErrAddressMismatch) {
			line = ssMismatch
		}
		expect(t, "NotValid wins over CouldNotCheck", got, v1+line+detail(err)+anFmt, 1)
	})
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Spec §7 C-34: a missing required line, and an empty or missing answer.
func TestRunMissingInput(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	for _, c := range []struct{ name, stdin, line string }{
		{"no input at all", "", "Bitcoin address: missing.\n"},
		{"empty address line", "\n" + r.Plaintext + "\n" + r.Full + "\nYes\n", "Bitcoin address: missing.\n"},
		{"plaintext at EOF", r.Address + "\n", "Plaintext: missing.\n"},
		{"plaintext at EOF, no newline", r.Address, "Plaintext: missing.\n"},
		{"empty plaintext line", r.Address + "\n\n" + r.Full + "\nYes\n", "Plaintext: missing.\n"},
		{"signature at EOF", r.Address + "\n" + r.Plaintext + "\n", "Signature: missing.\n"},
		{"empty signature line", r.Address + "\n" + r.Plaintext + "\n\nYes\n", "Signature: missing.\n"},
	} {
		expect(t, c.name, run(t, nil, c.stdin), v2+c.line, 2)
	}
	for _, c := range []struct{ name, stdin string }{
		{"answer at EOF", r.Address + "\n" + r.Plaintext + "\n" + r.Full + "\n"},
		{"answer at EOF, last line without newline", r.Address + "\n" + r.Plaintext + "\n" + r.Full},
		{"empty answer line", r.Address + "\n" + r.Plaintext + "\n" + r.Full + "\n\n"},
		{"answer line of spaces", r.Address + "\n" + r.Plaintext + "\n" + r.Full + "\n   \t \n"},
	} {
		expect(t, c.name, run(t, nil, c.stdin), v0+msOK(2, 3, 2)+pV1+anSkip, 0)
	}
}

// Spec §7 C-35, §2.4: CRLF input reads like LF input; the last line needs no
// line ending.
func TestRunLineEndings(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	want := v0 + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash)
	lf := r.Address + "\n" + r.Plaintext + "\n" + r.Full + "\nYes\n"
	expect(t, "LF", run(t, nil, lf), want, 0)
	expect(t, "CRLF", run(t, nil, strings.ReplaceAll(lf, "\n", "\r\n")), want, 0)
	expect(t, "no final line ending", run(t, nil, strings.TrimSuffix(lf, "\n")), want, 0)
	expect(t, "CRLF, no final line ending", run(t, nil, strings.TrimSuffix(strings.ReplaceAll(lf, "\n", "\r\n"), "\r\n")), want, 0)
	// Surrounding white space on every line is trimmed (§2.7 step 5).
	padded := " " + r.Address + "\t\n  " + r.Plaintext + "  \n " + r.Full + " \n  Yes  \n"
	expect(t, "padded lines", run(t, nil, padded), want, 0)
}

// Spec §7 C-36, §2.4: a line longer than 65,536 bytes stops the reading.
//
// SPEC-AMBIGUITY: the 65,536 bytes are taken to be the line's content,
// without its line ending.
func TestRunLineTooLong(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	big := strings.Repeat("a", 65537)
	for _, c := range []struct {
		name  string
		stdin string
		line  string
	}{
		{"address", big + "\n" + r.Plaintext + "\n" + r.Full + "\nYes\n", "Bitcoin address: longer than 65536 bytes.\n"},
		{"plaintext", r.Address + "\n" + big + "\n" + r.Full + "\nYes\n", "Plaintext: longer than 65536 bytes.\n"},
		{"signature", r.Address + "\n" + r.Plaintext + "\n" + big + "\nYes\n", "Signature: longer than 65536 bytes.\n"},
		{"answer", r.Address + "\n" + r.Plaintext + "\n" + r.Full + "\n" + big + "\n", "Answer text: longer than 65536 bytes.\n"},
		{"answer, last line without newline", r.Address + "\n" + r.Plaintext + "\n" + r.Full + "\n" + big, "Answer text: longer than 65536 bytes.\n"},
		{"signature, 65,537 bytes of multi-byte text", r.Address + "\n" + r.Plaintext + "\n" + strings.Repeat("簽", 21845) + "ab\nYes\n", "Signature: longer than 65536 bytes.\n"},
	} {
		expect(t, c.name, run(t, nil, c.stdin), v2+c.line, 2)
	}
	// 65,536 bytes is not "longer"; the line is then too long to be a
	// signature (T1) and counted in characters.
	at := strings.Repeat("A", 65536)
	expect(t, "signature of exactly 65,536 bytes", run(t, nil, lines(r.Address, r.Plaintext, at, "Yes")), v2+sCut(65536), 2)
}

// Spec §7 C-37 and the T1–T3 boundaries of §2.3.1 (B-30, through the CLI):
// K >= 4,096 characters (runes) is cut off, 4,095 is not.
func TestRunCutOffBoundaries(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")

	sig4095 := "ful" + strings.Repeat("A", 4092)
	res, err := fullResult(r.Address, r.Plaintext, sig4095)
	if !errors.Is(err, multisig.ErrMalformedSignature) {
		t.Fatalf("4,095-character ful string: %v, %+v", err, res)
	}
	expect(t, "signature 4,095", run(t, nil, lines(r.Address, r.Plaintext, sig4095, "")), v1+msMalformed+msMalformedTip+detail(err)+pV1+anSkip, 1)
	expect(t, "signature 4,096", run(t, nil, lines(r.Address, r.Plaintext, sig4095+"A", "")), v2+sCut(4096), 2)
	expect(t, "signature 4,096 multi-byte characters", run(t, nil, lines(r.Address, r.Plaintext, strings.Repeat("簽", 4096), "")), v2+sCut(4096), 2)
	expect(t, "signature 5,000", run(t, nil, lines(r.Address, r.Plaintext, "ful"+strings.Repeat("A", 4997), "")), v2+sCut(5000), 2)

	// Plaintext (T2): 4,095 characters is checked (and is not this
	// signature's plaintext); 4,096 is cut off.
	pt4095 := strings.Repeat("文", 4095)
	_, err = fullResult(r.Address, pt4095, r.Full)
	if !errors.Is(err, multisig.ErrSignatureInvalid) {
		t.Fatalf("4,095-character plaintext: %v", err)
	}
	expect(t, "plaintext 4,095", run(t, nil, lines(r.Address, pt4095, r.Full, "")), v1+msInvalid+detail(err)+anSkip+nFmt, 1)
	expect(t, "plaintext 4,096", run(t, nil, lines(r.Address, pt4095+"文", r.Full, "")), v2+ptCut(4096), 2)

	// Answer (T3).
	a4095 := strings.Repeat("答", 4095)
	expect(t, "answer 4,095", run(t, nil, lines(r.Address, r.Plaintext, r.Full, a4095)), v1+msOK(2, 3, 2)+pV1+anNO(sha(a4095), r.AnswerHash, false), 1)
	expect(t, "answer 4,096", run(t, nil, lines(r.Address, r.Plaintext, r.Full, a4095+"答")), v2+anCut(4096), 2)

	// §2.7: the cut-off check (step 6) comes before the address check
	// (step 7), and an input problem prints only the verdict and its line.
	expect(t, "cut-off signature and a bad address", run(t, nil, lines("not-an-address", r.Plaintext, sig4095+"A", "Yes")), v2+sCut(4096), 2)
}

// Spec §7 C-38: the address check stops before the signature.
func TestRunAddressProblems(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	k := qrSig(t, "krux-84-0-0")
	for _, c := range []struct{ name, addr, plaintext, sig, line string }{
		{"P2WSH in capitals", strings.ToUpper(r.Address), r.Plaintext, r.Full, aCanon},
		{"P2WPKH in capitals", strings.ToUpper(k.Address), k.Message, k.Signature, aCanon},
		{"testnet tb1q", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", k.Message, k.Signature, aNot},
		{"not an address", "hello", r.Plaintext, r.Full, aNot},
		{"101 characters", strings.Repeat("1", 101), r.Plaintext, r.Full, aNot},
	} {
		got := run(t, nil, lines(c.addr, c.plaintext, c.sig, "Yes"))
		expect(t, c.name, got, v2+c.line, 2)
		if strings.Contains(got.stdout, "Signature:") {
			t.Errorf("%s: a Signature line after an address problem", c.name)
		}
	}
}

// Spec §7 C-39.
func TestRunSimpleSignatureWithoutKoinvoteFormat(t *testing.T) {
	addr, msg, sig := helloWorld(t)
	expect(t, "no answer", run(t, nil, lines(addr, msg, sig, "")), "Verification passed.\n"+
		"Signature: valid. It was made with this address's key over exactly this plaintext (BIP-322).\n"+
		"Answer: not checked.\n"+
		"Note: the plaintext is not in the Koinvote reply format.\n", 0)
	expect(t, "answer x", run(t, nil, lines(addr, msg, sig, "x")), "Could not verify.\n"+
		"Signature: valid. It was made with this address's key over exactly this plaintext (BIP-322).\n"+
		"Answer: not checked; the plaintext is not in the Koinvote reply format.\n", 2)
}

// Spec §7 C-40.
func TestRunAnswerMismatchHints(t *testing.T) {
	open := golden(t, "r-wsh-v0-open")
	single := golden(t, "r-wsh-v0-single")
	expect(t, "open", run(t, nil, lines(open.Address, open.Plaintext, open.Full, "No")), "Verification failed.\n"+
		msOK(2, 3, 2)+pV1+
		"Answer: does NOT match. Its SHA-256 is "+sha("No")+"; the plaintext names "+open.AnswerHash+".\n"+
		"  Enter the answer exactly as written in its original language; if the page shows a translation, switch to the original first.\n"+
		"  If the answer has more than one line, save it in a text file and run again with --answer-file <file>.\n", 1)
	expect(t, "single", run(t, nil, lines(single.Address, single.Plaintext, single.Full, "No")), "Verification failed.\n"+
		msOK(2, 3, 2)+pV1+
		"Answer: does NOT match. Its SHA-256 is "+sha("No")+"; the plaintext names "+single.AnswerHash+".\n"+
		"  Enter the answer exactly as written in its original language; if the page shows a translation, switch to the original first.\n", 1)
}

// Spec §7 C-41, §3.6: the typed answer is trimmed, even for a single-choice
// event (whose options are stored trimmed).
func TestRunAnswerIsTrimmed(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	expect(t, "  Yes  ", run(t, nil, lines(r.Address, r.Plaintext, r.Full, "  Yes  ")), v0+msOK(2, 3, 2)+pV1+anOK(r.AnswerHash), 0)
	expect(t, "tab Yes tab", run(t, nil, lines(r.Address, r.Plaintext, r.Full, "\tYes\t")), v0+msOK(2, 3, 2)+pV1+anOK(r.AnswerHash), 0)
	// Trimmed, not normalised: "yes" is another answer.
	expect(t, "yes", run(t, nil, lines(r.Address, r.Plaintext, r.Full, "yes")), v1+msOK(2, 3, 2)+pV1+anNO(sha("yes"), r.AnswerHash, false), 1)
	// The golden open answer has U+0085 inside its trailing white space.
	open := golden(t, "r-wsh-v0-open")
	expect(t, "open answer as stored", run(t, nil, lines(open.Address, open.Plaintext, open.Full, open.Answer)), v0+msOK(2, 3, 2)+pV1+anOK(open.AnswerHash), 0)
}

// flagError is what Go's flag package says about args, given the tool's
// flags (spec §2.1).
func flagError(t *testing.T, args []string) string {
	t.Helper()
	fs := flag.NewFlagSet("verify-reply", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("signature-file", "", "")
	fs.String("answer-file", "", "")
	fs.String("preimage-file", "", "")
	fs.String("receipt", "", "")
	fs.String("receipt-pubkey", "", "")
	fs.Bool("version", false, "")
	err := fs.Parse(args)
	if err == nil {
		t.Fatalf("flag package accepts %q", args)
	}
	return err.Error()
}

// Spec §7 C-42, §2.1.
func TestRunFlags(t *testing.T) {
	receipt := receiptPath(t, "valid-single.json")

	for _, args := range [][]string{{"--version"}, {"-version"}} {
		got := run(t, args, "")
		if got.stdout != "1.0.0 (backend 0123456789ab)\n" || got.stderr != "" || got.code != 0 {
			t.Errorf("%q: stdout %q, stderr %q, code %d", args, got.stdout, got.stderr, got.code)
		}
	}
	for _, args := range [][]string{{"-h"}, {"--help"}, {"-help"}} {
		got := run(t, args, "")
		if got.stdout != usage || got.stderr != "" || got.code != 0 {
			t.Errorf("%q: code %d, stderr %q, stdout\n%s", args, got.code, got.stderr, got.stdout)
		}
	}

	usageError := func(name string, args []string, first string) {
		t.Helper()
		got := run(t, args, "")
		want := first + "\n\n" + usage
		// The line names text from the command line, which spec 6.6 has
		// shown as shownValue writes it: quotes may be put around it.
		head, rest, _ := strings.Cut(got.stderr, "\n\n")
		sameText := func(a, b string) bool { return sameUsageText(a, b) }
		if got.stderr != want && sameText(head, first) && rest == usage {
			want = got.stderr
		}
		if got.stderr != want || got.stdout != "" || got.code != 2 {
			t.Errorf("%s %q: code %d, stdout %q, stderr\n got: %q\nwant: %q", name, args, got.code, got.stdout, got.stderr, want)
		}
	}
	for _, args := range [][]string{{"--bogus"}, {"-x"}, {"--receipt"}, {"--version=maybe"}, {"--signature-file"}} {
		usageError("flag package", args, flagError(t, args))
	}
	usageError("positional", []string{"extra"}, "verify-reply: unexpected argument: extra")
	usageError("positional after flags", []string{"--receipt", receipt, "--receipt-pubkey", testReceiptPubKeyBase64(), "one", "two"}, "verify-reply: unexpected argument: one")
	usageError("receipt and signature file", []string{"--receipt", receipt, "--signature-file", receipt}, "verify-reply: --receipt and --signature-file cannot be used together.")
	usageError("pubkey without receipt", []string{"--receipt-pubkey", testReceiptPubKeyBase64()}, "verify-reply: --receipt-pubkey needs --receipt.")
	for _, key := range []string{
		"!!!",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",     // 31 bytes
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", // 34 bytes
		testReceiptPubKeyBase64() + "AAAA",                 // 35 bytes
	} {
		usageError("bad pubkey "+key, []string{"--receipt", receipt, "--receipt-pubkey", key}, "verify-reply: --receipt-pubkey: not a Base64 Ed25519 public key (32 bytes).")
	}
}

// Spec §7 C-43, §2.5.
func TestRunSignatureFile(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	stdin := lines(r.Address, r.Plaintext, "Yes") // no signature line
	ok := v0 + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash)
	sigFile := func(content string) []string {
		return []string{"--signature-file", writeFile(t, "sig.txt", []byte(content))}
	}

	expect(t, "newline at the end", run(t, sigFile(r.Full+"\n"), stdin), ok, 0)
	expect(t, "no newline", run(t, sigFile(r.Full), stdin), ok, 0)
	expect(t, "CRLF and blank lines around", run(t, sigFile("\r\n\r\n  "+r.Full+"  \r\n\r\n"), stdin), ok, 0)
	expect(t, "UTF-8 BOM", run(t, sigFile("\ufeff"+r.Full+"\n"), stdin), ok, 0)
	expect(t, "-signature-file", run(t, []string{"-signature-file", writeFile(t, "s", []byte(r.Full))}, stdin), ok, 0)

	half := len(r.Full) / 2
	expect(t, "line break inside", run(t, sigFile(r.Full[:half]+"\n"+r.Full[half:]+"\n"), stdin), v2+sigFileOneLine, 2)
	expect(t, "space inside", run(t, sigFile(r.Full[:half]+" "+r.Full[half:]), stdin), v2+sigFileOneLine, 2)
	expect(t, "empty", run(t, sigFile(""), stdin), v2+sigFileEmpty, 2)
	expect(t, "only white space", run(t, sigFile(" \n\t\r\n"), stdin), v2+sigFileEmpty, 2)
	expect(t, "only a BOM", run(t, sigFile("\ufeff\n"), stdin), v2+sigFileEmpty, 2)

	pad := 65536 - len(r.Full)
	expect(t, "65,536 bytes", run(t, sigFile(r.Full+strings.Repeat("\n", pad)), stdin), ok, 0)
	expect(t, "65,537 bytes", run(t, sigFile(r.Full+strings.Repeat("\n", pad+1)), stdin), v2+sigFileLarge, 2)

	// The file is read before any question: with no input at all, the file's
	// problem is reported, not a missing address.
	expect(t, "large file, no input", run(t, sigFile(strings.Repeat("A", 70000)), ""), v2+sigFileLarge, 2)

	missing := filepath.Join(t.TempDir(), "no-such-file.txt")
	got := run(t, []string{"--signature-file", missing}, "")
	assertCannotRead(t, "missing signature file", got, "Signature file: cannot read the file: ", missing)
}

// assertCannotRead checks "<prefix><os error text>" for a file that does not
// exist.
//
// SPEC-AMBIGUITY: "<os 錯誤文字>" depends on the call that failed (open,
// stat, read). The line must start with the prefix, name the path and end
// with the system's "no such file or directory" text.
func assertCannotRead(t *testing.T, name string, got result, prefix, path string) {
	t.Helper()
	if got.code != 2 || got.stderr != "" {
		t.Errorf("%s: code %d, stderr %q", name, got.code, got.stderr)
	}
	// The os error text holds the file name, which came in on the command
	// line: it is shown and broken as any such text (answer v2 spec 6.6),
	// so the line may be laid out in more than one way. The verdict comes
	// first and last; joined back, the lines between are the prefix and the
	// os error naming the path; none is wider than 80 columns.
	ls := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	if len(ls) < 3 || ls[0] != "Could not verify." || ls[len(ls)-1] != ls[0] {
		t.Fatalf("%s: stdout %q, want the verdict, the line about the file and the verdict again", name, got.stdout)
	}
	body := noSpace(unwrapped(strings.Join(ls[1:len(ls)-1], "\n")))
	if !strings.HasPrefix(body, noSpace(prefix)) || !strings.Contains(body, noSpace(path)) || !strings.Contains(body, noSpace(syscall.ENOENT.Error())) {
		t.Errorf("%s: %q, want %q + the os error for %s", name, got.stdout, prefix, path)
	}
	assertLinesFit(t, name, got.stdout)
	_, osErr := os.Open(path)
	if osErr == nil || !strings.HasSuffix(osErr.Error(), syscall.ENOENT.Error()) {
		t.Fatalf("os error %v", osErr)
	}
}

// Spec §7 C-44, §2.5: an open answer with a line break, through
// --answer-file.
func TestRunAnswerFile(t *testing.T) {
	answer := "第一行\n第二行"
	rp := openReply(t, answer)
	named := sha(answer)
	stdin := lines(rp.address, rp.plaintext, rp.signature) // no answer line
	ok := v0 + ssOK("BIP-137") + pV1 + anOK(named)
	answerFile := func(content string) []string {
		return []string{"--answer-file", writeFile(t, "answer.txt", []byte(content))}
	}

	expect(t, "LF", run(t, answerFile("第一行\n第二行"), stdin), ok, 0)
	expect(t, "LF, newline at the end", run(t, answerFile("第一行\n第二行\n"), stdin), ok, 0)
	expect(t, "CRLF", run(t, answerFile("第一行\r\n第二行\r\n"), stdin), ok, 0)
	expect(t, "BOM", run(t, answerFile("\ufeff第一行\n第二行\n"), stdin), ok, 0)
	expect(t, "BOM and CRLF", run(t, answerFile("\ufeff第一行\r\n第二行"), stdin), ok, 0)
	expect(t, "surrounding white space", run(t, answerFile("\n  第一行\n第二行  \n\n"), stdin), ok, 0)
	expect(t, "-answer-file", run(t, []string{"-answer-file", writeFile(t, "a", []byte(answer))}, stdin), ok, 0)

	// Typed on one line, the answer is another answer.
	oneLine := lines(rp.address, rp.plaintext, rp.signature, "第一行 第二行")
	expect(t, "one line on stdin", run(t, nil, oneLine), v1+ssOK("BIP-137")+pV1+anNO(sha("第一行 第二行"), named, true), 1)
	// A line break inside the file is kept, so a wrong one is reported.
	expect(t, "CR only is not converted", run(t, answerFile("第一行\r第二行"), stdin), v1+ssOK("BIP-137")+pV1+anNO(sha("第一行\r第二行"), named, true), 1)

	expect(t, "empty", run(t, answerFile(""), stdin), v2+ansFileEmpty, 2)
	expect(t, "white space only", run(t, answerFile(" \r\n\t\n"), stdin), v2+ansFileEmpty, 2)
	expect(t, "BOM only", run(t, answerFile("\ufeff"), stdin), v2+ansFileEmpty, 2)

	pad := 65536 - len(answer)
	expect(t, "65,536 bytes", run(t, answerFile(answer+strings.Repeat(" ", pad)), stdin), ok, 0)
	expect(t, "65,537 bytes", run(t, answerFile(answer+strings.Repeat(" ", pad+1)), stdin), v2+ansFileLarge, 2)
	expect(t, "large file, no input", run(t, answerFile(strings.Repeat("x", 70000)), ""), v2+ansFileLarge, 2)

	missing := filepath.Join(t.TempDir(), "missing-answer.txt")
	assertCannotRead(t, "missing answer file", run(t, []string{"--answer-file", missing}, ""), "Answer file: cannot read the file: ", missing)

	// Both files together: stdin carries only the address and plaintext.
	sig := writeFile(t, "sig.txt", []byte(rp.signature+"\n"))
	expect(t, "with --signature-file", run(t, append([]string{"--signature-file", sig}, answerFile(answer)...), lines(rp.address, rp.plaintext)), ok, 0)
}

// Spec §7 C-47, §5.4: the example inputs pass, and are what §5.4 says.
// Taproot multisig spec §3.11 and §5.3 V-5 add examples/multisig-tr-2of3.txt.
func TestRunExamples(t *testing.T) {
	r23 := golden(t, "r-wsh-v0-single")
	r15 := golden(t, "r-sh-15of15-v2-single")
	k := qrSig(t, "krux-44-0-0")
	tr := loadGoldenTaproot(t).request(t, "r-tr-2of3-nums-v0-single")
	examples := []struct {
		file    string
		want    []string
		answers []string // accepted fourth lines
		stdout  []string // accepted outputs, one per answer
	}{
		{"multisig-2of3.txt", []string{r23.Address, r23.Plaintext, r23.Full}, []string{"Yes"}, []string{v0 + msOK(2, 3, 2) + pV1 + anOK(r23.AnswerHash)}},
		// SPEC-AMBIGUITY: §5.4 gives the 2-of-3 example the answer Yes and
		// the single-signature one an empty answer line, but does not say
		// which answer the 15-of-15 example carries; its own (Yes) or none.
		{"multisig-15of15.txt", []string{r15.Address, r15.Plaintext, r15.Full}, []string{"Yes", ""}, []string{v0 + msOK(15, 15, 15) + pV1 + anOK(r15.AnswerHash), v0 + msOK(15, 15, 15) + pV1 + anSkip}},
		{"single-bip137.txt", []string{k.Address, k.Message, k.Signature}, []string{""}, []string{v0 + ssOK("BIP-137") + pV1 + anSkip}},
		// SPEC-AMBIGUITY: the taproot multisig spec §3.11 names the golden
		// request r-tr-2of3-nums-v0-single only. Like multisig-2of3.txt,
		// the bc1p 2-of-3 that §5.4 pairs it with, the file carries the
		// request's "full" (64-byte signatures, the form Ledger makes) and
		// its answer, Yes.
		{"multisig-tr-2of3.txt", []string{tr.Address, tr.Plaintext, tr.Full}, []string{"Yes"}, []string{v0 + msOK(2, 3, 2) + pV1 + anOK(tr.AnswerHash)}},
	}
	checked := map[string]bool{}
	for _, c := range examples {
		checked[c.file] = true
		b, err := os.ReadFile(filepath.Join(examplesDir, c.file))
		if err != nil {
			t.Errorf("%v", err)
			continue
		}
		ls := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		if len(ls) != 4 {
			t.Errorf("%s: %d lines, want 4 (one answer per question, no comments)", c.file, len(ls))
			continue
		}
		for i := range c.want {
			if ls[i] != c.want[i] {
				t.Errorf("%s line %d: %.40q..., want %.40q...", c.file, i+1, ls[i], c.want[i])
			}
		}
		which := -1
		for i, a := range c.answers {
			if ls[3] == a {
				which = i
			}
		}
		if which < 0 {
			t.Errorf("%s: answer line %q, want one of %q", c.file, ls[3], c.answers)
			continue
		}
		expect(t, c.file, run(t, nil, string(b)), c.stdout[which], 0)
	}
	// The second-format examples and the first-format one with an account
	// part are checked by TestRunExamplesAnswerV2.
	for _, name := range answerV2Examples {
		checked[name] = true
	}
	// Every example a user is told to try is one of the above.
	entries, err := os.ReadDir(examplesDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !checked[e.Name()] {
			t.Errorf("examples/%s is not checked by this test", e.Name())
		}
	}
	if bytes.Contains([]byte(r15.Full), []byte("\n")) || len(r15.Full) < 2200 {
		t.Fatalf("15-of-15 golden full is %d characters", len(r15.Full))
	}
}
