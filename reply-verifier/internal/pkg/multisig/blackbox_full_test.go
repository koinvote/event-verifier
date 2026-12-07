package multisig_test

// Black-box tests of VerifyFull: structure of the ful string and of to_sign,
// time locks, the template rule against scripts the engine would accept, and
// the log-safety rule for error text.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/multisig"
)

type bbFullCase struct {
	name string
	full string
	want []error // empty = any non-nil error
	// engineErr is btcd's own verdict on the transaction, when one was built
	// (for the log; a refusal is required either way).
	engineErr error
	built     bool
}

// bbFullVariants derives malformed full signatures from fixture f (2-of-3).
// Where a variant changes the to_sign, it is re-signed so that the named
// defect is the only one.
func bbFullVariants(t testing.TB, f *bbFix) []bbFullCase {
	t.Helper()
	malformed := []error{multisig.ErrMalformedSignature}
	good := f.full(t, 0, 1)
	body := strings.TrimPrefix(good, "ful")
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	var cases []bbFullCase
	add := func(c bbFullCase) { cases = append(cases, c) }

	// --- the string
	for name, s := range map[string]string{
		"prefix smp":          "smp" + body,
		"prefix pof":          "pof" + body,
		"prefix FUL":          "FUL" + body,
		"prefix Ful":          "Ful" + body,
		"no prefix":           body,
		"leading space":       " " + good,
		"trailing space":      good + " ",
		"prefix only":         "ful",
		"empty string":        "",
		"bad base64 chars":    "ful!!!!" + body[7:],
		"url-safe base64":     "ful" + strings.NewReplacer("+", "-", "/", "_").Replace(body),
		"extra padding char":  good + "=",
		"truncated by a char": good[:len(good)-1],
		"over 4096 chars":     "ful" + strings.Repeat("A", 4100),
		"trailing zero byte":  "ful" + base64.StdEncoding.EncodeToString(append(append([]byte{}, raw...), 0x00)),
		"trailing four bytes": "ful" + base64.StdEncoding.EncodeToString(append(append([]byte{}, raw...), 0, 0, 0, 0)),
	} {
		if name == "url-safe base64" && !strings.ContainsAny(body, "+/") {
			continue
		}
		add(bbFullCase{name: name, full: s, want: malformed})
	}
	if strings.HasSuffix(body, "=") {
		add(bbFullCase{name: "padding removed", full: "ful" + strings.TrimRight(body, "="), want: malformed})
	}
	// A well-formed transaction that is not a to_sign at all. The spec does
	// not say whether this is "malformed" or "does not match the message and
	// address", so any refusal is accepted.
	add(bbFullCase{name: "only the to_spend", full: "ful" + base64.StdEncoding.EncodeToString(bbSerialize(t, f.toSpend()))})

	// --- to_sign structure, re-signed
	resign := func(name string, mut func(tx *wire.MsgTx), want ...error) {
		tx := f.toSign()
		mut(tx)
		s := f.fullOver(t, tx, []int{0, 1})
		add(bbFullCase{name: name, full: s, want: want, engineErr: bbEngine(f.spk, tx), built: true})
	}
	otherSpend := f.withMsg(t, f.msg+"?").toSpend()
	resign("two inputs", func(tx *wire.MsgTx) {
		tx.TxIn = append(tx.TxIn, &wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{1}, Index: 1}, Sequence: 0})
	})
	resign("two outputs", func(tx *wire.MsgTx) {
		tx.TxOut = append(tx.TxOut, &wire.TxOut{Value: 0, PkScript: []byte{0x6a}})
	})
	resign("no outputs", func(tx *wire.MsgTx) { tx.TxOut = nil })
	resign("output value 1", func(tx *wire.MsgTx) { tx.TxOut[0].Value = 1 })
	resign("output script 6a00", func(tx *wire.MsgTx) { tx.TxOut[0].PkScript = []byte{0x6a, 0x00} },
		multisig.ErrTrezorVariant, multisig.ErrMalformedSignature)
	for _, out := range [][]byte{{0x6a, 0x01, 0x00}, {0x6a, 0x6a}, {}, {0x51}, {0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}} {
		out := out
		resign(fmt.Sprintf("output script %x", out), func(tx *wire.MsgTx) { tx.TxOut[0].PkScript = out })
	}
	for _, v := range []int32{1, 3, -1, 0x7fffffff} {
		v := v
		resign(fmt.Sprintf("version %d", v), func(tx *wire.MsgTx) { tx.Version = v })
	}
	resign("prevout index 1", func(tx *wire.MsgTx) { tx.TxIn[0].PreviousOutPoint.Index = 1 })
	resign("prevout of another message's to_spend", func(tx *wire.MsgTx) { tx.TxIn[0].PreviousOutPoint.Hash = otherSpend.TxHash() })
	resign("prevout hash zero", func(tx *wire.MsgTx) { tx.TxIn[0].PreviousOutPoint.Hash = chainhash.Hash{} })

	// --- the stack, standard to_sign
	d := f.digest(t)
	s0, s1, s2 := bbSign(f.privs[0], d, 1), bbSign(f.privs[1], d, 1), bbSign(f.privs[2], d, 1)
	hi1, _ := bbHighS(t, s1)
	flip := append([]byte{}, s0...)
	flip[10] ^= 0x01
	outsider := bbSign(bbPriv("full/outsider"), d, 1)
	stackCase := func(name string, stack [][]byte) {
		tx := f.toSign()
		bbApply(f.typ, tx, f.script, stack)
		add(bbFullCase{name: name, full: bbEncode(t, tx), engineErr: bbEngine(f.spk, tx), built: true})
	}
	stackCase("missing dummy", [][]byte{s0, s1})
	stackCase("dummy 0x01", [][]byte{{0x01}, s0, s1})
	stackCase("dummy 0x00", [][]byte{{0x00}, s0, s1})
	stackCase("three signatures for 2-of-3", [][]byte{{}, s0, s1, s2})
	stackCase("one signature", [][]byte{{}, s0})
	stackCase("empty in place of a signature", [][]byte{{}, s0, {}})
	stackCase("signatures out of script order", [][]byte{{}, s1, s0})
	stackCase("same signature twice", [][]byte{{}, s0, s0})
	stackCase("extra leading empty item", [][]byte{{}, {}, s0, s1})
	stackCase("high-S signature", [][]byte{{}, s0, hi1})
	stackCase("bit flipped in a signature", [][]byte{{}, flip, s1})
	stackCase("outsider's signature", [][]byte{{}, s0, outsider})
	stackCase("only the dummy", [][]byte{{}})
	for _, h := range []struct {
		name string
		ht   txscript.SigHashType
		b    byte
	}{
		{"ALL|ANYONECANPAY", txscript.SigHashAll | txscript.SigHashAnyOneCanPay, 0x81},
		{"NONE", txscript.SigHashNone, 0x02},
		{"SINGLE", txscript.SigHashSingle, 0x03},
		{"NONE|ANYONECANPAY", txscript.SigHashNone | txscript.SigHashAnyOneCanPay, 0x82},
	} {
		sigs := f.signedOver(t, f.toSign(), h.ht, h.b, []int{0, 1})
		stackCase("both properly signed "+h.name, [][]byte{{}, sigs[0], sigs[1]})
		stackCase("one properly signed "+h.name, [][]byte{{}, s0, sigs[1]})
	}

	// --- type-specific encodings
	h := sha256.Sum256(f.script)
	prog := append([]byte{0x00, 0x20}, h[:]...)
	other := bbNew(t, f.typ, 2, 3, true, "full-other-script", f.version)
	custom := func(name string, ss []byte, w wire.TxWitness) {
		tx := f.toSign()
		tx.TxIn[0].SignatureScript = ss
		tx.TxIn[0].Witness = w
		add(bbFullCase{name: name, full: bbEncode(t, tx), engineErr: bbEngine(f.spk, tx), built: true})
	}
	std := bbWitness([][]byte{{}, s0, s1}, f.script)
	switch f.typ {
	case multisig.P2SH:
		push := func(b []byte) []byte { return bbPush(b) }
		custom("signature in PUSHDATA1", bbCat([]byte{0x00, 0x4c, byte(len(s0))}, s0, push(s1), push(f.script)), nil)
		custom("redeem script in PUSHDATA2", bbCat([]byte{0x00}, push(s0), push(s1), []byte{0x4d, byte(len(f.script)), 0}, f.script), nil)
		custom("dummy as PUSHDATA1 0", bbCat([]byte{0x4c, 0x00}, push(s0), push(s1), push(f.script)), nil)
		custom("OP_NOP in scriptSig", bbCat([]byte{0x61, 0x00}, push(s0), push(s1), push(f.script)), nil)
		custom("two dummies", bbCat([]byte{0x00, 0x00}, push(s0), push(s1), push(f.script)), nil)
		custom("witness attached", bbCat([]byte{0x00}, push(s0), push(s1), push(f.script)), wire.TxWitness{{}})
		custom("another template's redeem script", bbCat([]byte{0x00}, push(s0), push(s1), push(other.script)), nil)
		custom("redeem script missing", bbCat([]byte{0x00}, push(s0), push(s1)), nil)
	case multisig.P2SHP2WSH:
		custom("program in PUSHDATA1", bbCat([]byte{0x4c, 0x22}, prog), std)
		custom("OP_0 before program", bbCat([]byte{0x00}, bbPush(prog)), std)
		custom("empty scriptSig", nil, std)
		custom("program of another script", bbPush(bbCat([]byte{0x00, 0x20}, bbSha(other.script))), std)
		custom("legacy P2SH spend of the witness program", bbCat([]byte{0x00}, bbPush(s0), bbPush(s1), bbPush(prog)), nil)
		custom("no witness", bbPush(prog), nil)
	case multisig.P2WSH:
		custom("non-empty scriptSig", []byte{0x00}, std)
		custom("another template as witness script", nil, bbWitness([][]byte{{}, s0, s1}, other.script))
		custom("empty witness", nil, nil)
		custom("witness script only", nil, wire.TxWitness{f.script})
	}
	return cases
}

func TestBlackboxVerifyFullStructure(t *testing.T) {
	for _, typ := range bbTypes {
		for _, version := range []int32{0, 2} {
			f := bbNew(t, typ, 2, 3, true, "structure-"+string(typ), version)
			t.Run(f.label(), func(t *testing.T) {
				if _, err := multisig.VerifyFull(f.addr, f.msg, f.full(t, 0, 1), f.net); err != nil {
					t.Fatalf("control: VerifyFull(valid): %v", err)
				}
				for _, c := range bbFullVariants(t, f) {
					res, err := multisig.VerifyFull(f.addr, f.msg, c.full, f.net)
					ctx := c.name
					if c.built {
						ctx += fmt.Sprintf(" [btcd engine: %v]", c.engineErr)
					}
					if err == nil {
						t.Errorf("%s: ACCEPTED (result %+v)", ctx, res)
						continue
					}
					bbWant(t, ctx, err, c.want...)
					if errors.Is(err, multisig.ErrTimeLockNotAllowed) {
						t.Errorf("%s: refused as %s, which claims everything else verified", ctx, bbClassify(err))
					}
					if errors.Is(err, multisig.ErrTrezorVariant) && c.name != "output script 6a00" {
						t.Errorf("%s: refused as Trezor variant", ctx)
					}
				}
			})
		}
	}
}

// TestBlackboxFullNonCanonicalEncoding: different strings for the same
// to_sign. BIP-322 says "base64 of the to_sign in standard network
// serialisation"; accepting these is string malleability rather than a
// forgery. Failures here are reported as a spec question, not a break.
func TestBlackboxFullNonCanonicalEncoding(t *testing.T) {
	for _, typ := range bbTypes {
		// Pick a fixture whose base64 has padding, so the pad-bits case runs.
		var f *bbFix
		var good, body string
		for i := 0; ; i++ {
			f = bbNew(t, typ, 2, 3, true, fmt.Sprintf("noncanon-%s-%d", typ, i), 0)
			good = f.full(t, 0, 1)
			body = strings.TrimPrefix(good, "ful")
			if strings.HasSuffix(body, "=") {
				break
			}
		}
		cases := map[string]string{
			"newline inside base64":         "ful" + body[:8] + "\n" + body[8:],
			"CRLF inside base64":            "ful" + body[:8] + "\r\n" + body[8:],
			"newline at the end":            good + "\n",
			"base64 with non-zero pad bits": bbNonZeroPadBits(body),
		}
		if typ == multisig.P2SH {
			// Witness serialisation with an all-empty witness: same tx, other bytes.
			raw, _ := base64.StdEncoding.DecodeString(body)
			seg := bbCat(raw[:4], []byte{0x00, 0x01}, raw[4:len(raw)-4], []byte{0x00}, raw[len(raw)-4:])
			cases["witness marker with empty witness"] = "ful" + base64.StdEncoding.EncodeToString(seg)
		}
		for name, s := range cases {
			if s == "" {
				t.Fatalf("fixture: no case built for %s", name)
			}
			if s == good {
				t.Fatalf("fixture: %s did not change the string", name)
			}
			_, err := multisig.VerifyFull(f.addr, f.msg, s, f.net)
			if err == nil {
				t.Errorf("%s %s: accepted a non-canonical encoding of a valid signature (string malleability)", typ, name)
			}
		}
	}
}

// bbNonZeroPadBits sets the unused low bits of the last base64 data
// character; returns "" when the body has no padding.
func bbNonZeroPadBits(body string) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	trim := strings.TrimRight(body, "=")
	if len(trim) == len(body) {
		return ""
	}
	last := strings.IndexByte(alpha, trim[len(trim)-1])
	return "ful" + trim[:len(trim)-1] + string(alpha[last|1]) + body[len(trim):]
}

// ---------------------------------------------------------------- time locks

func TestBlackboxTimeLocks(t *testing.T) {
	locks := []struct {
		lock uint32
		seq  uint32
	}{
		{1, 0}, {2016, 0}, {500000000, 0}, {0xffffffff, 0},
		{0, 1}, {0, 2016}, {0, 0xfffffffe}, {0, 0xffffffff},
		{2016, 2016},
	}
	for _, typ := range bbTypes {
		for _, version := range []int32{0, 2} {
			f := bbNew(t, typ, 2, 3, true, "timelock-"+string(typ), version)
			req := f.request(t)
			for _, l := range locks {
				ctx := fmt.Sprintf("%s locktime=%d sequence=%d", f.label(), l.lock, l.seq)
				tx := f.toSign()
				tx.LockTime = l.lock
				tx.TxIn[0].Sequence = l.seq
				full := f.fullOver(t, tx, []int{0, 2})
				if err := bbEngine(f.spk, tx); err != nil {
					t.Fatalf("fixture: engine refuses %s: %v", ctx, err)
				}
				res, err := multisig.VerifyFull(f.addr, f.msg, full, f.net)
				bbWant(t, ctx, err, multisig.ErrTimeLockNotAllowed)
				if errors.Is(err, multisig.ErrTimeLockNotAllowed) && (res.M != 2 || res.N != 3) {
					t.Errorf("%s: DOC(result filled on ErrTimeLockNotAllowed): %+v", ctx, res)
				}
				// A partial signature over a time-locked to_sign is not a
				// signature over this request.
				ps := f.signedOver(t, tx, txscript.SigHashAll, 0x01, []int{1})[0]
				_, err = req.CheckPartialSignature(f.keys[1], ps)
				bbWant(t, ctx+" partial", err, multisig.ErrSignatureInvalid)
			}
		}
	}
}

// TestBlackboxDocContractLateErrors: the doc promises ErrTimeLockNotAllowed
// and ErrTrezorVariant only when everything else verified (and fills the
// result). A caller may rely on that, so a time-locked or 6a00 to_sign with
// bad signatures must not be reported with either.
func TestBlackboxDocContractLateErrors(t *testing.T) {
	for _, typ := range bbTypes {
		f := bbNew(t, typ, 2, 3, true, "late-"+string(typ), 0)
		d := f.digest(t)
		outsider := bbPriv("late/outsider")
		badStack := [][]byte{{}, bbSign(f.privs[0], d, 1), bbSign(outsider, d, 1)}

		tl := f.toSign()
		tl.LockTime = 2016
		bbApply(f.typ, tl, f.script, badStack)
		_, err := multisig.VerifyFull(f.addr, f.msg, bbEncode(t, tl), f.net)
		bbWant(t, string(typ)+" time-locked with a bad signature", err)
		if errors.Is(err, multisig.ErrTimeLockNotAllowed) {
			t.Errorf("%s: DOC: time-locked to_sign with an invalid signature reported as ErrTimeLockNotAllowed", typ)
		}

		tz := f.trezorToSign()
		bbApply(f.typ, tz, f.script, badStack)
		_, err = multisig.VerifyFull(f.addr, f.msg, bbEncode(t, tz), f.net)
		bbWant(t, string(typ)+" 6a00 with a bad signature", err)
		if errors.Is(err, multisig.ErrTrezorVariant) {
			t.Errorf("%s: DOC: 6a00 to_sign with an invalid signature reported as ErrTrezorVariant", typ)
		}

		// Time lock on a non-template script: must be the template error,
		// never the time-lock error.
		zero := []byte{0x00, 0x00, 0xae}
		za, zspk := bbWrap(t, typ, zero, bbMain)
		ztx := bbToSign(bbToSpend(f.msg, zspk), 0, []byte{0x6a})
		ztx.LockTime = 2016
		bbApply(typ, ztx, zero, [][]byte{{}})
		if err := bbEngine(zspk, ztx); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		_, err = multisig.VerifyFull(za, f.msg, bbEncode(t, ztx), bbMain)
		bbWant(t, string(typ)+" time-locked 0-of-0", err, multisig.ErrTemplateInvalid)
	}
}

// ---------------------------------------------------------------- template vs engine

type bbRawSpend struct {
	name   string
	typ    multisig.ScriptType
	script []byte
	// sign returns the stack (bottom first, without the script) given the digest.
	sign       func(d []byte) [][]byte
	wantEngine bool // our expectation that btcd's engine accepts it
	tooMany    bool
	// standardStack: the stack is shaped like a real m-of-n spend (empty
	// dummy, then non-empty strict signatures). Only then is the refusal
	// required to be ErrTemplateInvalid; otherwise the spec only requires a
	// refusal.
	standardStack bool
}

// TestBlackboxTemplateRefusesWhatTheEngineAccepts is the core security rule
// (plan §5.2): BIP-322 proves a script can be satisfied, not that
// anybody signed. Each script here is satisfiable under btcd's engine with
// the standard flags (checked), and VerifyFull must still refuse it because
// it is not exactly the m-of-n template.
func TestBlackboxTemplateRefusesWhatTheEngineAccepts(t *testing.T) {
	privs := bbKeyPrivs("engine", 16)
	k := bbPubs(privs)
	p := func(key []byte) []byte { return bbPush(key) }
	sigsBy := func(idx ...int) func(d []byte) [][]byte {
		return func(d []byte) [][]byte {
			st := [][]byte{{}}
			for _, i := range idx {
				st = append(st, bbSign(privs[i], d, 1))
			}
			return st
		}
	}
	fixed := func(st ...[]byte) func([]byte) [][]byte { return func([]byte) [][]byte { return st } }
	all16 := make([]int, 16)
	for i := range all16 {
		all16[i] = i
	}
	tpl23 := bbTemplate(2, k[:3])

	var cases []bbRawSpend
	for _, typ := range bbTypes {
		cases = append(cases,
			bbRawSpend{"0 0 CHECKMULTISIG (no signature at all)", typ, []byte{0x00, 0x00, 0xae}, fixed([]byte{}), true, false, true},
			bbRawSpend{"0 <pk> 1 CHECKMULTISIG (no signature at all)", typ, bbCat([]byte{0x00}, p(k[0]), []byte{0x51, 0xae}), fixed([]byte{}), true, false, true},
			bbRawSpend{"1 <pk> <pk2> 2 CHECKMULTISIG DROP 1, empty signature (anyone can spend)", typ, bbCat([]byte{0x51}, p(k[0]), p(k[1]), []byte{0x52, 0xae, 0x75, 0x51}), fixed([]byte{}, []byte{}), true, false, false},
			bbRawSpend{"1 <pk> <pk2> 2 CHECKMULTISIG DROP 1, real signature", typ, bbCat([]byte{0x51}, p(k[0]), p(k[1]), []byte{0x52, 0xae, 0x75, 0x51}), sigsBy(0), true, false, true},
			bbRawSpend{"2-of-2 with the same key twice", typ, bbCat([]byte{0x52}, p(k[0]), p(k[0]), []byte{0x52, 0xae}), sigsBy(0, 0), true, false, true},
			bbRawSpend{"template + trailing OP_NOP", typ, bbCat(tpl23, []byte{0x61}), sigsBy(0, 1), true, false, true},
			bbRawSpend{"leading OP_NOP + template", typ, bbCat([]byte{0x61}, tpl23), sigsBy(0, 1), true, false, true},
			bbRawSpend{"template with CHECKMULTISIGVERIFY then OP_1", typ, bbCat(tpl23[:len(tpl23)-1], []byte{0xaf, 0x51}), sigsBy(0, 1), true, false, true},
			bbRawSpend{"2DROP 1 behind a dummy and a signature", typ, []byte{0x6d, 0x51}, sigsBy(0), true, false, true},
			// btcd checks every key's encoding, so the engine refuses this one.
			bbRawSpend{"1 <pk> <5-byte junk> 2 CHECKMULTISIG", typ, bbCat([]byte{0x51}, p(k[0]), []byte{0x05, 1, 2, 3, 4, 5, 0x52, 0xae}), sigsBy(0), false, false, true},
		)
	}
	cases = append(cases,
		bbRawSpend{"OP_TRUE", multisig.P2WSH, []byte{0x51}, fixed(), true, false, false},
		bbRawSpend{"16-of-16 (P2WSH)", multisig.P2WSH, bbTemplate(16, k), sigsBy(all16...), true, true, true},
		bbRawSpend{"16-of-16 (P2SH-P2WSH)", multisig.P2SHP2WSH, bbTemplate(16, k), sigsBy(all16...), true, true, true},
		bbRawSpend{"1-of-1 uncompressed key (P2SH)", multisig.P2SH, bbCat([]byte{0x51}, p(bbUncompressed(privs[0])), []byte{0x51, 0xae}), sigsBy(0), true, false, true},
		// The next ones the engine itself refuses; VerifyFull must too.
		bbRawSpend{"16-of-16 (P2SH, 547-byte redeem script)", multisig.P2SH, bbTemplate(16, k), sigsBy(all16...), false, true, true},
		bbRawSpend{"1-of-1 uncompressed key (P2WSH)", multisig.P2WSH, bbCat([]byte{0x51}, p(bbUncompressed(privs[0])), []byte{0x51, 0xae}), sigsBy(0), false, false, true},
		bbRawSpend{"key in PUSHDATA1 (P2WSH)", multisig.P2WSH, bbCat([]byte{0x51, 0x4c, 0x21}, k[0], []byte{0x51, 0xae}), sigsBy(0), false, false, true},
	)

	for _, c := range cases {
		t.Run(string(c.typ)+"/"+c.name, func(t *testing.T) {
			msg := bbMessage("engine", c.name)
			addr, spk := bbWrap(t, c.typ, c.script, bbMain)
			tx := bbToSign(bbToSpend(msg, spk), 0, []byte{0x6a})
			stack := c.sign(bbDigest(t, c.typ, c.script, spk, tx, txscript.SigHashAll))
			bbApplyRaw(c.typ, tx, c.script, stack)
			engineErr := bbEngine(spk, tx)
			if c.wantEngine && engineErr != nil {
				t.Fatalf("fixture: expected btcd's engine to accept this spend, got %v", engineErr)
			}
			if !c.wantEngine && engineErr == nil {
				t.Logf("note: btcd's engine accepts this spend too")
			}
			res, err := multisig.VerifyFull(addr, msg, bbEncode(t, tx), bbMain)
			if err == nil {
				t.Fatalf("VerifyFull ACCEPTED a non-template script (engine verdict %v): %+v", engineErr, res)
			}
			if engineErr == nil && c.standardStack {
				bbWant(t, "VerifyFull", err, multisig.ErrTemplateInvalid)
				if c.tooMany && !errors.Is(err, multisig.ErrTooManyKeys) {
					t.Errorf("VerifyFull: %q, want it to wrap ErrTooManyKeys too", err)
				}
			}
			t.Logf("engine: %v; VerifyFull: %s (%v)", engineErr, bbClassify(err), err)
			if bbErrIs(err, multisig.ErrTimeLockNotAllowed, multisig.ErrTrezorVariant) {
				t.Errorf("refused as %s, which claims everything else verified", bbClassify(err))
			}
		})
	}
}

// bbApplyRaw is bbApply without the push-size limit for oversized P2SH
// redeem scripts.
func bbApplyRaw(typ multisig.ScriptType, tx *wire.MsgTx, script []byte, stack [][]byte) {
	if typ != multisig.P2SH || len(script) <= 520 {
		bbApply(typ, tx, script, stack)
		return
	}
	var ss []byte
	for _, it := range stack {
		ss = append(ss, bbPush(it)...)
	}
	b := []byte{txscript.OP_PUSHDATA2, 0, 0}
	binary.LittleEndian.PutUint16(b[1:], uint16(len(script)))
	tx.TxIn[0].SignatureScript = bbCat(ss, b, script)
	tx.TxIn[0].Witness = nil
}

// ---------------------------------------------------------------- log safety

// TestBlackboxErrorsDoNotLeak: no error text may include the address, the
// script or the message (log-safety rule).
func TestBlackboxErrorsDoNotLeak(t *testing.T) {
	for _, typ := range bbTypes {
		f := bbNew(t, typ, 2, 3, true, "leak-"+string(typ), 0)
		f = f.withMsg(t, "koinvote.com | type:single | SHA256(SECRETANSWERMARKER) | EVENTMARKER-91ab | 1765000000 | NONCEMARKER")
		y := bbNew(t, typ, 2, 3, true, "leak-y-"+string(typ), 0)
		var l bbLeak
		l.addFix(f)
		l.addFix(y)
		l.add("message marker", "SECRETANSWERMARKER")
		l.add("event marker", "EVENTMARKER-91ab")
		l.add("nonce marker", "NONCEMARKER")
		for _, ot := range bbTypes {
			l.add("address as "+string(ot), f.withType(t, ot).addr)
		}

		check := func(ctx string, err error) { l.check(t, string(typ)+" "+ctx, err) }
		req := f.request(t)

		p := f.params()
		p.Address = y.addr
		_, err := multisig.NewRequest(p)
		check("NewRequest mismatch", err)
		_, err = multisig.BindAddress(y.addr, typ, f.script, bbMain)
		check("BindAddress mismatch", err)
		p = f.params()
		p.ScriptType = "p2tr"
		_, err = multisig.NewRequest(p)
		check("NewRequest p2tr with this template", err)
		bbWant(t, string(typ)+" NewRequest p2tr with this template", err, multisig.ErrTemplateInvalid)
		p = f.params()
		p.TxVersion = 1
		_, err = multisig.NewRequest(p)
		check("NewRequest version", err)
		p = f.params()
		p.Address = strings.ToUpper(f.addr)
		_, err = multisig.NewRequest(p)
		check("NewRequest uppercase", err)

		for _, b := range bbBadScripts(t) {
			_, err := multisig.ParseTemplate(b.script)
			check("ParseTemplate "+b.name, err)
			addr, _ := bbWrap(t, typ, b.script, bbMain)
			var lb bbLeak
			lb.add("address", addr)
			lb.add("script hex", fmt.Sprintf("%x", b.script))
			lb.add("message", f.msg)
			_, err = multisig.NewRequest(multisig.RequestParams{Address: addr, ScriptType: typ, Script: b.script, Message: f.msg, Net: bbMain})
			lb.check(t, string(typ)+" NewRequest bad template "+b.name, err)
			_, err = multisig.AddressFromScript(typ, b.script, bbMain)
			lb.check(t, string(typ)+" AddressFromScript "+b.name, err)
		}

		hi, _ := bbHighS(t, f.sig(t, 0))
		_, err = req.CheckPartialSignature(f.keys[0], hi)
		check("CheckPartialSignature high-S", err)
		_, err = req.CheckPartialSignature(bbPub(bbPriv("leak/outsider")), f.sig(t, 0))
		check("CheckPartialSignature key not in script", err)
		_, err = req.CheckPartialSignature(f.keys[0], y.sig(t, 0))
		check("CheckPartialSignature invalid", err)
		tz := f.signedOver(t, f.trezorToSign(), txscript.SigHashAll, 1, []int{0})[0]
		_, err = req.CheckPartialSignature(f.keys[0], tz)
		check("CheckPartialSignature trezor", err)
		_, err = req.Assemble(map[int][]byte{0: f.sig(t, 0)})
		check("Assemble not enough", err)
		_, err = req.AssembleAnyCombination(map[int][]byte{0: f.sig(t, 0), 1: hi})
		check("AssembleAnyCombination not enough", err)

		for _, c := range bbFullVariants(t, f) {
			_, err := multisig.VerifyFull(f.addr, f.msg, c.full, f.net)
			check("VerifyFull "+c.name, err)
		}
		_, err = multisig.VerifyFull(y.addr, f.msg, f.full(t, 0, 1), f.net)
		check("VerifyFull other address", err)
		_, err = multisig.VerifyFull(f.addr, f.msg+"x", f.full(t, 0, 1), f.net)
		check("VerifyFull other message", err)
		tx := f.toSign()
		tx.LockTime = 5
		_, err = multisig.VerifyFull(f.addr, f.msg, f.fullOver(t, tx, []int{0, 1}), f.net)
		check("VerifyFull time lock", err)
		zero := bbTemplate(1, f.keys[:1])
		zero[0] = 0x00
		za, zspk := bbWrap(t, typ, zero, bbMain)
		ztx := bbToSign(bbToSpend(f.msg, zspk), 0, []byte{0x6a})
		bbApply(typ, ztx, zero, [][]byte{{}})
		var lz bbLeak
		lz.add("address", za)
		lz.add("script hex", fmt.Sprintf("%x", zero))
		lz.add("message marker", "SECRETANSWERMARKER")
		_, err = multisig.VerifyFull(za, f.msg, bbEncode(t, ztx), bbMain)
		lz.check(t, string(typ)+" VerifyFull 0-of-1 template", err)
	}
}
