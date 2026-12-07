package multisig_test

// Black-box test helpers. Everything here is written from the specification
// (BIP-322, BIP-143 and the multisig plan §5.2/§5.5) using
// btcd primitives only. Nothing here calls the package under test except where
// a helper explicitly wraps an exported entry point.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/multisig"
)

var bbMain = &chaincfg.MainNetParams

var bbTypes = []multisig.ScriptType{multisig.P2WSH, multisig.P2SHP2WSH, multisig.P2SH}

const bbTag = "BIP0322-signed-message"

// ---------------------------------------------------------------- keys

func bbPriv(seed string) *btcec.PrivateKey {
	h := sha256.Sum256([]byte("koinvote-blackbox/" + seed))
	k, _ := btcec.PrivKeyFromBytes(h[:])
	return k
}

func bbPub(k *btcec.PrivateKey) []byte { return k.PubKey().SerializeCompressed() }

func bbUncompressed(k *btcec.PrivateKey) []byte { return k.PubKey().SerializeUncompressed() }

func bbHybrid(k *btcec.PrivateKey) []byte {
	u := bbUncompressed(k)
	h := append([]byte{}, u...)
	h[0] = 0x06 | (u[64] & 1)
	return h
}

func bbPubs(privs []*btcec.PrivateKey) [][]byte {
	out := make([][]byte, len(privs))
	for i, p := range privs {
		out[i] = bbPub(p)
	}
	return out
}

func bbKeyPrivs(prefix string, n int) []*btcec.PrivateKey {
	out := make([]*btcec.PrivateKey, n)
	for i := range out {
		out[i] = bbPriv(fmt.Sprintf("%s/key/%d", prefix, i))
	}
	return out
}

// ---------------------------------------------------------------- script bytes

// bbSmallInt is the opcode that pushes n (0..16).
func bbSmallInt(n int) byte {
	if n == 0 {
		return txscript.OP_0
	}
	if n < 1 || n > 16 {
		panic(fmt.Sprintf("bbSmallInt(%d)", n))
	}
	return byte(txscript.OP_1 + n - 1)
}

// bbTemplate writes OP_m <push key>... OP_n OP_CHECKMULTISIG by hand.
// Keys are pushed with a single length byte, so they must be <= 75 bytes.
func bbTemplate(m int, keys [][]byte) []byte {
	s := []byte{bbSmallInt(m)}
	for _, k := range keys {
		if len(k) > 75 {
			panic("bbTemplate: key too long for a direct push")
		}
		s = append(s, byte(len(k)))
		s = append(s, k...)
	}
	return append(s, bbSmallInt(len(keys)), txscript.OP_CHECKMULTISIG)
}

// bbPush is the minimal push of d (BIP62 / MINIMALDATA rules).
func bbPush(d []byte) []byte {
	switch {
	case len(d) == 0:
		return []byte{txscript.OP_0}
	case len(d) == 1 && d[0] >= 1 && d[0] <= 16:
		return []byte{byte(txscript.OP_1 + d[0] - 1)}
	case len(d) == 1 && d[0] == 0x81:
		return []byte{txscript.OP_1NEGATE}
	case len(d) <= 75:
		return append([]byte{byte(len(d))}, d...)
	case len(d) <= 0xff:
		return append([]byte{txscript.OP_PUSHDATA1, byte(len(d))}, d...)
	case len(d) <= 0xffff:
		b := []byte{txscript.OP_PUSHDATA2, 0, 0}
		binary.LittleEndian.PutUint16(b[1:], uint16(len(d)))
		return append(b, d...)
	default:
		b := []byte{txscript.OP_PUSHDATA4, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(b[1:], uint32(len(d)))
		return append(b, d...)
	}
}

func bbCat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// ---------------------------------------------------------------- addresses

// bbWrap computes the address and scriptPubKey of script wrapped as typ.
func bbWrap(t testing.TB, typ multisig.ScriptType, script []byte, net *chaincfg.Params) (string, []byte) {
	t.Helper()
	switch typ {
	case multisig.P2WSH:
		h := sha256.Sum256(script)
		a, err := btcutil.NewAddressWitnessScriptHash(h[:], net)
		if err != nil {
			t.Fatalf("bbWrap: %v", err)
		}
		return a.EncodeAddress(), append([]byte{0x00, 0x20}, h[:]...)
	case multisig.P2SHP2WSH:
		h := sha256.Sum256(script)
		return bbP2SH(t, append([]byte{0x00, 0x20}, h[:]...), net)
	case multisig.P2SH:
		return bbP2SH(t, script, net)
	}
	t.Fatalf("bbWrap: unknown type %q", typ)
	return "", nil
}

func bbP2SH(t testing.TB, redeem []byte, net *chaincfg.Params) (string, []byte) {
	t.Helper()
	h := btcutil.Hash160(redeem)
	a, err := btcutil.NewAddressScriptHashFromHash(h, net)
	if err != nil {
		t.Fatalf("bbP2SH: %v", err)
	}
	spk := append([]byte{txscript.OP_HASH160, 0x14}, h...)
	return a.EncodeAddress(), append(spk, txscript.OP_EQUAL)
}

// ---------------------------------------------------------------- BIP-322 transactions

// bbToSpend is the BIP-322 to_spend transaction.
func bbToSpend(msg string, spk []byte) *wire.MsgTx {
	h := chainhash.TaggedHash([]byte(bbTag), []byte(msg))
	tx := &wire.MsgTx{Version: 0, LockTime: 0}
	tx.TxIn = []*wire.TxIn{{
		PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{}, Index: 0xFFFFFFFF},
		SignatureScript:  append([]byte{txscript.OP_0, txscript.OP_DATA_32}, h[:]...),
		Sequence:         0,
	}}
	tx.TxOut = []*wire.TxOut{{Value: 0, PkScript: append([]byte{}, spk...)}}
	return tx
}

// bbToSign is the unsigned BIP-322 to_sign with the given version and output script.
func bbToSign(spend *wire.MsgTx, version int32, out []byte) *wire.MsgTx {
	tx := &wire.MsgTx{Version: version, LockTime: 0}
	tx.TxIn = []*wire.TxIn{{
		PreviousOutPoint: wire.OutPoint{Hash: spend.TxHash(), Index: 0},
		Sequence:         0,
	}}
	tx.TxOut = []*wire.TxOut{{Value: 0, PkScript: append([]byte{}, out...)}}
	return tx
}

// bbDigest: BIP-143 with the witness script and amount 0 for P2WSH and
// P2SH-P2WSH; legacy sighash with the redeem script for P2SH.
func bbDigest(t testing.TB, typ multisig.ScriptType, script, spk []byte, tx *wire.MsgTx, ht txscript.SigHashType) []byte {
	t.Helper()
	var (
		d   []byte
		err error
	)
	switch typ {
	case multisig.P2WSH, multisig.P2SHP2WSH:
		f := txscript.NewCannedPrevOutputFetcher(spk, 0)
		d, err = txscript.CalcWitnessSigHash(script, txscript.NewTxSigHashes(tx, f), ht, tx, 0, 0)
	case multisig.P2SH:
		d, err = txscript.CalcSignatureHash(script, ht, tx, 0)
	default:
		t.Fatalf("bbDigest: unknown type %q", typ)
	}
	if err != nil {
		t.Fatalf("bbDigest: %v", err)
	}
	return d
}

func bbSign(k *btcec.PrivateKey, digest []byte, ht byte) []byte {
	return append(ecdsa.Sign(k, digest).Serialize(), ht)
}

// bbVerifies reports whether sig (DER + sighash byte) verifies digest under pub, by btcec.
func bbVerifies(sig, digest, pub []byte) bool {
	if len(sig) < 2 {
		return false
	}
	s, err := ecdsa.ParseDERSignature(sig[:len(sig)-1])
	if err != nil {
		return false
	}
	p, err := btcec.ParsePubKey(pub)
	if err != nil {
		return false
	}
	return s.Verify(digest, p)
}

// bbWitness builds stack items followed by the script.
func bbWitness(stack [][]byte, script []byte) wire.TxWitness {
	w := wire.TxWitness{}
	for _, it := range stack {
		w = append(w, append([]byte{}, it...))
	}
	return append(w, append([]byte{}, script...))
}

// bbApply puts stack (bottom first: dummy, then signatures) and the script
// into input 0 the way typ is spent.
func bbApply(typ multisig.ScriptType, tx *wire.MsgTx, script []byte, stack [][]byte) {
	in := tx.TxIn[0]
	switch typ {
	case multisig.P2WSH:
		in.SignatureScript = nil
		in.Witness = bbWitness(stack, script)
	case multisig.P2SHP2WSH:
		h := sha256.Sum256(script)
		in.SignatureScript = bbPush(append([]byte{0x00, 0x20}, h[:]...))
		in.Witness = bbWitness(stack, script)
	case multisig.P2SH:
		var ss []byte
		for _, it := range stack {
			ss = append(ss, bbPush(it)...)
		}
		in.SignatureScript = append(ss, bbPush(script)...)
		in.Witness = nil
	default:
		panic("bbApply: unknown type")
	}
}

func bbSerialize(t testing.TB, tx *wire.MsgTx) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return buf.Bytes()
}

func bbEncode(t testing.TB, tx *wire.MsgTx) string {
	t.Helper()
	return "ful" + base64.StdEncoding.EncodeToString(bbSerialize(t, tx))
}

// bbEngine runs btcd's script engine with the standard flags: an independent
// opinion on whether a to_sign satisfies the scriptPubKey.
func bbEngine(spk []byte, tx *wire.MsgTx) error {
	f := txscript.NewCannedPrevOutputFetcher(spk, 0)
	vm, err := txscript.NewEngine(spk, tx, 0, txscript.StandardVerifyFlags, nil,
		txscript.NewTxSigHashes(tx, f), 0, f)
	if err != nil {
		return err
	}
	return vm.Execute()
}

// ---------------------------------------------------------------- fixtures

// bbFix is one multisig address, one message and one to_sign version.
type bbFix struct {
	typ     multisig.ScriptType
	net     *chaincfg.Params
	m       int
	privs   []*btcec.PrivateKey // script order
	keys    [][]byte            // script order
	script  []byte
	addr    string
	spk     []byte
	msg     string
	version int32
}

func bbMessage(event, answer string) string {
	h := sha256.Sum256([]byte(answer))
	return fmt.Sprintf("koinvote.com | type:single | SHA256(%x) | %s | 1765000000 | r4nd0mc0de", h, event)
}

// bbNew makes an m-of-n fixture. sorted=true orders keys BIP-67 (sortedmulti);
// sorted=false orders them descending, so the script order is never the sorted one.
func bbNew(t testing.TB, typ multisig.ScriptType, m, n int, sorted bool, seed string, version int32) *bbFix {
	return bbNewNet(t, typ, m, n, sorted, seed, version, bbMain)
}

func bbNewNet(t testing.TB, typ multisig.ScriptType, m, n int, sorted bool, seed string, version int32, net *chaincfg.Params) *bbFix {
	t.Helper()
	privs := bbKeyPrivs(seed, n)
	sort.Slice(privs, func(a, b int) bool {
		c := bytes.Compare(bbPub(privs[a]), bbPub(privs[b]))
		if sorted {
			return c < 0
		}
		return c > 0
	})
	return bbFromPrivs(t, typ, m, privs, bbMessage("event-"+seed, "yes"), version, net)
}

func bbFromPrivs(t testing.TB, typ multisig.ScriptType, m int, privs []*btcec.PrivateKey, msg string, version int32, net *chaincfg.Params) *bbFix {
	t.Helper()
	f := &bbFix{typ: typ, net: net, m: m, privs: privs, keys: bbPubs(privs), msg: msg, version: version}
	f.script = bbTemplate(m, f.keys)
	f.addr, f.spk = bbWrap(t, typ, f.script, net)
	return f
}

// with returns a copy that differs in the given ways.
func (f *bbFix) withMsg(t testing.TB, msg string) *bbFix {
	c := *f
	c.msg = msg
	return &c
}

func (f *bbFix) withVersion(v int32) *bbFix {
	c := *f
	c.version = v
	return &c
}

func (f *bbFix) withType(t testing.TB, typ multisig.ScriptType) *bbFix {
	c := *f
	c.typ = typ
	c.addr, c.spk = bbWrap(t, typ, c.script, c.net)
	return &c
}

func (f *bbFix) n() int { return len(f.keys) }

func (f *bbFix) firstM() []int {
	out := make([]int, f.m)
	for i := range out {
		out[i] = i
	}
	return out
}

func (f *bbFix) lastM() []int {
	out := make([]int, f.m)
	for i := range out {
		out[i] = f.n() - f.m + i
	}
	return out
}

func (f *bbFix) toSpend() *wire.MsgTx { return bbToSpend(f.msg, f.spk) }

func (f *bbFix) toSign() *wire.MsgTx {
	return bbToSign(f.toSpend(), f.version, []byte{txscript.OP_RETURN})
}

// trezorToSign is the non-standard to_sign whose output script is 6a00.
func (f *bbFix) trezorToSign() *wire.MsgTx {
	return bbToSign(f.toSpend(), f.version, []byte{txscript.OP_RETURN, txscript.OP_0})
}

func (f *bbFix) digestOf(t testing.TB, tx *wire.MsgTx, ht txscript.SigHashType) []byte {
	t.Helper()
	return bbDigest(t, f.typ, f.script, f.spk, tx, ht)
}

func (f *bbFix) digest(t testing.TB) []byte {
	t.Helper()
	return f.digestOf(t, f.toSign(), txscript.SigHashAll)
}

func (f *bbFix) sig(t testing.TB, i int) []byte {
	t.Helper()
	return bbSign(f.privs[i], f.digest(t), 0x01)
}

func (f *bbFix) sigs(t testing.TB) map[int][]byte {
	t.Helper()
	d := f.digest(t)
	out := map[int][]byte{}
	for i := range f.privs {
		out[i] = bbSign(f.privs[i], d, 0x01)
	}
	return out
}

// signedOver signs tx (any shape) with keys idx, sighash ht, appends htByte.
func (f *bbFix) signedOver(t testing.TB, tx *wire.MsgTx, ht txscript.SigHashType, htByte byte, idx []int) [][]byte {
	t.Helper()
	d := f.digestOf(t, tx, ht)
	out := make([][]byte, len(idx))
	for j, i := range idx {
		out[j] = bbSign(f.privs[i], d, htByte)
	}
	return out
}

func bbStack(sigs [][]byte) [][]byte {
	return append([][]byte{{}}, sigs...)
}

// fullOver signs tx with keys idx (SIGHASH_ALL) and encodes the standard spend.
func (f *bbFix) fullOver(t testing.TB, tx *wire.MsgTx, idx []int) string {
	t.Helper()
	sigs := f.signedOver(t, tx, txscript.SigHashAll, 0x01, idx)
	bbApply(f.typ, tx, f.script, bbStack(sigs))
	return bbEncode(t, tx)
}

// full is the standard, valid full signature by keys idx (ascending). It
// fails the test if btcd's own engine does not accept it, so a bad fixture
// cannot masquerade as an implementation bug.
func (f *bbFix) full(t testing.TB, idx ...int) string {
	t.Helper()
	tx := f.toSign()
	s := f.fullOver(t, tx, idx)
	if err := bbEngine(f.spk, tx); err != nil {
		t.Fatalf("fixture: btcd engine refuses our own full signature (%s %d-of-%d v%d): %v", f.typ, f.m, f.n(), f.version, err)
	}
	return s
}

func (f *bbFix) params() multisig.RequestParams {
	return multisig.RequestParams{
		Address:    f.addr,
		ScriptType: f.typ,
		Script:     append([]byte{}, f.script...),
		Message:    f.msg,
		TxVersion:  f.version,
		Net:        f.net,
	}
}

func (f *bbFix) request(t testing.TB) *multisig.Request {
	t.Helper()
	r, err := multisig.NewRequest(f.params())
	if err != nil {
		t.Fatalf("NewRequest(%s %d-of-%d v%d): %v", f.typ, f.m, f.n(), f.version, err)
	}
	return r
}

func (f *bbFix) label() string {
	return fmt.Sprintf("%s/%dof%d/v%d", f.typ, f.m, f.n(), f.version)
}

// ---------------------------------------------------------------- DER surgery

var bbN = btcec.S256().N

func bbParseDER(t testing.TB, der []byte) (r, s []byte) {
	t.Helper()
	if len(der) < 8 || der[0] != 0x30 || int(der[1]) != len(der)-2 || der[2] != 0x02 {
		t.Fatalf("bbParseDER: not canonical DER: %x", der)
	}
	rl := int(der[3])
	r = der[4 : 4+rl]
	if der[4+rl] != 0x02 {
		t.Fatalf("bbParseDER: no S tag: %x", der)
	}
	sl := int(der[5+rl])
	s = der[6+rl : 6+rl+sl]
	return append([]byte{}, r...), append([]byte{}, s...)
}

// bbDER encodes raw integer bytes as given, without any normalisation.
func bbDER(r, s []byte) []byte {
	body := append([]byte{0x02, byte(len(r))}, r...)
	body = append(body, 0x02, byte(len(s)))
	body = append(body, s...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

// bbMinInt is the minimal DER INTEGER content for a non-negative magnitude.
func bbMinInt(v *big.Int) []byte {
	b := v.Bytes()
	if len(b) == 0 {
		return []byte{0x00}
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0x00}, b...)
	}
	return b
}

func bbHighS(t testing.TB, sig []byte) (padded, unpadded []byte) {
	t.Helper()
	r, s := bbParseDER(t, sig[:len(sig)-1])
	hs := new(big.Int).Sub(bbN, new(big.Int).SetBytes(s))
	ht := sig[len(sig)-1]
	padded = append(bbDER(r, bbMinInt(hs)), ht)
	unpadded = append(bbDER(r, hs.Bytes()), ht)
	return padded, unpadded
}

// ---------------------------------------------------------------- errors

func bbErrIs(err error, targets ...error) bool {
	for _, tg := range targets {
		if errors.Is(err, tg) {
			return true
		}
	}
	return false
}

// bbWant fails unless err matches one of targets (errors.Is). With no targets
// any non-nil error is accepted.
func bbWant(t testing.TB, ctx string, err error, targets ...error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: got nil error, want %s", ctx, bbNames(targets))
		return
	}
	if len(targets) == 0 || bbErrIs(err, targets...) {
		return
	}
	t.Errorf("%s: got error %q, want errors.Is %s", ctx, err, bbNames(targets))
}

func bbNames(targets []error) string {
	if len(targets) == 0 {
		return "any error"
	}
	var parts []string
	for _, e := range targets {
		parts = append(parts, bbErrName(e))
	}
	return strings.Join(parts, " | ")
}

func bbErrName(e error) string {
	switch e {
	case multisig.ErrTemplateInvalid:
		return "ErrTemplateInvalid"
	case multisig.ErrTooManyKeys:
		return "ErrTooManyKeys"
	case multisig.ErrUnsupportedScriptType:
		return "ErrUnsupportedScriptType"
	case multisig.ErrAddressMismatch:
		return "ErrAddressMismatch"
	case multisig.ErrSignatureNotStrict:
		return "ErrSignatureNotStrict"
	case multisig.ErrKeyNotInScript:
		return "ErrKeyNotInScript"
	case multisig.ErrSignatureInvalid:
		return "ErrSignatureInvalid"
	case multisig.ErrTrezorVariant:
		return "ErrTrezorVariant"
	case multisig.ErrNotEnoughSignatures:
		return "ErrNotEnoughSignatures"
	case multisig.ErrTimeLockNotAllowed:
		return "ErrTimeLockNotAllowed"
	case multisig.ErrMalformedSignature:
		return "ErrMalformedSignature"
	}
	if e == nil {
		return "<nil>"
	}
	return e.Error()
}

// bbClassify names every package sentinel err matches, for log lines.
func bbClassify(err error) string {
	if err == nil {
		return "<nil>"
	}
	all := []error{
		multisig.ErrTemplateInvalid, multisig.ErrTooManyKeys, multisig.ErrUnsupportedScriptType,
		multisig.ErrAddressMismatch, multisig.ErrSignatureNotStrict, multisig.ErrKeyNotInScript,
		multisig.ErrSignatureInvalid, multisig.ErrTrezorVariant, multisig.ErrNotEnoughSignatures,
		multisig.ErrTimeLockNotAllowed, multisig.ErrMalformedSignature,
	}
	var hit []string
	for _, e := range all {
		if errors.Is(err, e) {
			hit = append(hit, bbErrName(e))
		}
	}
	if len(hit) == 0 {
		return "(no sentinel)"
	}
	return strings.Join(hit, "+")
}

// ---------------------------------------------------------------- leak checks

// bbLeak checks error text for values the log-safety rule forbids.
type bbLeak struct {
	needles []bbNeedle
}

type bbNeedle struct{ label, value string }

func (l *bbLeak) add(label, v string) {
	if len(v) < 6 {
		return
	}
	l.needles = append(l.needles, bbNeedle{label, v})
}

func (l *bbLeak) addFix(f *bbFix) {
	l.add("address "+string(f.typ), f.addr)
	l.add("script hex", hex.EncodeToString(f.script))
	l.add("script HEX", strings.ToUpper(hex.EncodeToString(f.script)))
	l.add("script base64", base64.StdEncoding.EncodeToString(f.script))
	l.add("message", f.msg)
	for i, k := range f.keys {
		l.add(fmt.Sprintf("key[%d] hex", i), hex.EncodeToString(k))
	}
}

func (l *bbLeak) check(t testing.TB, ctx string, err error) {
	t.Helper()
	if err == nil {
		return
	}
	s := err.Error()
	for _, n := range l.needles {
		if strings.Contains(s, n.value) {
			t.Errorf("%s: error text leaks the %s: %q", ctx, n.label, s)
		}
	}
}

// ---------------------------------------------------------------- testdata

func bbLoadJSON(t testing.TB, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
}

func bbHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}
