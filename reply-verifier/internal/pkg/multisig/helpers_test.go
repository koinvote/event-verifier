package multisig

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

var mainnet = &chaincfg.MainNetParams

var allTypes = []ScriptType{P2WSH, P2SHP2WSH, P2SH}

// testKey is a fixed private key, so every run signs the same bytes.
func testKey(label string, i int) *btcec.PrivateKey {
	h := sha256.Sum256([]byte(fmt.Sprintf("koinvote multisig test key %s/%d", label, i)))
	k, _ := btcec.PrivKeyFromBytes(h[:])
	return k
}

// fixture is one multisig wallet: its keys in script order and its address.
type fixture struct {
	privs   []*btcec.PrivateKey
	script  []byte
	st      ScriptType
	address string
	net     *chaincfg.Params
}

// newFixture makes an m-of-n wallet. sorted writes the keys in BIP-67 order
// (sortedmulti); otherwise they stay in the order generated (multi), which for
// these keys is not sorted.
func newFixture(t testing.TB, label string, m, n int, st ScriptType, sorted bool, net *chaincfg.Params) *fixture {
	t.Helper()
	privs := make([]*btcec.PrivateKey, n)
	for i := range privs {
		privs[i] = testKey(label, i)
	}
	if sorted {
		sort.Slice(privs, func(i, j int) bool {
			return bytes.Compare(privs[i].PubKey().SerializeCompressed(), privs[j].PubKey().SerializeCompressed()) < 0
		})
	}
	f := &fixture{privs: privs, st: st, net: net}
	script, err := BuildScript(m, f.pubs())
	if err != nil {
		t.Fatalf("BuildScript: %v", err)
	}
	f.script = script
	addr, err := AddressFromScript(st, script, net)
	if err != nil {
		t.Fatalf("AddressFromScript: %v", err)
	}
	f.address = addr.EncodeAddress()
	return f
}

func (f *fixture) pubs() [][]byte {
	out := make([][]byte, len(f.privs))
	for i, k := range f.privs {
		out[i] = k.PubKey().SerializeCompressed()
	}
	return out
}

func (f *fixture) pub(i int) []byte { return f.privs[i].PubKey().SerializeCompressed() }

func (f *fixture) request(t testing.TB, message string, version int32) *Request {
	t.Helper()
	r, err := NewRequest(RequestParams{
		Address: f.address, ScriptType: f.st, Script: f.script,
		Message: message, TxVersion: version, Net: f.net,
	})
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return r
}

// signAll signs r's digest with the keys at idx and returns them by index.
func (f *fixture) signAll(r *Request, idx ...int) map[int][]byte {
	sigs := make(map[int][]byte, len(idx))
	for _, i := range idx {
		sigs[i] = signDigest(f.privs[i], r.SigHash())
	}
	return sigs
}

// signDigest is what a wallet uploads: a DER signature and SIGHASH_ALL.
func signDigest(key *btcec.PrivateKey, digest []byte) []byte {
	return append(ecdsa.Sign(key, digest).Serialize(), byte(txscript.SigHashAll))
}

// plaintext has the shape of the reply plaintext (service/reply.go
// replyPlaintext).
func plaintext(kind, answer, eventID, nonceTimestamp, nonce string) string {
	sum := sha256.Sum256([]byte(answer))
	return fmt.Sprintf("koinvote.com | type:%s | SHA256(%s) | %s | %s | %s",
		kind, hex.EncodeToString(sum[:]), eventID, nonceTimestamp, nonce)
}

// derParts splits a strict DER signature (no sighash byte) into R and S.
func derParts(t *testing.T, der []byte) (r, s *big.Int) {
	t.Helper()
	sig, err := ecdsa.ParseDERSignature(der)
	if err != nil {
		t.Fatalf("parse DER: %v", err)
	}
	rs, ss := sig.R(), sig.S()
	rb, sb := rs.Bytes(), ss.Bytes()
	return new(big.Int).SetBytes(rb[:]), new(big.Int).SetBytes(sb[:])
}

// derInt is a minimally encoded ASN.1 integer body.
func derInt(v *big.Int) []byte {
	b := v.Bytes()
	if len(b) == 0 {
		return []byte{0}
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

// derEncode writes R and S as given, with no normalization of S.
func derEncode(r, s []byte) []byte {
	body := append([]byte{0x02, byte(len(r))}, r...)
	body = append(body, 0x02, byte(len(s)))
	body = append(body, s...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

// toSignFor returns a copy of r's unsigned to_sign.
func toSignFor(r *Request) *wire.MsgTx { return r.toSign.Copy() }

// fullOf serializes tx as a full signature.
func fullOf(t testing.TB, tx *wire.MsgTx) string {
	t.Helper()
	full, err := encodeFull(tx)
	if err != nil {
		t.Fatal(err)
	}
	return full
}

// decodeFullT is decodeFull for a string the test made.
func decodeFullT(t *testing.T, full string) *wire.MsgTx {
	t.Helper()
	tx, err := decodeFull(full)
	if err != nil {
		t.Fatalf("decodeFull: %v", err)
	}
	return tx
}

// rawFull is a full signature over arbitrary bytes.
func rawFull(b []byte) string { return FullPrefix + base64.StdEncoding.EncodeToString(b) }

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func mustDecodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	return b
}
