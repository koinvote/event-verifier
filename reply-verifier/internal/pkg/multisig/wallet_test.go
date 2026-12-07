package multisig_test

// Tests for the multisig wallet check: DeriveWallet, BindWallet, LookupHash
// and ErrDescriptorInvalid. They were written before the implementation, from
// koinvote-plans/specs/multisig-wallet-derivation.md (rules 1-10) and the
// plan's 定案總表, section 4.6 and section 5.5. Every expectation comes from the
// spec or from public test vectors, never from an implementation:
//
//   - BIP-32 test vectors 1, 2, 3 and 5
//     (bitcoin/bips@c0644a054fd1 bip-0032.mediawiki, "Test Vectors").
//   - Bitcoin Core's descriptor tests
//     (bitcoin/bitcoin@73e8c18841e3 src/test/descriptor_tests.cpp; the line
//     numbers below are of that revision). The sortedmulti vector of line
//     1018 is also BIP-383's (bitcoin/bips@803c984919da bip-0383.mediawiki,
//     "Test Vectors").
//   - SLIP-132 version bytes (satoshilabs/slips@852aa73d05bc slip-0132.md).
//
// Child keys that no public vector lists come from wtCKDPub, a CKDpub written
// here from the BIP-32 text with plain btcec arithmetic, and pinned to the
// BIP-32 vectors by TestWalletOracleMatchesPublishedVectors. Wallet hashes are
// rebuilt byte by byte from rule 7 (wtWalletHash). The package under test is
// used only through its exported API; BuildScript, AddressFromScript,
// ParseTemplate and SortedKeys, tested elsewhere, appear only as cross-checks
// next to independent computations.
//
// Every top-level identifier here starts with "wt" so that nothing collides
// with the other multisig_test files.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"

	"koinvote/internal/pkg/multisig"
)

// ---------------------------------------------------------------- vectors

// BIP-32 test vector 1 (seed 000102...0f). Names spell the chain; H is a
// hardened step, G is 1000000000.
const (
	bip32V1M        = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
	bip32V1MPrv     = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
	bip32V1M0H      = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
	bip32V1M0H1     = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
	bip32V1M0H1Prv  = "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs"
	bip32V1M0H12H   = "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5"
	bip32V1M0H12H2  = "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"
	bip32V1M0H12H2G = "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
)

// BIP-32 test vector 2 (seed fffcf9...42). M0H is m/0/2147483647H, M0H1H is
// m/0/2147483647H/1/2147483646H.
const (
	bip32V2M      = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"
	bip32V2M0     = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH"
	bip32V2M0H    = "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a"
	bip32V2M0H1   = "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon"
	bip32V2M0H1H  = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"
	bip32V2M0H1H2 = "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt"
)

// BIP-32 test vector 3, m/0H.
const bip32V3M0H = "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y"

// coreXPub3 is the third (master) key of descriptor_tests.cpp:832.
const coreXPub3 = "xpub661MyMwAqRbcGDZQUKLqmWodYLcoBQnQH33yYkkF3jjxeLvY8qr2wWGEWkiKFaaQfJCoi3HeEq3Dc5DptfbCyjD38fNhSqtKc1UHaP4ba3t"

// bip32Vector5 is BIP-32 test vector 5: extended keys that must be recognised
// as invalid. Every one must be refused; the public-version ones are the
// interesting cases, because a parser that only checks the version and the
// checksum accepts them.
var bip32Vector5 = []struct{ name, key string }{
	{"pubkey version / prvkey mismatch", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm"},
	{"prvkey version / pubkey mismatch", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH"},
	{"invalid pubkey prefix 04", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn"},
	{"invalid prvkey prefix 04", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ"},
	{"invalid pubkey prefix 01", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4"},
	{"invalid prvkey prefix 01", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J"},
	{"zero depth with non-zero parent fingerprint (prv)", "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv"},
	{"zero depth with non-zero parent fingerprint (pub)", "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ"},
	{"zero depth with non-zero index (prv)", "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN"},
	{"zero depth with non-zero index (pub)", "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8"},
	{"unknown extended key version (1)", "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4"},
	{"unknown extended key version (2)", "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9"},
	{"private key 0 not in 1..n-1", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx"},
	{"private key n not in 1..n-1", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G"},
	{"invalid pubkey 020000...07", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY"},
	{"invalid checksum", "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL"},
}

// wtVersion is a SLIP-132 version: four bytes and the Base58 prefix they
// produce, which wtReencode checks so that a mistyped byte cannot go unseen.
type wtVersion struct {
	name string
	b    [4]byte
}

var (
	// wtMainPub and wtTestPub are the public versions the spec accepts.
	wtMainPub = []wtVersion{
		{"xpub", [4]byte{0x04, 0x88, 0xb2, 0x1e}},
		{"ypub", [4]byte{0x04, 0x9d, 0x7c, 0xb2}},
		{"zpub", [4]byte{0x04, 0xb2, 0x47, 0x46}},
		{"Ypub", [4]byte{0x02, 0x95, 0xb4, 0x3f}},
		{"Zpub", [4]byte{0x02, 0xaa, 0x7e, 0xd3}},
	}
	wtTestPub = []wtVersion{
		{"tpub", [4]byte{0x04, 0x35, 0x87, 0xcf}},
		{"upub", [4]byte{0x04, 0x4a, 0x52, 0x62}},
		{"vpub", [4]byte{0x04, 0x5f, 0x1c, 0xf6}},
		{"Upub", [4]byte{0x02, 0x42, 0x89, 0xef}},
		{"Vpub", [4]byte{0x02, 0x57, 0x54, 0x83}},
	}
	// wtPrivVersions are the matching private versions; all are refused.
	wtPrivVersions = []wtVersion{
		{"xprv", [4]byte{0x04, 0x88, 0xad, 0xe4}},
		{"yprv", [4]byte{0x04, 0x9d, 0x78, 0x78}},
		{"zprv", [4]byte{0x04, 0xb2, 0x43, 0x0c}},
		{"Yprv", [4]byte{0x02, 0x95, 0xb0, 0x05}},
		{"Zprv", [4]byte{0x02, 0xaa, 0x7a, 0x99}},
		{"tprv", [4]byte{0x04, 0x35, 0x83, 0x94}},
		{"uprv", [4]byte{0x04, 0x4a, 0x4e, 0x28}},
		{"vprv", [4]byte{0x04, 0x5f, 0x18, 0xbc}},
		{"Uprv", [4]byte{0x02, 0x42, 0x85, 0xb5}},
		{"Vprv", [4]byte{0x02, 0x57, 0x50, 0x48}},
	}
	// wtOtherVersions are versions of other coins, not on the list.
	wtOtherVersions = []wtVersion{
		{"Ltub", [4]byte{0x01, 0x9d, 0xa4, 0x62}}, // Litecoin
		{"Mtub", [4]byte{0x01, 0xb2, 0x6e, 0xf6}}, // Litecoin P2WPKH-in-P2SH
		{"ttub", [4]byte{0x04, 0x36, 0xf6, 0xe1}}, // Litecoin testnet
	}
)

var (
	wtMain = &chaincfg.MainNetParams
	wtTest = &chaincfg.TestNet3Params
	wtReg  = &chaincfg.RegressionNetParams
)

var wtTypes = []multisig.ScriptType{multisig.P2WSH, multisig.P2SHP2WSH, multisig.P2SH}

// wtTypeString is rule 7's type string.
var wtTypeString = map[multisig.ScriptType]string{
	multisig.P2WSH:     "wsh",
	multisig.P2SHP2WSH: "sh-wsh",
	multisig.P2SH:      "sh",
}

// ---------------------------------------------------------------- helpers

func wtHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

// wtPayload decodes a Base58Check extended key into its 78-byte payload
// (version 4, depth 1, parent fingerprint 4, child number 4, chain code 32,
// key data 33). It checks only the checksum and the length, not the version.
func wtPayload(s string) ([]byte, bool) {
	raw := base58.Decode(s)
	if len(raw) != 82 {
		return nil, false
	}
	if !bytes.Equal(chainhash.DoubleHashB(raw[:78])[:4], raw[78:]) {
		return nil, false
	}
	return raw[:78], true
}

func wtMustPayload(t testing.TB, s string) []byte {
	t.Helper()
	p, ok := wtPayload(s)
	if !ok {
		t.Fatalf("test key %q is not a well-formed extended key", s)
	}
	return p
}

// wtEncode is Base58Check over a payload of any length.
func wtEncode(payload []byte) string {
	b := append([]byte(nil), payload...)
	return base58.Encode(append(b, chainhash.DoubleHashB(payload)[:4]...))
}

// wtReencode returns the same key under another version.
func wtReencode(t testing.TB, s string, v wtVersion) string {
	t.Helper()
	p := append([]byte(nil), wtMustPayload(t, s)...)
	copy(p[:4], v.b[:])
	out := wtEncode(p)
	if !strings.HasPrefix(out, v.name) {
		t.Fatalf("version bytes %x encode to %q..., not %s", v.b, out[:4], v.name)
	}
	return out
}

// wtOnNet writes a mainnet xpub test key as the plain public version of net:
// xpub on mainnet, tpub on testnet3 and regtest.
func wtOnNet(t testing.TB, xpub string, net *chaincfg.Params) string {
	t.Helper()
	return wtReencode(t, xpub, wtPubVersions(t, net)[0])
}

// wtPubVersions are the public versions rule 1 accepts on net.
func wtPubVersions(t testing.TB, net *chaincfg.Params) []wtVersion {
	t.Helper()
	switch net {
	case wtMain:
		return wtMainPub
	case wtTest, wtReg:
		return wtTestPub
	}
	t.Fatalf("no versions for %s", net.Name)
	return nil
}

func wtPubOf(t testing.TB, s string) []byte {
	t.Helper()
	return append([]byte(nil), wtMustPayload(t, s)[45:78]...)
}

func wtChainCodeOf(t testing.TB, s string) []byte {
	t.Helper()
	return append([]byte(nil), wtMustPayload(t, s)[13:45]...)
}

// wtNodeOf is rule 7's node for an extended key: chain code ‖ public key.
func wtNodeOf(t testing.TB, s string) []byte {
	t.Helper()
	return append(wtChainCodeOf(t, s), wtPubOf(t, s)...)
}

// wtFingerprintOf is the BIP-32 fingerprint of a key: HASH160(pub)[:4].
func wtFingerprintOf(t testing.TB, s string) string {
	t.Helper()
	return hex.EncodeToString(btcutil.Hash160(wtPubOf(t, s))[:4])
}

// wtCKDPub is BIP-32's CKDpub((K, c), i) for a non-hardened i:
// I = HMAC-SHA512(c, serP(K) ‖ ser32(i)); K_i = point(I_L) + K; c_i = I_R.
func wtCKDPub(cc, pub []byte, i uint32) (childCC, childPub []byte, err error) {
	if i >= 1<<31 {
		return nil, nil, errors.New("CKDpub of a hardened index")
	}
	mac := hmac.New(sha512.New, cc)
	mac.Write(pub)
	var ib [4]byte
	binary.BigEndian.PutUint32(ib[:], i)
	mac.Write(ib[:])
	I := mac.Sum(nil)
	var il btcec.ModNScalar
	if il.SetByteSlice(I[:32]) {
		return nil, nil, errors.New("I_L >= n")
	}
	K, err := btcec.ParsePubKey(pub)
	if err != nil {
		return nil, nil, err
	}
	var kj, ilG, sum btcec.JacobianPoint
	K.AsJacobian(&kj)
	btcec.ScalarBaseMultNonConst(&il, &ilG)
	btcec.AddNonConst(&ilG, &kj, &sum)
	if sum.Z.IsZero() || (sum.X.IsZero() && sum.Y.IsZero()) {
		return nil, nil, errors.New("child is the point at infinity")
	}
	sum.ToAffine()
	return append([]byte(nil), I[32:]...), btcec.NewPublicKey(&sum.X, &sum.Y).SerializeCompressed(), nil
}

// wtTryDerive walks path from an extended key with wtCKDPub. It returns the
// node one level above the final key (rule 7), the final key and its chain
// code.
func wtTryDerive(xpub string, path []uint32) (node, child, childCC []byte, ok bool) {
	p, good := wtPayload(xpub)
	if !good || len(path) == 0 {
		return nil, nil, nil, false
	}
	cc := append([]byte(nil), p[13:45]...)
	pub := append([]byte(nil), p[45:78]...)
	if _, err := btcec.ParsePubKey(pub); err != nil || (pub[0] != 2 && pub[0] != 3) {
		return nil, nil, nil, false
	}
	for _, s := range path {
		node = append(append([]byte(nil), cc...), pub...)
		var err error
		cc, pub, err = wtCKDPub(cc, pub, s)
		if err != nil {
			return nil, nil, nil, false
		}
	}
	return node, pub, cc, true
}

func wtDerive(t testing.TB, xpub string, path []uint32) (node, child []byte) {
	t.Helper()
	node, child, _, ok := wtTryDerive(xpub, path)
	if !ok {
		t.Fatalf("cannot derive %v from test key %.16s...", path, xpub)
	}
	return node, child
}

// wtTemplate writes OP_m <keys> OP_n OP_CHECKMULTISIG byte by byte.
func wtTemplate(m int, keys [][]byte) []byte {
	s := []byte{0x50 + byte(m)}
	for _, k := range keys {
		s = append(s, 0x21)
		s = append(s, k...)
	}
	return append(s, 0x50+byte(len(keys)), 0xae)
}

// wtExpectedAddress computes the address of a script without the package:
// P2WSH = witness v0 of SHA-256(script); P2SH-P2WSH = P2SH of
// OP_0 <SHA-256(script)>; P2SH = P2SH of the script.
func wtExpectedAddress(t testing.TB, typ multisig.ScriptType, script []byte, net *chaincfg.Params) string {
	t.Helper()
	h := sha256.Sum256(script)
	var a btcutil.Address
	var err error
	switch typ {
	case multisig.P2WSH:
		a, err = btcutil.NewAddressWitnessScriptHash(h[:], net)
	case multisig.P2SHP2WSH:
		a, err = btcutil.NewAddressScriptHash(append([]byte{0x00, 0x20}, h[:]...), net)
	case multisig.P2SH:
		a, err = btcutil.NewAddressScriptHash(script, net)
	default:
		t.Fatalf("no address for %q", typ)
	}
	if err != nil {
		t.Fatalf("address: %v", err)
	}
	return a.EncodeAddress()
}

// wtCrossCheckedAddress is wtExpectedAddress, also required to equal
// AddressFromScript(BuildScript(m, keys)) so that the two existing functions
// and the independent computation agree before anything is compared with
// DeriveWallet.
func wtCrossCheckedAddress(t testing.TB, typ multisig.ScriptType, m int, keys [][]byte, net *chaincfg.Params) string {
	t.Helper()
	script := wtTemplate(m, keys)
	built, err := multisig.BuildScript(m, keys)
	if err != nil {
		t.Fatalf("BuildScript: %v", err)
	}
	if !bytes.Equal(built, script) {
		t.Fatalf("BuildScript = %x, template = %x", built, script)
	}
	want := wtExpectedAddress(t, typ, script, net)
	a, err := multisig.AddressFromScript(typ, built, net)
	if err != nil {
		t.Fatalf("AddressFromScript: %v", err)
	}
	if a.EncodeAddress() != want {
		t.Fatalf("AddressFromScript = %s, independent = %s", a.EncodeAddress(), want)
	}
	return want
}

// wtWalletHash is rule 7:
//
//	SHA-256("koinvote/multisig-lookup/v1" ‖ 0x00 ‖ type ‖ 0x00 ‖ byte(M) ‖ 0x00 ‖ node_1 ‖ … ‖ node_n)
func wtWalletHash(t testing.TB, typ multisig.ScriptType, m int, nodes [][]byte) [32]byte {
	t.Helper()
	var b []byte
	b = append(b, "koinvote/multisig-lookup/v1"...)
	b = append(b, 0x00)
	b = append(b, wtTypeString[typ]...)
	b = append(b, 0x00)
	b = append(b, byte(m))
	b = append(b, 0x00)
	for _, n := range nodes {
		if len(n) != 65 {
			t.Fatalf("node is %d bytes, want 65", len(n))
		}
		b = append(b, n...)
	}
	return sha256.Sum256(b)
}

// wtFullPath is the FullPath rule for origin paths already written with ':
// OriginPath + "/" + ChildPath, or ChildPath alone when OriginPath is empty.
func wtFullPath(origin string, child []uint32) string {
	parts := make([]string, len(child))
	for i, s := range child {
		parts[i] = strconv.FormatUint(uint64(s), 10)
	}
	c := strings.Join(parts, "/")
	if origin == "" {
		return c
	}
	return strings.ReplaceAll(origin, "h", "'") + "/" + c
}

// wtExpected is everything DeriveWallet must return, computed without it.
type wtExpected struct {
	script  []byte
	address string
	keys    []multisig.DerivedKey
	hash    [32]byte
}

func wtExpect(t testing.TB, w multisig.Wallet, net *chaincfg.Params) wtExpected {
	t.Helper()
	type item struct {
		child, node []byte
		idx         int
	}
	items := make([]item, len(w.Keys))
	for i, k := range w.Keys {
		node, child := wtDerive(t, k.XPub, k.ChildPath)
		items[i] = item{child, node, i}
	}
	if w.Sorted {
		sort.SliceStable(items, func(a, b int) bool { return bytes.Compare(items[a].child, items[b].child) < 0 })
	}
	var e wtExpected
	pubs := make([][]byte, len(items))
	nodes := make([][]byte, len(items))
	for i, it := range items {
		k := w.Keys[it.idx]
		pubs[i] = it.child
		nodes[i] = it.node
		e.keys = append(e.keys, multisig.DerivedKey{
			PubKey:      it.child,
			Fingerprint: k.Fingerprint,
			FullPath:    wtFullPath(k.OriginPath, k.ChildPath),
			InputIndex:  it.idx,
		})
	}
	e.script = wtTemplate(w.M, pubs)
	e.address = wtCrossCheckedAddress(t, w.ScriptType, w.M, pubs, net)
	e.hash = wtWalletHash(t, w.ScriptType, w.M, nodes)
	return e
}

// wtCheck compares a DerivedWallet with the independent expectation, field
// by field, and checks the script against ParseTemplate.
func wtCheck(t testing.TB, ctx string, got *multisig.DerivedWallet, want wtExpected, m int) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: nil DerivedWallet", ctx)
	}
	if !bytes.Equal(got.Script, want.script) {
		t.Errorf("%s: Script = %x, want %x", ctx, got.Script, want.script)
	}
	if got.Address != want.address {
		t.Errorf("%s: Address = %q, want %q", ctx, got.Address, want.address)
	}
	if got.WalletHash != want.hash {
		t.Errorf("%s: WalletHash = %x, want %x", ctx, got.WalletHash, want.hash)
	}
	if len(got.Keys) != len(want.keys) {
		t.Fatalf("%s: %d keys, want %d", ctx, len(got.Keys), len(want.keys))
	}
	for i := range want.keys {
		g, w := got.Keys[i], want.keys[i]
		if len(g.PubKey) != 33 || !bytes.Equal(g.PubKey, w.PubKey) {
			t.Errorf("%s: Keys[%d].PubKey = %x, want %x", ctx, i, g.PubKey, w.PubKey)
		}
		if g.Fingerprint != w.Fingerprint {
			t.Errorf("%s: Keys[%d].Fingerprint = %q, want %q", ctx, i, g.Fingerprint, w.Fingerprint)
		}
		if g.FullPath != w.FullPath {
			t.Errorf("%s: Keys[%d].FullPath = %q, want %q", ctx, i, g.FullPath, w.FullPath)
		}
		if g.InputIndex != w.InputIndex {
			t.Errorf("%s: Keys[%d].InputIndex = %d, want %d", ctx, i, g.InputIndex, w.InputIndex)
		}
	}
	tpl, err := multisig.ParseTemplate(got.Script)
	if err != nil {
		t.Fatalf("%s: Script does not pass ParseTemplate: %v", ctx, err)
	}
	if tpl.M != m {
		t.Errorf("%s: template M = %d, want %d", ctx, tpl.M, m)
	}
	for i, k := range tpl.Keys {
		if i < len(got.Keys) && !bytes.Equal(k, got.Keys[i].PubKey) {
			t.Errorf("%s: Keys[%d] is not the script's key %d (Keys must be in script order)", ctx, i, i)
		}
	}
}

func wtMustDerive(t testing.TB, ctx string, w multisig.Wallet, net *chaincfg.Params) *multisig.DerivedWallet {
	t.Helper()
	dw, err := multisig.DeriveWallet(w, net)
	if err != nil {
		t.Fatalf("%s: DeriveWallet: %v", ctx, err)
	}
	if dw == nil {
		t.Fatalf("%s: DeriveWallet returned nil and no error", ctx)
	}
	return dw
}

// wtDeriveAndCheck runs DeriveWallet and checks it against wtExpect.
func wtDeriveAndCheck(t testing.TB, ctx string, w multisig.Wallet, net *chaincfg.Params) *multisig.DerivedWallet {
	t.Helper()
	want := wtExpect(t, w, net)
	dw := wtMustDerive(t, ctx, w, net)
	wtCheck(t, ctx, dw, want, w.M)
	return dw
}

// wtCopy is a deep copy of a wallet.
func wtCopy(w multisig.Wallet) multisig.Wallet {
	c := w
	if w.Keys != nil {
		c.Keys = make([]multisig.WalletKey, len(w.Keys))
		for i, k := range w.Keys {
			c.Keys[i] = k
			if k.ChildPath != nil {
				c.Keys[i].ChildPath = append([]uint32{}, k.ChildPath...)
			}
		}
	}
	return c
}

func wtKey(xpub, fp, origin string, path ...uint32) multisig.WalletKey {
	return multisig.WalletKey{XPub: xpub, Fingerprint: fp, OriginPath: origin, ChildPath: path}
}

// wtBase is a 2-of-3 sortedmulti P2WSH wallet whose fingerprints, origin
// numbers and child steps are easy to spot in error text (wtBaseMarkers).
func wtBase(t testing.TB, net *chaincfg.Params) multisig.Wallet {
	t.Helper()
	return multisig.Wallet{
		ScriptType: multisig.P2WSH,
		M:          2,
		Sorted:     true,
		Keys: []multisig.WalletKey{
			wtKey(wtOnNet(t, bip32V1M0H12H2, net), "d34db33f", "m/48'/0'/7731'/2'", 1, 48213),
			wtKey(wtOnNet(t, bip32V2M0H1H, net), "c0ffee42", "m/48h/0h/8842h/2h", 0, 59377),
			wtKey(wtOnNet(t, bip32V3M0H, net), "5eed1e55", "m/48'/0'/9953'/2'", 1, 61129),
		},
	}
}

var wtBaseMarkers = []string{"7731", "8842", "9953", "48213", "59377", "61129", "d34db33f", "c0ffee42", "5eed1e55"}

// wtWithKey returns wtBase on net with key i changed.
func wtWithKey(t testing.TB, net *chaincfg.Params, i int, mod func(k *multisig.WalletKey)) multisig.Wallet {
	t.Helper()
	w := wtBase(t, net)
	mod(&w.Keys[i])
	return w
}

// wtAtDepth re-serialises a real extended key with another depth byte: same
// version, parent fingerprint, child number, chain code and key (a point on
// the curve), new checksum. CKDpub reads only the chain code and the key, so
// its children are those of the original key; only rule 2's depth limit can
// tell the two apart. The source key must have a non-zero parent fingerprint,
// as BIP-32 expects of any key above depth 0.
func wtAtDepth(t testing.TB, s string, depth byte) string {
	t.Helper()
	if depth == 0 {
		t.Fatal("wtAtDepth: use a real master key for depth 0")
	}
	p := append([]byte(nil), wtMustPayload(t, s)...)
	if bytes.Equal(p[5:9], []byte{0, 0, 0, 0}) {
		t.Fatal("wtAtDepth: source key has no parent fingerprint")
	}
	p[4] = depth
	out := wtEncode(p)
	q := wtMustPayload(t, out)
	if q[4] != depth || !bytes.Equal(q[13:78], p[13:78]) {
		t.Fatal("wtAtDepth: re-serialisation changed more than the depth")
	}
	if _, err := btcec.ParsePubKey(q[45:78]); err != nil {
		t.Fatalf("wtAtDepth: key data is not a curve point: %v", err)
	}
	return out
}

// wtSteps is a non-hardened child path of n steps ending in 59377.
func wtSteps(n int) []uint32 {
	p := make([]uint32, n)
	for i := range p {
		p[i] = uint32(i)
	}
	p[n-1] = 59377
	return p
}

// wtManyKeys is an n-key wallet: one xpub, child paths 7/i.
func wtManyKeys(t testing.TB, n, m int, net *chaincfg.Params) multisig.Wallet {
	t.Helper()
	w := multisig.Wallet{ScriptType: multisig.P2WSH, M: m, Sorted: true}
	for i := 0; i < n; i++ {
		w.Keys = append(w.Keys, wtKey(wtOnNet(t, bip32V2M0H1H, net), "c0ffee42", "m/48'/0'/8842'/2'", 7, uint32(i)))
	}
	return w
}

// ---------------------------------------------------------------- leak check

type wtNeedle struct {
	label, value string
	fold         bool
}

// wtLeak collects values rule 9 keeps out of error text: xpubs (and private
// keys), addresses, scripts and their keys, fingerprints and paths.
type wtLeak struct{ needles []wtNeedle }

func (l *wtLeak) add(label, v string, fold bool) {
	if len(v) < 4 {
		return
	}
	l.needles = append(l.needles, wtNeedle{label, v, fold})
}

// addWindows adds every n-character run of v, so that a truncated copy
// (say the first 20 characters of an xpub) is caught too.
func (l *wtLeak) addWindows(label, v string, n int, fold bool) {
	if len(v) <= n {
		l.add(label, v, fold)
		return
	}
	for i := 0; i+n <= len(v); i++ {
		l.add(label, v[i:i+n], fold)
	}
}

func (l *wtLeak) addHex(label string, b []byte) {
	l.addWindows(label, hex.EncodeToString(b), 16, true)
}

func (l *wtLeak) addWallet(w multisig.Wallet) {
	for i, k := range w.Keys {
		l.addWindows(fmt.Sprintf("key %d extended key", i), k.XPub, 12, false)
		l.add(fmt.Sprintf("key %d fingerprint", i), k.Fingerprint, true)
		l.add(fmt.Sprintf("key %d origin path", i), k.OriginPath, false)
		if node, child, _, ok := wtTryDerive(k.XPub, k.ChildPath); ok {
			l.addHex(fmt.Sprintf("key %d child key", i), child)
			l.addHex(fmt.Sprintf("key %d parent node", i), node)
		}
	}
	for _, m := range wtBaseMarkers {
		l.add("marker", m, true)
	}
}

func (l *wtLeak) addScriptAndAddresses(t testing.TB, script []byte, net *chaincfg.Params) {
	t.Helper()
	l.addHex("script", script)
	for _, typ := range wtTypes {
		l.addWindows("address as "+string(typ), wtExpectedAddress(t, typ, script, net), 12, false)
	}
}

func (l *wtLeak) check(t testing.TB, ctx string, err error) {
	t.Helper()
	if err == nil {
		return
	}
	s := err.Error()
	low := strings.ToLower(s)
	for _, n := range l.needles {
		hay, v := s, n.value
		if n.fold {
			hay, v = low, strings.ToLower(v)
		}
		if strings.Contains(hay, v) {
			t.Errorf("%s: error text leaks the %s (%q): %q", ctx, n.label, n.value, s)
			return
		}
	}
}

// ---------------------------------------------------------------- the oracle

// wtPublished lists child keys that public vectors give for a parent xpub and
// a non-hardened path.
type wtPublished struct {
	src    string
	parent string
	path   []uint32
	child  string // hex, or the child xpub when isXPub is set
	isXPub bool
}

func wtPublishedChildren() []wtPublished {
	return []wtPublished{
		{src: "BIP-32 vector 1: m/0H -> m/0H/1", parent: bip32V1M0H, path: []uint32{1}, child: bip32V1M0H1, isXPub: true},
		{src: "BIP-32 vector 1: m/0H/1/2H -> m/0H/1/2H/2", parent: bip32V1M0H12H, path: []uint32{2}, child: bip32V1M0H12H2, isXPub: true},
		{src: "BIP-32 vector 1: m/0H/1/2H/2 -> .../1000000000", parent: bip32V1M0H12H2, path: []uint32{1000000000}, child: bip32V1M0H12H2G, isXPub: true},
		{src: "BIP-32 vector 1: m/0H/1/2H -> .../2/1000000000 (two steps)", parent: bip32V1M0H12H, path: []uint32{2, 1000000000}, child: bip32V1M0H12H2G, isXPub: true},
		{src: "BIP-32 vector 2: m -> m/0", parent: bip32V2M, path: []uint32{0}, child: bip32V2M0, isXPub: true},
		{src: "BIP-32 vector 2: m/0/2147483647H -> .../1", parent: bip32V2M0H, path: []uint32{1}, child: bip32V2M0H1, isXPub: true},
		{src: "BIP-32 vector 2: m/0/2147483647H/1/2147483646H -> .../2", parent: bip32V2M0H1H, path: []uint32{2}, child: bip32V2M0H1H2, isXPub: true},
		// descriptor_tests.cpp:662 combo(xpub6FHa.../*): P2PK scripts "21<key>ac" at 0 and 1.
		{src: "Core descriptor_tests.cpp:662 combo(xpub6FHa.../*) index 0", parent: bip32V1M0H12H2, path: []uint32{0}, child: "02df12b7035bdac8e3bab862a3a83d06ea6b17b6753d52edecba9be46f5d09e076"},
		{src: "Core descriptor_tests.cpp:662 combo(xpub6FHa.../*) index 1", parent: bip32V1M0H12H2, path: []uint32{1}, child: "032869a233c9adff9a994e4966e5b821fd5bac066da6c3112488dc52383b4a98ec"},
		// descriptor_tests.cpp:667 multi(1,xpub6FHa.../*,03a34b...): first key of the script at 2.
		{src: "Core descriptor_tests.cpp:667 multi(1,xpub6FHa.../*,...) index 2", parent: bip32V1M0H12H2, path: []uint32{2}, child: "035d30b6c66dc1e036c45369da8287518cf7e0d6ed1e2b905171c605708f14ca03"},
	}
}

func (p wtPublished) childKey(t testing.TB) []byte {
	t.Helper()
	if p.isXPub {
		return wtPubOf(t, p.child)
	}
	return wtHex(t, p.child)
}

// TestWalletOracleMatchesPublishedVectors pins the test's own CKDpub to the
// public vectors, child key and (where published) chain code, so that every
// expectation computed with it below rests on BIP-32 itself.
func TestWalletOracleMatchesPublishedVectors(t *testing.T) {
	for _, p := range wtPublishedChildren() {
		node, child, cc, ok := wtTryDerive(p.parent, p.path)
		if !ok {
			t.Fatalf("%s: oracle failed", p.src)
		}
		if !bytes.Equal(child, p.childKey(t)) {
			t.Errorf("%s: oracle child %x, published %x", p.src, child, p.childKey(t))
		}
		if p.isXPub && !bytes.Equal(cc, wtChainCodeOf(t, p.child)) {
			t.Errorf("%s: oracle chain code %x, published %x", p.src, cc, wtChainCodeOf(t, p.child))
		}
		if len(p.path) == 1 && !bytes.Equal(node, wtNodeOf(t, p.parent)) {
			t.Errorf("%s: with a one-step path the node must be the xpub itself", p.src)
		}
	}
	// The two-step path's node is the published m/0H/1/2H/2.
	node, _ := wtDerive(t, bip32V1M0H12H, []uint32{2, 1000000000})
	if !bytes.Equal(node, wtNodeOf(t, bip32V1M0H12H2)) {
		t.Errorf("node of m/0H/1/2H + [2, 1000000000] is not the published m/0H/1/2H/2")
	}
	// And the version table encodes to the SLIP-132 prefixes.
	for _, set := range [][]wtVersion{wtMainPub, wtTestPub, wtOtherVersions} {
		for _, v := range set {
			wtReencode(t, bip32V2M0, v)
		}
	}
	for _, v := range wtPrivVersions {
		wtReencode(t, bip32V1MPrv, v)
	}
}

// ---------------------------------------------------------------- derivation

// TestDeriveWalletPublishedChildKeys: rule 3, CKDpub along ChildPath, checked
// against the published child keys in a 1-of-1 wallet of every type, on
// mainnet (xpub) and testnet (the same key as tpub).
func TestDeriveWalletPublishedChildKeys(t *testing.T) {
	for _, p := range wtPublishedChildren() {
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			for _, typ := range wtTypes {
				ctx := fmt.Sprintf("%s, %s, %s", p.src, typ, net.Name)
				w := multisig.Wallet{
					ScriptType: typ, M: 1, Sorted: true,
					Keys: []multisig.WalletKey{wtKey(wtOnNet(t, p.parent, net), "3442193e", "m/0'", p.path...)},
				}
				dw := wtMustDerive(t, ctx, w, net)
				want := p.childKey(t)
				if len(dw.Keys) != 1 || !bytes.Equal(dw.Keys[0].PubKey, want) {
					t.Errorf("%s: keys %+v, published child %x", ctx, dw.Keys, want)
					continue
				}
				if !bytes.Equal(dw.Script, wtTemplate(1, [][]byte{want})) {
					t.Errorf("%s: Script = %x", ctx, dw.Script)
				}
				if a := wtCrossCheckedAddress(t, typ, 1, [][]byte{want}, net); dw.Address != a {
					t.Errorf("%s: Address = %s, want %s", ctx, dw.Address, a)
				}
			}
		}
	}
}

// wtKeyPath is one key of a Core descriptor: xpub and non-hardened path.
type wtKeyPath struct {
	xpub string
	path []uint32
}

func wtWalletOf(typ multisig.ScriptType, m int, sorted bool, kps []wtKeyPath) multisig.Wallet {
	w := multisig.Wallet{ScriptType: typ, M: m, Sorted: sorted}
	for i, kp := range kps {
		w.Keys = append(w.Keys, wtKey(kp.xpub, fmt.Sprintf("%08x", 0xa0a0a0a0+i), "", kp.path...))
	}
	return w
}

func wtOnNetAll(t testing.TB, w multisig.Wallet, net *chaincfg.Params) multisig.Wallet {
	t.Helper()
	c := wtCopy(w)
	for i := range c.Keys {
		c.Keys[i].XPub = wtOnNet(t, c.Keys[i].XPub, net)
	}
	return c
}

// wtCoreSortedMulti is descriptor_tests.cpp:1018 (also BIP-383):
// sortedmulti(2,xpub6ERApfZw.../*,xpub68NZiKmJ.../0/0/*), scripts at 0, 1, 2.
// xpub6ERApfZw... is BIP-32 vector 2 m/0/2147483647H/1/2147483646H and
// xpub68NZiKmJ... is vector 3 m/0H.
func wtCoreSortedMulti() []struct {
	keys   []wtKeyPath
	script string
} {
	scripts := []string{
		"5221025d5fc65ebb8d44a5274b53bac21ff8307fec2334a32df05553459f8b1f7fe1b62102fbd47cc8034098f0e6a94c6aeee8528abf0a2153a5d8e46d325b7284c046784652ae",
		"52210264fd4d1f5dea8ded94c61e9641309349b62f27fbffe807291f664e286bfbe6472103f4ece6dfccfa37b211eb3d0af4d0c61dba9ef698622dc17eecdf764beeb005a652ae",
		"5221022ccabda84c30bad578b13c89eb3b9544ce149787e5b538175b1d1ba259cbb83321024d902e1a2fc7a8755ab5b694c575fce742c48d9ff192e63df5193e4c7afe1f9c52ae",
	}
	var out []struct {
		keys   []wtKeyPath
		script string
	}
	for i, s := range scripts {
		out = append(out, struct {
			keys   []wtKeyPath
			script string
		}{[]wtKeyPath{{bip32V2M0H1H, []uint32{uint32(i)}}, {bip32V3M0H, []uint32{0, 0, uint32(i)}}}, s})
	}
	return out
}

// TestDeriveWalletCoreSortedMultiVector: Script, Address and key order for
// the Core/BIP-383 sortedmulti vector, every type, mainnet and testnet. The
// keys are also given in the other order (Sorted still puts them in BIP-67
// order) and as multi in sorted order, which must give the same script.
func TestDeriveWalletCoreSortedMultiVector(t *testing.T) {
	for i, v := range wtCoreSortedMulti() {
		want := wtHex(t, v.script)
		tpl, err := multisig.ParseTemplate(want)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		reversed := []wtKeyPath{v.keys[1], v.keys[0]}
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			for _, typ := range wtTypes {
				addr := wtCrossCheckedAddress(t, typ, 2, tpl.Keys, net)
				for _, c := range []struct {
					name   string
					sorted bool
					keys   []wtKeyPath
				}{
					{"sortedmulti as written", true, v.keys},
					{"sortedmulti, keys reversed", true, reversed},
				} {
					ctx := fmt.Sprintf("core:1018 #%d %s %s %s", i, c.name, typ, net.Name)
					w := wtOnNetAll(t, wtWalletOf(typ, 2, c.sorted, c.keys), net)
					dw := wtMustDerive(t, ctx, w, net)
					if !bytes.Equal(dw.Script, want) {
						t.Errorf("%s: Script = %x, Core %x", ctx, dw.Script, want)
					}
					if dw.Address != addr {
						t.Errorf("%s: Address = %s, want %s", ctx, dw.Address, addr)
					}
					wtCheck(t, ctx, dw, wtExpect(t, w, net), 2)
				}
				// multi with the keys already in BIP-67 order: same script.
				order := v.keys
				if !bytes.Equal(wtPubOfPath(t, v.keys[0]), tpl.Keys[0]) {
					order = reversed
				}
				ctx := fmt.Sprintf("core:1018 #%d multi in sorted order %s %s", i, typ, net.Name)
				dw := wtMustDerive(t, ctx, wtOnNetAll(t, wtWalletOf(typ, 2, false, order), net), net)
				if !bytes.Equal(dw.Script, want) || dw.Address != addr {
					t.Errorf("%s: Script %x Address %s, want %x %s", ctx, dw.Script, dw.Address, want, addr)
				}
			}
		}
	}
}

func wtPubOfPath(t testing.TB, kp wtKeyPath) []byte {
	t.Helper()
	_, child := wtDerive(t, kp.xpub, kp.path)
	return child
}

// TestDeriveWalletCoreMultiVector: descriptor_tests.cpp:776 (CheckMultipath)
// multi(2,xpub6ERApfZw.../<1;2>/*,xpub68NZiKmJ.../<3;4>/0/*), whose expanded
// scripts are on lines 792 and 793. multi keeps the order given, which here
// is not BIP-67 order.
func TestDeriveWalletCoreMultiVector(t *testing.T) {
	rows := []struct {
		a, b    uint32
		scripts []string
	}{
		{1, 3, []string{ // line 792
			"522103095e95d8c50ae3f3fea93fa8e983f710489f60ff681a658c06eba64622c824b121020443e9e729b42628913f1a69b46b7d43ff87c46e86140e12ee420d7e2e8caf8c52ae",
			"5221027512d6bd74e24eeb1ad752d5be800adc5886ded11c5293a9a701db83658b526a2102371e912dea5fefa56158908fe4c9f66bc925a8939b10f3821e8f8be797b9ca8252ae",
			"522102cc9fd211dc0a1c8bb7a106ff831be0e253bc992f21d08fb8a6fd43fae51b9b892103e43eddc68afc9746c9d09ce0bf8067b4f2416287abbc422ed1ac300673b1104952ae",
		}},
		{2, 4, []string{ // line 793
			"5221031c0517fff3d483f06ca769bd2326bf30aca1c4de278e676e6ef760c3301244c6210316e171ff4f82dc62ad3f0d84c97865034fc5041eaa508b48c1d7af77f301c8bd52ae",
			"52210240f010ccff4202ade2ef87756f6b9af57bbf5ebcb0393b949e6e5d45d30bff36210229057a7e03510b8cb66727fab3f47a52a02ea94eae03e7c2e81b72a26781bfde52ae",
			"5221034052522058a07b647bd08fa1a9eaedae0222eac76ddd122ff8096ec969398de721038cb8180dd4c956848bcf191e45aaf297146207559fb8737881156aadaf13704152ae",
		}},
	}
	sawUnsorted := false
	for _, r := range rows {
		for i, s := range r.scripts {
			want := wtHex(t, s)
			tpl, err := multisig.ParseTemplate(want)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Compare(tpl.Keys[0], tpl.Keys[1]) > 0 {
				sawUnsorted = true
			}
			keys := []wtKeyPath{{bip32V2M0H1H, []uint32{r.a, uint32(i)}}, {bip32V3M0H, []uint32{r.b, 0, uint32(i)}}}
			for _, net := range []*chaincfg.Params{wtMain, wtTest} {
				for _, typ := range wtTypes {
					ctx := fmt.Sprintf("core:776 /%d,/%d index %d %s %s", r.a, r.b, i, typ, net.Name)
					w := wtOnNetAll(t, wtWalletOf(typ, 2, false, keys), net)
					dw := wtMustDerive(t, ctx, w, net)
					if !bytes.Equal(dw.Script, want) {
						t.Errorf("%s: Script = %x, Core %x", ctx, dw.Script, want)
					}
					if a := wtCrossCheckedAddress(t, typ, 2, tpl.Keys, net); dw.Address != a {
						t.Errorf("%s: Address = %s, want %s", ctx, dw.Address, a)
					}
					wtCheck(t, ctx, dw, wtExpect(t, w, net), 2)
				}
			}
		}
	}
	if !sawUnsorted {
		t.Fatal("no vector has its keys out of BIP-67 order; the fixed-order case is not exercised")
	}
}

// TestDeriveWalletCoreP2SHVector: descriptor_tests.cpp:831 (CheckMultipath)
// sh(multi(2,xpub6ERApfZw.../<1;2;3>/0/*,xpub68NZiKmJ.../0/*,
// xpub661MyMwAqRbcGDZQ.../0/0/<3;4;5>/*)) with the P2SH output scripts of
// lines 850-852: the whole of DeriveWallet, address included, against Core.
func TestDeriveWalletCoreP2SHVector(t *testing.T) {
	spks := [][]string{
		{"a914689cdf7de5836ec04fb971d128cc84858f73e11487", "a9142ea7dbaf0a77ee19f080cdacb3e13560e3cd9cf587", "a9143da854021f58f5e2d3ff6bb4fcd0ced877deb34987"}, // line 850
		{"a9143dd613d162e89b83369bbf08e5f1977cfdc9b02787", "a91449eef5d3df5c465b20a630c66058fe689082d8e187", "a91492be56babf54ea2109c577f799ba6d73948e8c3287"}, // line 851
		{"a9140093ca92097bdf557fbb0570bb77e1efd2e7529c87", "a914e4d0419d3d2ce8f921a800796811ff5462bb151887", "a914997bf69841ac444190dc02f5e6031dd6f8feab4587"}, // line 852
	}
	for r, row := range spks {
		p, q := uint32(r+1), uint32(r+3)
		for i, spkHex := range row {
			spk := wtHex(t, spkHex)
			if len(spk) != 23 || spk[0] != 0xa9 || spk[1] != 0x14 || spk[22] != 0x87 {
				t.Fatalf("not a P2SH output script: %s", spkHex)
			}
			a, err := btcutil.NewAddressScriptHashFromHash(spk[2:22], wtMain)
			if err != nil {
				t.Fatal(err)
			}
			keys := []wtKeyPath{
				{bip32V2M0H1H, []uint32{p, 0, uint32(i)}},
				{bip32V3M0H, []uint32{0, uint32(i)}},
				{coreXPub3, []uint32{0, 0, q, uint32(i)}},
			}
			ctx := fmt.Sprintf("core:831 row %d index %d", r, i)
			w := wtWalletOf(multisig.P2SH, 2, false, keys)
			dw := wtMustDerive(t, ctx, w, wtMain)
			if dw.Address != a.EncodeAddress() {
				t.Errorf("%s: Address = %s, Core %s", ctx, dw.Address, a.EncodeAddress())
			}
			if !bytes.Equal(btcutil.Hash160(dw.Script), spk[2:22]) {
				t.Errorf("%s: HASH160(Script) does not match Core", ctx)
			}
			wtCheck(t, ctx, dw, wtExpect(t, w, wtMain), 2)
		}
	}
}

// TestDeriveWalletAddressesAllTypesAndNetworks: rule 6. The address is
// AddressFromScript(ScriptType, Script, net) in its standard form, for every
// type on mainnet, testnet3 and regtest (tpub, the test-network version).
func TestDeriveWalletAddressesAllTypesAndNetworks(t *testing.T) {
	prefixes := map[*chaincfg.Params]map[multisig.ScriptType]string{
		wtMain: {multisig.P2WSH: "bc1q", multisig.P2SHP2WSH: "3", multisig.P2SH: "3"},
		wtTest: {multisig.P2WSH: "tb1q", multisig.P2SHP2WSH: "2", multisig.P2SH: "2"},
		wtReg:  {multisig.P2WSH: "bcrt1q", multisig.P2SHP2WSH: "2", multisig.P2SH: "2"},
	}
	for _, net := range []*chaincfg.Params{wtMain, wtTest, wtReg} {
		for _, typ := range wtTypes {
			for _, sorted := range []bool{true, false} {
				w := wtBase(t, net)
				w.ScriptType = typ
				w.Sorted = sorted
				ctx := fmt.Sprintf("%s %s sorted=%v", typ, net.Name, sorted)
				dw := wtDeriveAndCheck(t, ctx, w, net)
				if !strings.HasPrefix(dw.Address, prefixes[net][typ]) {
					t.Errorf("%s: Address %s does not start with %s", ctx, dw.Address, prefixes[net][typ])
				}
				a, err := multisig.AddressFromScript(typ, dw.Script, net)
				if err != nil || a.EncodeAddress() != dw.Address {
					t.Errorf("%s: Address %s is not AddressFromScript(Script) = %v, %v", ctx, dw.Address, a, err)
				}
			}
		}
	}
}

// TestDeriveWalletKeyOrder: rule 5 and the output contract. Sorted puts the
// child keys in BIP-67 order, not sorted keeps the input order; Keys follow
// the script; InputIndex points back at Wallet.Keys; Fingerprint is copied
// from that input key.
func TestDeriveWalletKeyOrder(t *testing.T) {
	inputs := []multisig.WalletKey{
		wtKey(bip32V1M0H12H2, "11111111", "m/48'/0'/1'/2'", 0, 3),
		wtKey(bip32V2M0H1H, "22222222", "m/48'/0'/2'/2'", 0, 3),
		wtKey(bip32V3M0H, "33333333", "m/48'/0'/3'/2'", 0, 3),
		wtKey(bip32V2M, "44444444", "", 0, 3),
	}
	var children [][]byte
	for _, k := range inputs {
		_, c := wtDerive(t, k.XPub, k.ChildPath)
		children = append(children, c)
	}
	sortedChildren := multisig.SortedKeys(children)
	if reflect.DeepEqual(sortedChildren, children) {
		t.Fatal("test keys happen to be in BIP-67 order; pick others")
	}
	for _, typ := range wtTypes {
		// Fixed order: script order is input order.
		w := multisig.Wallet{ScriptType: typ, M: 3, Sorted: false, Keys: inputs}
		dw := wtDeriveAndCheck(t, string(typ)+" multi", w, wtMain)
		if !bytes.Equal(dw.Script, wtTemplate(3, children)) {
			t.Errorf("%s multi: Script is not the keys in input order", typ)
		}
		for i, k := range dw.Keys {
			if k.InputIndex != i || k.Fingerprint != inputs[i].Fingerprint {
				t.Errorf("%s multi: Keys[%d] = input %d fp %q", typ, i, k.InputIndex, k.Fingerprint)
			}
		}
		// Sorted: script order is BIP-67 order and differs from input order.
		w.Sorted = true
		ds := wtDeriveAndCheck(t, string(typ)+" sortedmulti", w, wtMain)
		if !bytes.Equal(ds.Script, wtTemplate(3, sortedChildren)) {
			t.Errorf("%s sortedmulti: Script is not the keys in BIP-67 order", typ)
		}
		if bytes.Equal(ds.Script, dw.Script) || ds.Address == dw.Address {
			t.Errorf("%s: sortedmulti and multi in a non-sorted order gave the same script", typ)
		}
		seen := map[int]bool{}
		for i, k := range ds.Keys {
			if k.InputIndex < 0 || k.InputIndex >= len(inputs) || seen[k.InputIndex] {
				t.Fatalf("%s sortedmulti: Keys[%d].InputIndex = %d", typ, i, k.InputIndex)
			}
			seen[k.InputIndex] = true
			if !bytes.Equal(k.PubKey, children[k.InputIndex]) {
				t.Errorf("%s sortedmulti: Keys[%d] is not the child of input %d", typ, i, k.InputIndex)
			}
			if k.Fingerprint != inputs[k.InputIndex].Fingerprint {
				t.Errorf("%s sortedmulti: Keys[%d].Fingerprint = %q, input %d has %q", typ, i, k.Fingerprint, k.InputIndex, inputs[k.InputIndex].Fingerprint)
			}
			if i > 0 && bytes.Compare(ds.Keys[i-1].PubKey, k.PubKey) >= 0 {
				t.Errorf("%s sortedmulti: Keys not in BIP-67 order at %d", typ, i)
			}
		}
	}
}

// TestDeriveWalletFullPath: FullPath is OriginPath + ChildPath written with '
// for hardened steps (h accepted on input), or ChildPath alone without "m/"
// when OriginPath is empty.
func TestDeriveWalletFullPath(t *testing.T) {
	cases := []struct {
		origin string
		child  []uint32
		want   string
	}{
		{"m/48'/0'/0'/2'", []uint32{0, 5}, "m/48'/0'/0'/2'/0/5"},
		{"m/48h/0h/0h/2h", []uint32{0, 5}, "m/48'/0'/0'/2'/0/5"},
		{"m/48h/0'/0h/2'", []uint32{0, 5}, "m/48'/0'/0'/2'/0/5"},
		{"m/48'/1'/0'/1'", []uint32{1, 0}, "m/48'/1'/0'/1'/1/0"},
		{"m/45'", []uint32{0, 0}, "m/45'/0/0"},
		{"m/0'", []uint32{1, 2, 3}, "m/0'/1/2/3"},
		{"m/0/1", []uint32{2}, "m/0/1/2"},
		{"m/2147483647'", []uint32{2147483647}, "m/2147483647'/2147483647"},
		{"m/2147483647h/0", []uint32{1000000000}, "m/2147483647'/0/1000000000"},
		{"", []uint32{0, 5}, "0/5"},
		{"", []uint32{7}, "7"},
		{"", []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, "1/2/3/4/5/6/7/8/9/10"},
	}
	for _, c := range cases {
		w := multisig.Wallet{ScriptType: multisig.P2WSH, M: 1, Keys: []multisig.WalletKey{wtKey(bip32V1M0H12H2, "3442193e", c.origin, c.child...)}}
		dw := wtMustDerive(t, fmt.Sprintf("origin %q child %v", c.origin, c.child), w, wtMain)
		if got := dw.Keys[0].FullPath; got != c.want {
			t.Errorf("origin %q child %v: FullPath = %q, want %q", c.origin, c.child, got, c.want)
		}
	}
}

// TestDeriveWalletChildPathBoundaries: rule 2 accepts 1 to 10 steps, each
// below 2^31.
func TestDeriveWalletChildPathBoundaries(t *testing.T) {
	for _, path := range [][]uint32{
		{0},
		{0x7fffffff},
		{0x7fffffff, 0x7fffffff},
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7fffffff},
	} {
		w := wtBase(t, wtMain)
		w.Keys[0].ChildPath = path
		w.Keys[0].OriginPath = ""
		wtDeriveAndCheck(t, fmt.Sprintf("child path %v", path), w, wtMain)
	}
}

// TestDeriveWalletDepthLimit: rule 2, an extended key's depth plus the
// length of its ChildPath may be at most 255 (BIP-32 writes depth in one
// byte); 256 or more is ErrDescriptorInvalid. The deep keys are the real
// BIP-32 key m/0/2147483647H/1/2147483646H (depth 4) re-serialised at a high
// depth, so the child keys, script, address and hash they would give are
// known (and equal to the depth-4 key's): an accepted deep key must give
// exactly that, and a refused one must be refused even when BindWallet is
// handed that very address.
func TestDeriveWalletDepthLimit(t *testing.T) {
	cases := []struct {
		depth byte
		steps int
	}{
		{254, 1}, {253, 2}, {246, 9}, {245, 10}, {128, 10}, {5, 10}, // sum <= 255
		{255, 1}, {254, 2}, {247, 9}, {246, 10}, {255, 10}, // sum >= 256
	}
	if d := wtMustPayload(t, bip32V2M0H1H)[4]; d != 4 {
		t.Fatalf("source key depth %d, want 4", d)
	}
	for _, c := range cases {
		sum := int(c.depth) + c.steps
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			for _, typ := range wtTypes {
				ctx := fmt.Sprintf("depth %d + %d steps = %d, %s, %s", c.depth, c.steps, sum, typ, net.Name)
				shallow := wtBase(t, net)
				shallow.ScriptType = typ
				shallow.Keys[1].OriginPath = ""
				shallow.Keys[1].ChildPath = wtSteps(c.steps)
				deep := wtCopy(shallow)
				deep.Keys[1].XPub = wtOnNet(t, wtAtDepth(t, bip32V2M0H1H, c.depth), net)
				want := wtExpect(t, deep, net) // CKDpub ignores depth

				if sum <= 255 {
					dw := wtDeriveAndCheck(t, ctx, deep, net)
					if ref := wtMustDerive(t, ctx+" (depth 4)", shallow, net); !reflect.DeepEqual(dw, ref) {
						t.Errorf("%s: result differs from the same key at depth 4", ctx)
					}
					bw, err := multisig.BindWallet(deep, want.address, net)
					if err != nil {
						t.Errorf("%s: BindWallet: %v", ctx, err)
					} else {
						wtCheck(t, ctx+" BindWallet", bw, want, deep.M)
					}
					continue
				}
				dw, err := multisig.DeriveWallet(deep, net)
				wtCheckClass(t, "DeriveWallet: "+ctx, dw, err, multisig.ErrDescriptorInvalid)
				dw, err = multisig.BindWallet(deep, want.address, net)
				wtCheckClass(t, "BindWallet: "+ctx, dw, err, multisig.ErrDescriptorInvalid)
				var l wtLeak
				l.addWallet(deep)
				l.addScriptAndAddresses(t, want.script, net)
				l.check(t, ctx, err)
			}
		}
	}
}

// TestDeriveWalletKeyCountBoundaries: rule 4 accepts 1 to 15 keys and
// 1 <= M <= n, for every type (15 keys is the 513-byte P2SH limit).
func TestDeriveWalletKeyCountBoundaries(t *testing.T) {
	for _, typ := range wtTypes {
		for _, nm := range [][2]int{{1, 1}, {2, 1}, {2, 2}, {3, 1}, {3, 3}, {15, 1}, {15, 8}, {15, 15}} {
			w := wtManyKeys(t, nm[0], nm[1], wtMain)
			w.ScriptType = typ
			dw := wtDeriveAndCheck(t, fmt.Sprintf("%s %d-of-%d", typ, nm[1], nm[0]), w, wtMain)
			if nm[0] == 15 && len(dw.Script) != 513 {
				t.Errorf("%s 15 keys: script is %d bytes, want 513", typ, len(dw.Script))
			}
		}
	}
}

// TestDeriveWalletAcceptsEveryPublicVersion: rule 1's list, per network, each
// version alone and mixed in one wallet. The version selects only the
// network: a Zpub in a P2SH wallet is still P2SH, and the result is identical
// to the plain xpub/tpub wallet.
func TestDeriveWalletAcceptsEveryPublicVersion(t *testing.T) {
	for _, net := range []*chaincfg.Params{wtMain, wtTest, wtReg} {
		versions := wtPubVersions(t, net)
		for _, typ := range wtTypes {
			plain := wtBase(t, net)
			plain.ScriptType = typ
			ref := wtDeriveAndCheck(t, fmt.Sprintf("plain %s %s", typ, net.Name), plain, net)
			for _, v := range versions {
				w := wtCopy(plain)
				for i := range w.Keys {
					w.Keys[i].XPub = wtReencode(t, w.Keys[i].XPub, v)
				}
				ctx := fmt.Sprintf("all %s, %s, %s", v.name, typ, net.Name)
				dw := wtMustDerive(t, ctx, w, net)
				if !reflect.DeepEqual(dw, ref) {
					t.Errorf("%s: result differs from the plain-version wallet:\n got %+v\nwant %+v", ctx, dw, ref)
				}
			}
			w := wtCopy(plain)
			for i := range w.Keys {
				w.Keys[i].XPub = wtReencode(t, w.Keys[i].XPub, versions[(i+3)%len(versions)])
			}
			if dw := wtMustDerive(t, "mixed versions "+net.Name, w, net); !reflect.DeepEqual(dw, ref) {
				t.Errorf("mixed versions, %s, %s: result differs from the plain-version wallet", typ, net.Name)
			}
		}
	}
}

// ---------------------------------------------------------------- wallet hash

// wtPublishedNodeWallet is a five-key wallet in which every child key and
// every node of rule 7 is a published BIP-32 key, so the expected script and
// hash need no derivation at all: only Base58 decoding, sorting and SHA-256.
func wtPublishedNodeWallet(typ multisig.ScriptType, m int, sorted bool) (w multisig.Wallet, children, nodes []string) {
	w = multisig.Wallet{ScriptType: typ, M: m, Sorted: sorted, Keys: []multisig.WalletKey{
		wtKey(bip32V1M0H, "3442193e", "m/0'", 1),
		wtKey(bip32V1M0H12H, "3442193e", "m/0'/1/2'", 2, 1000000000),
		wtKey(bip32V2M, "bd16bee5", "", 0),
		wtKey(bip32V2M0H, "bd16bee5", "m/0/2147483647'", 1),
		wtKey(bip32V2M0H1H, "bd16bee5", "m/0/2147483647'/1/2147483646'", 2),
	}}
	children = []string{bip32V1M0H1, bip32V1M0H12H2G, bip32V2M0, bip32V2M0H1, bip32V2M0H1H2}
	nodes = []string{bip32V1M0H, bip32V1M0H12H2, bip32V2M, bip32V2M0H, bip32V2M0H1H}
	return w, children, nodes
}

// TestWalletHashKnownAnswer: rule 7 byte for byte. Expected values are built
// from the published keys only; one is also pinned as a constant (computed
// separately with Python's hashlib over the same preimage).
func TestWalletHashKnownAnswer(t *testing.T) {
	for _, typ := range wtTypes {
		for _, m := range []int{1, 3, 5} {
			for _, sorted := range []bool{true, false} {
				w, children, nodes := wtPublishedNodeWallet(typ, m, sorted)
				type kn struct{ child, node []byte }
				var order []kn
				for i := range children {
					order = append(order, kn{wtPubOf(t, children[i]), wtNodeOf(t, nodes[i])})
				}
				if sorted {
					sort.Slice(order, func(a, b int) bool { return bytes.Compare(order[a].child, order[b].child) < 0 })
				}
				var keys, ns [][]byte
				for _, o := range order {
					keys = append(keys, o.child)
					ns = append(ns, o.node)
				}
				wantHash := wtWalletHash(t, typ, m, ns)
				for _, net := range []*chaincfg.Params{wtMain, wtTest} {
					ctx := fmt.Sprintf("%s M=%d sorted=%v %s", typ, m, sorted, net.Name)
					dw := wtMustDerive(t, ctx, wtOnNetAll(t, w, net), net)
					if !bytes.Equal(dw.Script, wtTemplate(m, keys)) {
						t.Errorf("%s: Script = %x, want %x", ctx, dw.Script, wtTemplate(m, keys))
					}
					if dw.WalletHash != wantHash {
						t.Errorf("%s: WalletHash = %x, want %x", ctx, dw.WalletHash, wantHash)
					}
					if a := wtCrossCheckedAddress(t, typ, m, keys, net); dw.Address != a {
						t.Errorf("%s: Address = %s, want %s", ctx, dw.Address, a)
					}
				}
			}
		}
	}

	const pinned = "8183f27bb9e67c4e553e205512b405ed21f6ffdc01d69406258cbaf5eb94c311"
	w, _, _ := wtPublishedNodeWallet(multisig.P2WSH, 3, true)
	dw := wtMustDerive(t, "pinned", w, wtMain)
	if got := hex.EncodeToString(dw.WalletHash[:]); got != pinned {
		t.Errorf("pinned P2WSH 3-of-5 sortedmulti: WalletHash = %s, want %s", got, pinned)
	}
}

// TestWalletHashKnownAnswerDeepPaths: the node is the key one level above the
// script key (ChildPath[:len-1]), for paths of two to four steps, in the
// Core vectors (sortedmulti and multi); nodes come from the pinned oracle.
func TestWalletHashKnownAnswerDeepPaths(t *testing.T) {
	check := func(ctx string, typ multisig.ScriptType, m int, sorted bool, kps []wtKeyPath) {
		t.Helper()
		type kn struct{ child, node []byte }
		var order []kn
		for _, kp := range kps {
			node, child := wtDerive(t, kp.xpub, kp.path)
			// The node is the published xpub for one step, and otherwise the
			// key at ChildPath[:len-1], whose own child at the last step is
			// the script key.
			if len(kp.path) == 1 && !bytes.Equal(node, wtNodeOf(t, kp.xpub)) {
				t.Fatalf("%s: one-step node is not the xpub", ctx)
			}
			order = append(order, kn{child, node})
		}
		if sorted {
			sort.Slice(order, func(a, b int) bool { return bytes.Compare(order[a].child, order[b].child) < 0 })
		}
		var ns [][]byte
		for _, o := range order {
			ns = append(ns, o.node)
		}
		dw := wtMustDerive(t, ctx, wtWalletOf(typ, m, sorted, kps), wtMain)
		if want := wtWalletHash(t, typ, m, ns); dw.WalletHash != want {
			t.Errorf("%s: WalletHash = %x, want %x", ctx, dw.WalletHash, want)
		}
	}
	for _, typ := range wtTypes {
		for i, v := range wtCoreSortedMulti() {
			check(fmt.Sprintf("core:1018 #%d %s", i, typ), typ, 2, true, v.keys)
		}
		for r := 0; r < 3; r++ {
			for i := uint32(0); i < 3; i++ {
				kps := []wtKeyPath{
					{bip32V2M0H1H, []uint32{uint32(r + 1), 0, i}},
					{bip32V3M0H, []uint32{0, i}},
					{coreXPub3, []uint32{0, 0, uint32(r + 3), i}},
				}
				check(fmt.Sprintf("core:831 row %d index %d %s", r, i, typ), typ, 2, false, kps)
			}
		}
	}
}

// TestWalletHashSameWalletDifferentXPubLevel: rule 7 (a). The account xpub
// with path [x, y] and the next-level xpub (account/x) with path [y] describe
// the same keys; both pairs below are published BIP-32 keys. Script, address,
// FullPath and hash are all the same.
func TestWalletHashSameWalletDifferentXPubLevel(t *testing.T) {
	for _, typ := range wtTypes {
		// Origin paths are chosen so that both forms spell the same FullPath;
		// the spec does not check them against the xpub.
		upper := multisig.Wallet{ScriptType: typ, M: 2, Sorted: true, Keys: []multisig.WalletKey{
			wtKey(bip32V1M0H12H, "3442193e", "m/0'/1/2'", 2, 1000000000),
			wtKey(bip32V2M, "bd16bee5", "m/0'/9", 0, 5),
		}}
		lower := multisig.Wallet{ScriptType: typ, M: 2, Sorted: true, Keys: []multisig.WalletKey{
			wtKey(bip32V1M0H12H2, "3442193e", "m/0'/1/2'/2", 1000000000),
			wtKey(bip32V2M0, "bd16bee5", "m/0'/9/0", 5),
		}}
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			a := wtDeriveAndCheck(t, fmt.Sprintf("account level %s %s", typ, net.Name), wtOnNetAll(t, upper, net), net)
			b := wtDeriveAndCheck(t, fmt.Sprintf("next level %s %s", typ, net.Name), wtOnNetAll(t, lower, net), net)
			if a.WalletHash != b.WalletHash {
				t.Errorf("%s %s: account-level and next-level xpubs give different hashes", typ, net.Name)
			}
			if !bytes.Equal(a.Script, b.Script) || a.Address != b.Address {
				t.Errorf("%s %s: account-level and next-level xpubs give different scripts", typ, net.Name)
			}
			for i := range a.Keys {
				if a.Keys[i].FullPath != b.Keys[i].FullPath {
					t.Errorf("%s %s: FullPath %q vs %q", typ, net.Name, a.Keys[i].FullPath, b.Keys[i].FullPath)
				}
			}
		}
	}
}

// TestWalletHashIgnoresVersionFingerprintAndOrigin: rule 7 (b) and the "not
// included" list: version bytes (xpub/ypub/zpub/Ypub/Zpub, and the network
// itself), fingerprints and origin paths do not change the hash.
func TestWalletHashIgnoresVersionFingerprintAndOrigin(t *testing.T) {
	for _, typ := range wtTypes {
		base := wtBase(t, wtMain)
		base.ScriptType = typ
		ref := wtMustDerive(t, "base", base, wtMain)
		for _, set := range []struct {
			versions []wtVersion
			net      *chaincfg.Params
		}{{wtMainPub, wtMain}, {wtTestPub, wtTest}, {wtTestPub, wtReg}} {
			for _, v := range set.versions {
				w := wtCopy(base)
				for i := range w.Keys {
					w.Keys[i].XPub = wtReencode(t, w.Keys[i].XPub, v)
				}
				dw := wtMustDerive(t, v.name, w, set.net)
				if dw.WalletHash != ref.WalletHash {
					t.Errorf("%s: all keys as %s on %s: hash changed", typ, v.name, set.net.Name)
				}
				if !bytes.Equal(dw.Script, ref.Script) {
					t.Errorf("%s: all keys as %s on %s: script changed", typ, v.name, set.net.Name)
				}
			}
		}
		w := wtCopy(base)
		for i := range w.Keys {
			w.Keys[i].Fingerprint = fmt.Sprintf("%08x", 0x01020304*(i+1))
			w.Keys[i].OriginPath = fmt.Sprintf("m/%d'/%d", 100+i, i)
		}
		w.Keys[2].OriginPath = ""
		dw := wtMustDerive(t, "other fingerprints and origins", w, wtMain)
		if dw.WalletHash != ref.WalletHash || dw.Address != ref.Address {
			t.Errorf("%s: fingerprints and origin paths changed the hash or address", typ)
		}
	}
}

// TestWalletHashIgnoresSortedFlag: rule 7 (c). sortedmulti, and multi that
// lists the same keys in BIP-67 order, are the same script and the same hash.
func TestWalletHashIgnoresSortedFlag(t *testing.T) {
	for _, typ := range wtTypes {
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			sortedW := wtBase(t, net)
			sortedW.ScriptType = typ
			s := wtDeriveAndCheck(t, "sortedmulti", sortedW, net)
			multiW := wtCopy(sortedW)
			multiW.Sorted = false
			multiW.Keys = nil
			for _, k := range s.Keys {
				multiW.Keys = append(multiW.Keys, sortedW.Keys[k.InputIndex])
			}
			m := wtDeriveAndCheck(t, "multi in sorted order", multiW, net)
			if m.WalletHash != s.WalletHash || !bytes.Equal(m.Script, s.Script) || m.Address != s.Address {
				t.Errorf("%s %s: sortedmulti and the equivalent multi differ", typ, net.Name)
			}
		}
	}
}

// TestWalletHashChanges: rule 7 (d). Another key, another M, another type, a
// different non-final step or another key order (multi) all change the hash.
// Another address index (the last ChildPath step) always changes the address
// and so LookupHash; the wallet hash then changes only if the script order of
// the keys changes, because the nodes are the level above the script keys.
func TestWalletHashChanges(t *testing.T) {
	base := wtBase(t, wtMain)
	ref := wtMustDerive(t, "base", base, wtMain)
	differs := func(name string, w multisig.Wallet) {
		t.Helper()
		dw := wtDeriveAndCheck(t, name, w, wtMain)
		if dw.WalletHash == ref.WalletHash {
			t.Errorf("%s: wallet hash did not change", name)
		}
	}

	w := wtCopy(base)
	w.Keys[1].XPub = bip32V2M0H1H2
	differs("another key", w)

	w = wtCopy(base)
	w.Keys[0].XPub = bip32V1M0H12H
	differs("another key at another level", w)

	for _, m := range []int{1, 3} {
		w = wtCopy(base)
		w.M = m
		differs(fmt.Sprintf("M=%d", m), w)
	}

	hashes := map[[32]byte]multisig.ScriptType{}
	for _, typ := range wtTypes {
		w = wtCopy(base)
		w.ScriptType = typ
		dw := wtDeriveAndCheck(t, string(typ), w, wtMain)
		if other, dup := hashes[dw.WalletHash]; dup {
			t.Errorf("%s and %s give the same wallet hash", typ, other)
		}
		hashes[dw.WalletHash] = typ
	}

	w = wtCopy(base)
	w.Keys[2].ChildPath = []uint32{0, 61129} // was 1/61129: other branch
	differs("non-final step changed", w)

	w = wtCopy(base)
	w.Keys[0].ChildPath = []uint32{1, 3, 48213} // one more step
	differs("deeper path", w)

	w = wtCopy(base)
	w.Sorted = false
	dw := wtDeriveAndCheck(t, "multi in input order", w, wtMain)
	w2 := wtCopy(w)
	w2.Keys[0], w2.Keys[2] = w2.Keys[2], w2.Keys[0]
	dw2 := wtDeriveAndCheck(t, "multi, two keys swapped", w2, wtMain)
	if dw.WalletHash == dw2.WalletHash || dw.Address == dw2.Address {
		t.Errorf("multi: swapping two keys changed neither hash nor address")
	}

	// Another address index (last ChildPath step changed, for every key or
	// for one): the address and LookupHash always change. The nodes do not
	// change, so the wallet hash changes exactly when the script order of the
	// keys changes. With multi that order is the input order and the hash
	// stays; with sortedmulti the new child keys may sort differently.
	const event = "event-3141"
	sawKept, sawChanged := false, false
	for _, sorted := range []bool{false, true} {
		r := wtCopy(base)
		r.Sorted = sorted
		rd := wtMustDerive(t, "reference", r, wtMain)
		for _, which := range [][]int{{0, 1, 2}, {1}, {2}} {
			for step := uint32(1); step <= 4; step++ {
				w := wtCopy(r)
				for _, i := range which {
					p := w.Keys[i].ChildPath
					p[len(p)-1] += step
				}
				ctx := fmt.Sprintf("sorted=%v, last step of keys %v + %d", sorted, which, step)
				dw := wtDeriveAndCheck(t, ctx, w, wtMain)
				if dw.Address == rd.Address {
					t.Fatalf("%s: address did not change", ctx)
				}
				if multisig.LookupHash(dw.WalletHash, event, dw.Address) == multisig.LookupHash(rd.WalletHash, event, rd.Address) {
					t.Errorf("%s: LookupHash did not change with the address", ctx)
				}
				sameOrder := true
				for i := range dw.Keys {
					if dw.Keys[i].InputIndex != rd.Keys[i].InputIndex {
						sameOrder = false
					}
				}
				if !sorted && !sameOrder {
					t.Fatalf("%s: multi changed the key order", ctx)
				}
				if (dw.WalletHash == rd.WalletHash) != sameOrder {
					t.Errorf("%s: wallet hash same=%v but key order same=%v; rule 7 hashes the unchanged nodes in script order",
						ctx, dw.WalletHash == rd.WalletHash, sameOrder)
				}
				if sorted && sameOrder {
					sawKept = true
				}
				if sorted && !sameOrder {
					sawChanged = true
				}
			}
		}
	}
	if !sawKept || !sawChanged {
		t.Errorf("sortedmulti cases did not cover both a kept and a changed key order (kept=%v changed=%v)", sawKept, sawChanged)
	}
}

// TestLookupHashKnownAnswer: rule 8, SHA-256(walletHash ‖ eventID ‖ address)
// over the raw bytes, no separators or lengths. Two cases are also pinned
// (computed separately with Python's hashlib).
func TestLookupHashKnownAnswer(t *testing.T) {
	var wh [32]byte
	for i := range wh {
		wh[i] = byte(i)
	}
	addr := "bc1qwqdg6squsna38e46795at95yu9atm8azzmyvckulcc7kytlcckxswvvzej"
	cases := []struct {
		event, address, pinned string
	}{
		{"01JEVENT0000000000000000AB", addr, "956e0f0675c897b39e3fbeb3d7165e656a03bd3890d9bb78541202c15fd55b34"},
		{"活動-42", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "13c8dc2d0a4ce99bd0859a00bc0a02d6de470efb6ee7b68147dedfae39e66823"},
		{"", "", ""},
	}
	for _, c := range cases {
		want := sha256.Sum256(append(append(append([]byte{}, wh[:]...), []byte(c.event)...), []byte(c.address)...))
		got := multisig.LookupHash(wh, c.event, c.address)
		if got != want {
			t.Errorf("LookupHash(%q, %q) = %x, want %x", c.event, c.address, got, want)
		}
		if c.pinned != "" && hex.EncodeToString(got[:]) != c.pinned {
			t.Errorf("LookupHash(%q, %q) = %x, pinned %s", c.event, c.address, got, c.pinned)
		}
	}
	// Every input matters.
	base := multisig.LookupHash(wh, "e1", addr)
	other := wh
	other[31] ^= 1
	if multisig.LookupHash(other, "e1", addr) == base ||
		multisig.LookupHash(wh, "e2", addr) == base ||
		multisig.LookupHash(wh, "e1", addr[:len(addr)-1]+"q") == base {
		t.Error("LookupHash ignores one of its inputs")
	}
	// With a derived wallet: the stored value for (event, address).
	w := wtBase(t, wtMain)
	dw := wtMustDerive(t, "base", w, wtMain)
	want := sha256.Sum256(append(append(append([]byte{}, dw.WalletHash[:]...), "evt-77"...), dw.Address...))
	if got := multisig.LookupHash(dw.WalletHash, "evt-77", dw.Address); got != want {
		t.Errorf("LookupHash of a derived wallet = %x, want %x", got, want)
	}
}

// ---------------------------------------------------------------- rejections

type wtReject struct {
	name string
	w    multisig.Wallet
	net  *chaincfg.Params
	want error
}

// wtBadLength returns a Base58Check string with a valid checksum over a
// payload of n bytes made from a real xpub.
func wtBadLength(t testing.TB, xpub string, n int) string {
	t.Helper()
	p := append([]byte(nil), wtMustPayload(t, xpub)...)
	for len(p) < n {
		p = append(p, 0x00)
	}
	return wtEncode(p[:n])
}

func wtBadChecksum(t testing.TB, xpub string) string {
	t.Helper()
	raw := base58.Decode(xpub)
	raw[len(raw)-1] ^= 0x01
	s := base58.Encode(raw)
	if _, ok := wtPayload(s); ok {
		t.Fatal("checksum still valid")
	}
	return s
}

// wtTypo changes one character in the middle of a key to another Base58
// character; the checksum no longer matches.
func wtTypo(t testing.TB, xpub string) string {
	t.Helper()
	b := []byte(xpub)
	if b[60] == 'a' {
		b[60] = 'b'
	} else {
		b[60] = 'a'
	}
	s := string(b)
	if _, ok := wtPayload(s); ok {
		t.Fatal("typo still has a valid checksum")
	}
	return s
}

// wtRejections lists one defect per case, each applied to wtBase. Every case
// must fail with the class given (rules 1, 2, 4 and 9).
func wtRejections(t testing.TB) []wtReject {
	t.Helper()
	var rs []wtReject
	add := func(name string, w multisig.Wallet, net *chaincfg.Params, want error) {
		rs = append(rs, wtReject{name, w, net, want})
	}
	key := func(name string, net *chaincfg.Params, i int, mod func(k *multisig.WalletKey)) {
		add(name, wtWithKey(t, net, i, mod), net, multisig.ErrDescriptorInvalid)
	}
	setXPub := func(s string) func(k *multisig.WalletKey) {
		return func(k *multisig.WalletKey) { k.XPub = s }
	}
	inv := multisig.ErrDescriptorInvalid

	// Rule 1: private keys, in every SLIP-132 form, on both networks.
	key("xprv (BIP-32 vector 1 m)", wtMain, 1, setXPub(bip32V1MPrv))
	key("xprv (BIP-32 vector 1 m/0H/1)", wtMain, 1, setXPub(bip32V1M0H1Prv))
	for _, v := range wtPrivVersions {
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			key(fmt.Sprintf("private key as %s on %s", v.name, net.Name), net, 1, setXPub(wtReencode(t, bip32V1M0H1Prv, v)))
		}
		// A public key under a private version is not on the list either.
		key(fmt.Sprintf("public key data under %s version", v.name), wtMain, 1, setXPub(wtReencode(t, bip32V2M0H1H, v)))
	}
	// BIP-32 vector 5, all of it.
	for _, v := range bip32Vector5 {
		key("BIP-32 vector 5: "+v.name, wtMain, 1, setXPub(v.key))
	}
	// Rule 1: Base58Check and length.
	key("bad checksum", wtMain, 1, setXPub(wtBadChecksum(t, bip32V2M0H1H)))
	key("one character changed", wtMain, 1, setXPub(wtTypo(t, bip32V2M0H1H)))
	key("77-byte payload", wtMain, 1, setXPub(wtBadLength(t, bip32V2M0H1H, 77)))
	key("79-byte payload", wtMain, 1, setXPub(wtBadLength(t, bip32V2M0H1H, 79)))
	key("0-byte payload", wtMain, 1, setXPub(wtBadLength(t, bip32V2M0H1H, 0)))
	key("truncated string", wtMain, 1, setXPub(bip32V2M0H1H[:100]))
	key("empty string", wtMain, 1, setXPub(""))
	key("trailing newline", wtMain, 1, setXPub(bip32V2M0H1H+"\n"))
	key("leading space", wtMain, 1, setXPub(" "+bip32V2M0H1H))
	key("character outside Base58 (0)", wtMain, 1, setXPub(bip32V2M0H1H[:40]+"0"+bip32V2M0H1H[41:]))
	key("character outside Base58 (l)", wtMain, 1, setXPub(bip32V2M0H1H[:40]+"l"+bip32V2M0H1H[41:]))
	// Rule 1: versions not on the list.
	for _, v := range wtOtherVersions {
		key("other coin's version "+v.name, wtMain, 1, setXPub(wtReencode(t, bip32V2M0H1H, v)))
	}
	unknown := append([]byte(nil), wtMustPayload(t, bip32V2M0H1H)...)
	unknown[3]++ // 0x0488b21f
	key("unknown version 0488b21f", wtMain, 1, setXPub(wtEncode(unknown)))
	zero := append([]byte(nil), wtMustPayload(t, bip32V2M0H1H)...)
	copy(zero[:4], []byte{0, 0, 0, 0})
	key("version 00000000", wtMain, 1, setXPub(wtEncode(zero)))
	// Rule 1: version of the other network.
	for _, v := range wtTestPub {
		key(v.name+" on mainnet", wtMain, 1, setXPub(wtReencode(t, bip32V2M0H1H, v)))
	}
	for _, net := range []*chaincfg.Params{wtTest, wtReg} {
		for _, v := range wtMainPub {
			key(v.name+" on "+net.Name, net, 1, setXPub(wtReencode(t, bip32V2M0H1H, v)))
		}
	}

	// Rule 2: ChildPath.
	setPath := func(p []uint32) func(k *multisig.WalletKey) {
		return func(k *multisig.WalletKey) { k.ChildPath = p; k.OriginPath = "" }
	}
	key("nil ChildPath", wtMain, 0, setPath(nil))
	key("empty ChildPath", wtMain, 0, setPath([]uint32{}))
	key("hardened only step", wtMain, 0, setPath([]uint32{0x80000000}))
	key("hardened last step", wtMain, 0, setPath([]uint32{1, 0x80000000 + 48213}))
	key("hardened first step", wtMain, 0, setPath([]uint32{0x80000000 + 48213, 1}))
	key("step 0xffffffff", wtMain, 0, setPath([]uint32{1, 0xffffffff}))
	key("11 steps", wtMain, 0, setPath([]uint32{48213, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}))
	key("30 steps", wtMain, 0, setPath(make([]uint32, 30)))
	// Rule 2: the key's depth plus len(ChildPath) may not exceed 255.
	for _, c := range []struct {
		depth byte
		steps int
	}{{255, 1}, {254, 2}, {247, 9}, {246, 10}, {255, 10}} {
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			c, net := c, net
			key(fmt.Sprintf("depth %d + %d steps = %d on %s", c.depth, c.steps, int(c.depth)+c.steps, net.Name), net, 1,
				func(k *multisig.WalletKey) {
					k.XPub = wtOnNet(t, wtAtDepth(t, bip32V2M0H1H, c.depth), net)
					k.OriginPath = ""
					k.ChildPath = wtSteps(c.steps)
				})
		}
	}

	// Malformed OriginPath ("路徑不合法", rule 9).
	for _, o := range []string{
		"m/48'/0'/x7731'/2'",
		"m//7731",
		"m/7731/",
		"m/-7731",
		"m/7731''",
		"m/7731'h",
		"m/ 7731",
		"m/7731'\n",
		"m/4294967296",
		"m/2147483648",
		"m/2147483648'",
		"m/7731'/2147483648h",
		"x/7731",
		"m/7731/m",
	} {
		o := o
		key(fmt.Sprintf("OriginPath %q", o), wtMain, 0, func(k *multisig.WalletKey) { k.OriginPath = o })
	}

	// Fingerprint: 8 lowercase hex characters (WalletKey doc, plan 5.5).
	for _, fp := range []string{"", "d34db33", "d34db33f0", "d34db33g", "0xd34db3", "d34d b3f", "d34db33\n"} {
		fp := fp
		key(fmt.Sprintf("Fingerprint %q", fp), wtMain, 0, func(k *multisig.WalletKey) { k.Fingerprint = fp })
	}

	// Rule 4: key count and M.
	w := wtBase(t, wtMain)
	w.Keys = nil
	add("no keys (nil)", w, wtMain, inv)
	w = wtBase(t, wtMain)
	w.Keys = []multisig.WalletKey{}
	add("no keys (empty)", w, wtMain, inv)
	w = wtBase(t, wtMain)
	w.Keys = nil
	w.M = 0
	add("no keys, M=0", w, wtMain, inv)
	for _, m := range []int{0, -1, -2, 4, 15, 16, 256, 258, 1 << 20} {
		w = wtBase(t, wtMain)
		w.M = m
		add(fmt.Sprintf("M=%d of 3", m), w, wtMain, inv)
	}
	w = wtManyKeys(t, 15, 16, wtMain)
	add("M=16 of 15", w, wtMain, inv)
	for _, n := range []int{16, 17, 100} {
		add(fmt.Sprintf("%d keys", n), wtManyKeys(t, n, 2, wtMain), wtMain, multisig.ErrTooManyKeys)
	}

	// Rule 4: repeated child keys.
	for _, sorted := range []bool{true, false} {
		w = wtBase(t, wtMain)
		w.Sorted = sorted
		w.Keys[2] = w.Keys[0]
		w.Keys[2].ChildPath = append([]uint32{}, w.Keys[0].ChildPath...)
		add(fmt.Sprintf("same xpub and path twice, sorted=%v", sorted), w, wtMain, inv)

		w = wtBase(t, wtMain)
		w.Sorted = sorted
		w.Keys[2] = wtKey(w.Keys[0].XPub, "5eed1e55", "m/48'/0'/9953'/2'", w.Keys[0].ChildPath...)
		add(fmt.Sprintf("same child key, other fingerprint and origin, sorted=%v", sorted), w, wtMain, inv)

		w = wtBase(t, wtMain)
		w.Sorted = sorted
		w.Keys[0] = wtKey(bip32V1M0H12H, "d34db33f", "m/0'/1/2'", 2, 1000000000)
		w.Keys[2] = wtKey(bip32V1M0H12H2, "5eed1e55", "m/0'/1/2'/2", 1000000000)
		add(fmt.Sprintf("same child key from two xpub levels, sorted=%v", sorted), w, wtMain, inv)

		w = wtBase(t, wtMain)
		w.Sorted = sorted
		w.Keys[2] = w.Keys[0]
		w.Keys[2].XPub = wtReencode(t, w.Keys[0].XPub, wtMainPub[4]) // Zpub
		w.Keys[2].ChildPath = append([]uint32{}, w.Keys[0].ChildPath...)
		add(fmt.Sprintf("same key as xpub and Zpub, sorted=%v", sorted), w, wtMain, inv)

		w = wtManyKeys(t, 15, 2, wtMain)
		w.Sorted = sorted
		w.Keys[14].ChildPath = []uint32{7, 0}
		add(fmt.Sprintf("15 keys, first and last the same, sorted=%v", sorted), w, wtMain, inv)
	}

	// Rule 4: script type.
	for _, st := range []multisig.ScriptType{"", "p2tr", "P2WSH", "wsh", "sh-wsh", "p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2wsh "} {
		w = wtBase(t, wtMain)
		w.ScriptType = st
		if st == "p2tr" {
			// p2tr is a type now; without an internal key the wallet is
			// not acceptable.
			add(fmt.Sprintf("ScriptType %q without an internal key", st), w, wtMain, multisig.ErrDescriptorInvalid)
			continue
		}
		add(fmt.Sprintf("ScriptType %q", st), w, wtMain, multisig.ErrUnsupportedScriptType)
	}
	return rs
}

// wtClasses are the error classes callers map to different API answers.
var wtClasses = []error{multisig.ErrDescriptorInvalid, multisig.ErrAddressMismatch, multisig.ErrUnsupportedScriptType}

func wtCheckClass(t testing.TB, ctx string, dw *multisig.DerivedWallet, err, want error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want %v", ctx, want)
		return
	}
	if dw != nil {
		t.Errorf("%s: returned a DerivedWallet together with the error", ctx)
	}
	if !errors.Is(err, want) {
		t.Errorf("%s: error %q is not %v", ctx, err, want)
	}
	for _, c := range wtClasses {
		if c != want && want != multisig.ErrTooManyKeys && errors.Is(err, c) {
			t.Errorf("%s: error %q is %v as well as %v", ctx, err, c, want)
		}
	}
	if want == multisig.ErrTooManyKeys && (errors.Is(err, multisig.ErrAddressMismatch) || errors.Is(err, multisig.ErrUnsupportedScriptType)) {
		t.Errorf("%s: error %q has the wrong class", ctx, err)
	}
}

// TestDeriveWalletRejections: every case of wtRejections fails with its
// class, from DeriveWallet and from BindWallet given the right address.
func TestDeriveWalletRejections(t *testing.T) {
	right := map[*chaincfg.Params]string{}
	for _, net := range []*chaincfg.Params{wtMain, wtTest, wtReg} {
		right[net] = wtExpect(t, wtBase(t, net), net).address
	}
	for _, r := range wtRejections(t) {
		dw, err := multisig.DeriveWallet(r.w, r.net)
		wtCheckClass(t, "DeriveWallet: "+r.name, dw, err, r.want)
		dw, err = multisig.BindWallet(r.w, right[r.net], r.net)
		wtCheckClass(t, "BindWallet: "+r.name, dw, err, r.want)
	}
}

// TestWalletErrorsDoNotLeak: rule 1 and rule 9. No error text contains an
// extended key (public or private), address, script or script key,
// fingerprint or path.
func TestWalletErrorsDoNotLeak(t *testing.T) {
	scripts := map[*chaincfg.Params][]byte{}
	for _, net := range []*chaincfg.Params{wtMain, wtTest, wtReg} {
		scripts[net] = wtExpect(t, wtBase(t, net), net).script
	}
	for _, r := range wtRejections(t) {
		var l wtLeak
		l.addWallet(r.w)
		l.addScriptAndAddresses(t, scripts[r.net], r.net)
		_, err := multisig.DeriveWallet(r.w, r.net)
		l.check(t, "DeriveWallet: "+r.name, err)
		_, err = multisig.BindWallet(r.w, wtExpectedAddress(t, multisig.P2WSH, scripts[r.net], r.net), r.net)
		l.check(t, "BindWallet: "+r.name, err)
	}
	for _, c := range wtBindMismatches(t) {
		var l wtLeak
		l.addWallet(c.w)
		l.addScriptAndAddresses(t, wtExpect(t, c.w, c.net).script, c.net)
		l.addWindows("address given", c.address, 12, false)
		_, err := multisig.BindWallet(c.w, c.address, c.net)
		l.check(t, "BindWallet: "+c.name, err)
	}
}

// ---------------------------------------------------------------- binding

type wtMismatch struct {
	name    string
	w       multisig.Wallet
	address string
	net     *chaincfg.Params
}

// wtBindMismatches are valid wallets with an address they do not derive.
func wtBindMismatches(t testing.TB) []wtMismatch {
	t.Helper()
	var ms []wtMismatch
	for _, typ := range wtTypes {
		w := wtBase(t, wtMain)
		w.ScriptType = typ
		e := wtExpect(t, w, wtMain)

		next := wtCopy(w)
		for i := range next.Keys {
			p := next.Keys[i].ChildPath
			p[len(p)-1]++
		}
		ms = append(ms, wtMismatch{"address of the next index, " + string(typ), w, wtExpect(t, next, wtMain).address, wtMain})

		threeOfThree := wtCopy(w)
		threeOfThree.M = 3
		ms = append(ms, wtMismatch{"address of 3-of-3, " + string(typ), w, wtExpect(t, threeOfThree, wtMain).address, wtMain})

		for _, other := range wtTypes {
			if other != typ {
				ms = append(ms, wtMismatch{fmt.Sprintf("same script as %s, wallet says %s", other, typ), w, wtExpectedAddress(t, other, e.script, wtMain), wtMain})
			}
		}
		ms = append(ms,
			wtMismatch{"testnet address on mainnet, " + string(typ), w, wtExpectedAddress(t, typ, e.script, wtTest), wtMain},
			wtMismatch{"empty address, " + string(typ), w, "", wtMain},
			wtMismatch{"trailing newline, " + string(typ), w, e.address + "\n", wtMain},
			wtMismatch{"leading space, " + string(typ), w, " " + e.address, wtMain},
		)
		if typ == multisig.P2WSH {
			ms = append(ms, wtMismatch{"uppercase bech32", w, strings.ToUpper(e.address), wtMain})
			ms = append(ms, wtMismatch{"mixed-case bech32", w, "BC1Q" + e.address[4:], wtMain})
		}

		tw := wtBase(t, wtTest)
		tw.ScriptType = typ
		te := wtExpect(t, tw, wtTest)
		ms = append(ms, wtMismatch{"mainnet address on testnet, " + string(typ), tw, wtExpectedAddress(t, typ, te.script, wtMain), wtTest})
		if typ == multisig.P2WSH {
			ms = append(ms, wtMismatch{"uppercase bech32 on testnet", tw, strings.ToUpper(te.address), wtTest})
			ms = append(ms, wtMismatch{"regtest address on testnet", tw, wtExpectedAddress(t, typ, te.script, wtReg), wtTest})
		}
	}
	return ms
}

// TestBindWallet: BindWallet is DeriveWallet plus an exact comparison of the
// address string; anything else is ErrAddressMismatch, and a bad wallet
// keeps its own error class.
func TestBindWallet(t *testing.T) {
	for _, net := range []*chaincfg.Params{wtMain, wtTest, wtReg} {
		for _, typ := range wtTypes {
			w := wtBase(t, net)
			w.ScriptType = typ
			want := wtExpect(t, w, net)
			dw, err := multisig.BindWallet(w, want.address, net)
			if err != nil {
				t.Fatalf("%s %s: BindWallet with the right address: %v", typ, net.Name, err)
			}
			wtCheck(t, fmt.Sprintf("BindWallet %s %s", typ, net.Name), dw, want, w.M)
			if d2 := wtMustDerive(t, "DeriveWallet", w, net); !reflect.DeepEqual(dw, d2) {
				t.Errorf("%s %s: BindWallet and DeriveWallet results differ", typ, net.Name)
			}
		}
	}
	for _, c := range wtBindMismatches(t) {
		dw, err := multisig.BindWallet(c.w, c.address, c.net)
		wtCheckClass(t, c.name, dw, err, multisig.ErrAddressMismatch)
	}
}

// ---------------------------------------------------------------- purity

// TestDeriveWalletDoesNotMutateInput: rule 10. Neither success (sortedmulti
// with keys out of order) nor failure changes the wallet passed in, and the
// results of two calls do not share memory.
func TestDeriveWalletDoesNotMutateInput(t *testing.T) {
	w := wtBase(t, wtMain)
	w.Keys[0], w.Keys[1], w.Keys[2] = w.Keys[2], w.Keys[0], w.Keys[1]
	if _, err := multisig.DeriveWallet(w, wtMain); err != nil {
		t.Fatal(err)
	}
	inputs := []multisig.Wallet{w}
	dup := wtCopy(w)
	dup.Keys[2] = dup.Keys[0]
	inputs = append(inputs, dup)
	for _, r := range wtRejections(t) {
		inputs = append(inputs, r.w)
	}
	for i, in := range inputs {
		before := wtCopy(in)
		multisig.DeriveWallet(in, wtMain)
		addr := wtExpectedAddress(t, multisig.P2WSH, wtTemplate(1, [][]byte{wtPubOf(t, bip32V2M)}), wtMain)
		multisig.BindWallet(in, addr, wtMain)
		if !reflect.DeepEqual(before, in) {
			t.Errorf("input %d was modified:\nbefore %+v\nafter  %+v", i, before, in)
		}
	}

	a := wtMustDerive(t, "first", w, wtMain)
	want := wtExpect(t, w, wtMain)
	a.Script[1] ^= 0xff
	a.Keys[0].PubKey[0] ^= 0xff
	a.WalletHash[0] ^= 0xff
	b := wtMustDerive(t, "second", w, wtMain)
	wtCheck(t, "after changing an earlier result", b, want, w.M)
}

// TestDeriveWalletConcurrent: rule 10, safe for concurrent use on one shared
// wallet value (run with -race).
func TestDeriveWalletConcurrent(t *testing.T) {
	w := wtBase(t, wtMain)
	w.Keys[0], w.Keys[2] = w.Keys[2], w.Keys[0]
	ref := wtDeriveAndCheck(t, "reference", w, wtMain)
	bad := wtCopy(w)
	bad.Keys[1].ChildPath = nil
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				dw, err := multisig.DeriveWallet(w, wtMain)
				if err != nil || !reflect.DeepEqual(dw, ref) {
					errs <- fmt.Sprintf("goroutine %d: DeriveWallet differs: %v", g, err)
					return
				}
				if dw, err := multisig.BindWallet(w, ref.Address, wtMain); err != nil || !reflect.DeepEqual(dw, ref) {
					errs <- fmt.Sprintf("goroutine %d: BindWallet differs: %v", g, err)
					return
				}
				if _, err := multisig.DeriveWallet(bad, wtMain); !errors.Is(err, multisig.ErrDescriptorInvalid) {
					errs <- fmt.Sprintf("goroutine %d: bad wallet: %v", g, err)
					return
				}
				if multisig.LookupHash(ref.WalletHash, "e", ref.Address) != multisig.LookupHash(dw.WalletHash, "e", dw.Address) {
					errs <- fmt.Sprintf("goroutine %d: LookupHash differs", g)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
