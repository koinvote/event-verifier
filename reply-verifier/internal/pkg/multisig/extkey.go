package multisig

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
)

// Extended keys are parsed here rather than with hdkeychain.NewKeyFromString,
// which accepts keys BIP-32 calls invalid (test vector 5): it checks no
// version at all and decides public or private from the key data, so an xpub
// carrying private key data parses as a private key, and it accepts depth 0
// with a parent fingerprint or child number.

// hdVersion is the four version bytes that start a serialized extended key.
type hdVersion [4]byte

// SLIP-132 versions (satoshilabs/slips slip-0132.md). Only the public ones are
// ever accepted; the private ones are listed to say why a key is refused.
var (
	mainnetPublicVersions = []hdVersion{
		{0x04, 0x88, 0xb2, 0x1e}, // xpub
		{0x04, 0x9d, 0x7c, 0xb2}, // ypub
		{0x04, 0xb2, 0x47, 0x46}, // zpub
		{0x02, 0x95, 0xb4, 0x3f}, // Ypub
		{0x02, 0xaa, 0x7e, 0xd3}, // Zpub
	}
	testnetPublicVersions = []hdVersion{
		{0x04, 0x35, 0x87, 0xcf}, // tpub
		{0x04, 0x4a, 0x52, 0x62}, // upub
		{0x04, 0x5f, 0x1c, 0xf6}, // vpub
		{0x02, 0x42, 0x89, 0xef}, // Upub
		{0x02, 0x57, 0x54, 0x83}, // Vpub
	}
	privateVersions = []hdVersion{
		{0x04, 0x88, 0xad, 0xe4}, // xprv
		{0x04, 0x9d, 0x78, 0x78}, // yprv
		{0x04, 0xb2, 0x43, 0x0c}, // zprv
		{0x02, 0x95, 0xb0, 0x05}, // Yprv
		{0x02, 0xaa, 0x7a, 0x99}, // Zprv
		{0x04, 0x35, 0x83, 0x94}, // tprv
		{0x04, 0x4a, 0x4e, 0x28}, // uprv
		{0x04, 0x5f, 0x18, 0xbc}, // vprv
		{0x02, 0x42, 0x85, 0xb5}, // Uprv
		{0x02, 0x57, 0x50, 0x48}, // Vprv
	}
)

const (
	// serializedExtKeyLen is a BIP-32 serialization: version 4, depth 1,
	// parent fingerprint 4, child number 4, chain code 32, key data 33.
	serializedExtKeyLen = 78
	extKeyChecksumLen   = 4

	// maxExtKeyBase58Len bounds the string before it is decoded: 82 bytes
	// (payload and checksum) never need more than 112 Base58 characters, as
	// 58^112 > 256^82 and a leading zero byte takes one character.
	maxExtKeyBase58Len = 112

	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

	// hardenedKeyStart is the first hardened child number, 2^31.
	hardenedKeyStart = 0x80000000

	// maxDepth is the largest depth a serialized extended key can carry;
	// hdkeychain.Derive refuses to derive below it (ErrDeriveBeyondMaxDepth).
	maxDepth = 255
)

// hdNode is a BIP-32 public node: chain code and compressed public key.
type hdNode struct {
	chainCode [32]byte
	pubKey    [compressedKeyLen]byte
}

// extendedPublicKey is what is kept of a parsed extended public key.
type extendedPublicKey struct {
	depth uint8
	node  hdNode
}

// extendedPublicVersions returns the extended public key versions accepted
// on net. The network is told by its own extended public key version: xpub
// (mainnet) selects the mainnet family, tpub (testnet3, regtest and the other
// test networks) the test-network family.
func extendedPublicVersions(net *chaincfg.Params) ([]hdVersion, bool) {
	switch hdVersion(net.HDPublicKeyID) {
	case mainnetPublicVersions[0]:
		return mainnetPublicVersions, true
	case testnetPublicVersions[0]:
		return testnetPublicVersions, true
	}
	return nil, false
}

func hasVersion(list []hdVersion, v hdVersion) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// parseExtendedPublicKey decodes s and accepts it only if it is a valid
// BIP-32 extended public key under one of the accepted versions.
//
// The returned errors are fixed sentences: no part of the key appears in
// them.
func parseExtendedPublicKey(s string, accepted []hdVersion) (extendedPublicKey, error) {
	var k extendedPublicKey

	// Base58Check, exactly 78 bytes.
	if s == "" {
		return k, errors.New("the extended key is empty")
	}
	if len(s) > maxExtKeyBase58Len {
		return k, errors.New("the extended key is too long")
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(base58Alphabet, s[i]) < 0 {
			return k, errors.New("the extended key has a character outside Base58")
		}
	}
	raw := base58.Decode(s)
	if len(raw) != serializedExtKeyLen+extKeyChecksumLen {
		return k, errors.New("the extended key is not 78 bytes long")
	}
	payload := raw[:serializedExtKeyLen]
	if !bytes.Equal(chainhash.DoubleHashB(payload)[:extKeyChecksumLen], raw[serializedExtKeyLen:]) {
		return k, errors.New("the extended key's checksum does not match")
	}

	// The version: one of the public versions of this network.
	var version hdVersion
	copy(version[:], payload[0:4])
	if !hasVersion(accepted, version) {
		switch {
		case hasVersion(privateVersions, version):
			return k, errors.New("the extended key is a private key; only extended public keys are accepted")
		case hasVersion(mainnetPublicVersions, version), hasVersion(testnetPublicVersions, version):
			return k, errors.New("the extended key is for another network")
		default:
			return k, errors.New("the extended key's version is not an accepted extended public key version")
		}
	}

	// The key data: a compressed point on the curve. A leading 0x00 is
	// private key data, refused whatever the version says.
	keyData := payload[45:78]
	switch keyData[0] {
	case 0x02, 0x03:
	case 0x00:
		return k, errors.New("the extended key holds private key data; only extended public keys are accepted")
	default:
		return k, errors.New("the extended key's key data is not a compressed public key")
	}
	if _, err := btcec.ParsePubKey(keyData); err != nil {
		// Not wrapped: the library's error text can carry the coordinate.
		return k, errors.New("the extended key's public key is not a point on secp256k1")
	}

	// A master key (depth 0) has no parent and no child number.
	depth := payload[4]
	parentFingerprint := binary.BigEndian.Uint32(payload[5:9])
	childNumber := binary.BigEndian.Uint32(payload[9:13])
	if depth == 0 && (parentFingerprint != 0 || childNumber != 0) {
		return k, errors.New("the extended key has depth 0 but a parent fingerprint or child number")
	}

	k.depth = depth
	copy(k.node.chainCode[:], payload[13:45])
	copy(k.node.pubKey[:], keyData)
	return k, nil
}

var (
	errHardenedStep = errors.New("a hardened step cannot be derived from a public key")
	errInvalidChild = errors.New("BIP-32 marks this child key invalid; another index is needed")
)

// child is BIP-32's CKDpub((K, c), i) for a non-hardened i:
//
//	I = HMAC-SHA512(Key = c, Data = serP(K) ‖ ser32(i))
//	K_i = point(parse256(I_L)) + K,  c_i = I_R
//
// and the child is invalid if parse256(I_L) >= n or K_i is the point at
// infinity. It is written out rather than taken from hdkeychain.Derive,
// which does not check K_i for the point at infinity.
func (p *hdNode) child(i uint32) (hdNode, error) {
	if i >= hardenedKeyStart {
		return hdNode{}, errHardenedStep
	}
	var data [compressedKeyLen + 4]byte
	copy(data[:compressedKeyLen], p.pubKey[:])
	binary.BigEndian.PutUint32(data[compressedKeyLen:], i)
	mac := hmac.New(sha512.New, p.chainCode[:])
	mac.Write(data[:])
	sum := mac.Sum(nil)

	var il btcec.ModNScalar
	if overflow := il.SetByteSlice(sum[:32]); overflow {
		return hdNode{}, errInvalidChild
	}
	parent, err := btcec.ParsePubKey(p.pubKey[:])
	if err != nil {
		// Not reached: every node is checked or derived on the curve.
		return hdNode{}, errInvalidChild
	}
	var parentJ, ilG, childJ btcec.JacobianPoint
	parent.AsJacobian(&parentJ)
	btcec.ScalarBaseMultNonConst(&il, &ilG)
	btcec.AddNonConst(&ilG, &parentJ, &childJ)
	if (childJ.X.IsZero() && childJ.Y.IsZero()) || childJ.Z.IsZero() {
		return hdNode{}, errInvalidChild
	}
	childJ.ToAffine()

	var c hdNode
	copy(c.chainCode[:], sum[32:])
	copy(c.pubKey[:], btcec.NewPublicKey(&childJ.X, &childJ.Y).SerializeCompressed())
	return c, nil
}
