package multisig

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
)

// The wallet check (specs/multisig-wallet-derivation.md): the browser sends
// the whole wallet, every signer's extended public key and the non-hardened
// path from it to the key in the script. DeriveWallet derives the script and
// its address from that, and the wallet hash the multisig request flow files
// requests under. Nothing here keeps, logs or returns the extended keys.

// WalletKey is one signer's key as the browser sends it.
type WalletKey struct {
	// XPub is a Base58Check extended PUBLIC key. Accepted versions: xpub,
	// ypub, zpub, Ypub and Zpub on mainnet; tpub, upub, vpub, Upub and Vpub
	// on the test networks. The version selects only the network; it never
	// changes the script type.
	XPub string
	// Fingerprint is the signer's master key fingerprint, exactly 8 lowercase
	// hex characters. It is carried into the PSBT so that the device
	// recognises its key, and is not part of the wallet hash.
	Fingerprint string
	// OriginPath is the path of XPub from the master key, such as
	// "m/48'/0'/0'/2'" (h or ' marks a hardened step). It may be empty;
	// otherwise it starts with "m" and has at most 10 steps, every one below
	// 2^31. Carried into the PSBT, not part of the wallet hash, not checked
	// against XPub.
	OriginPath string
	// ChildPath are the 1 to 10 non-hardened steps from XPub to the key in
	// the script.
	ChildPath []uint32
}

// InternalKey is the internal key of a P2TR wallet, tr(K, multi_a(...)):
// exactly one of XPub and XOnly.
type InternalKey struct {
	// XPub is an extended public key under the same versions and checks as
	// WalletKey.XPub. It is derived along ChildPath for every address, like
	// a leaf key; no fingerprint or origin path is taken.
	XPub string
	// ChildPath are the 1 to 10 non-hardened steps from XPub to the internal
	// key of the address; only with XPub.
	ChildPath []uint32
	// XOnly is a 32-byte x-only public key, the internal key of every
	// address; only without XPub.
	XOnly []byte
}

// Wallet is a whole m-of-n multisig wallet as the browser sends it.
type Wallet struct {
	ScriptType ScriptType // P2WSH, P2SHP2WSH, P2SH or P2TR
	M          int        // signatures required
	// Sorted: true for sortedmulti (BIP-67 order) or sortedmulti_a (x-only
	// keys in byte order); false for multi or multi_a (keys in the order
	// given).
	Sorted bool
	Keys   []WalletKey
	// InternalKey is set exactly when ScriptType is P2TR.
	InternalKey *InternalKey
}

// DerivedKey is one key of the derived script.
type DerivedKey struct {
	// PubKey is the 33-byte compressed child key in the script, or for P2TR
	// its 32-byte x-only key in the leaf.
	PubKey []byte
	// Fingerprint is copied from the input key.
	Fingerprint string
	// FullPath is OriginPath and ChildPath, hardened steps written with ',
	// such as "m/48'/0'/0'/2'/0/5"; ChildPath alone ("0/5") when OriginPath
	// is empty.
	FullPath string
	// InputIndex is the position of this key in Wallet.Keys.
	InputIndex int
}

// DerivedWallet is what DeriveWallet derives from a Wallet.
type DerivedWallet struct {
	// Script is the m-of-n template; it passes ParseTemplate. For P2TR it is
	// the multi_a leaf and passes ParseMultiATemplate.
	Script []byte
	// Address is the standard encoding of the script's address on the
	// network given.
	Address string
	// Keys are the script's keys in script order.
	Keys []DerivedKey
	// WalletHash identifies the wallet across xpub levels, version bytes,
	// fingerprints, origin paths and multi/sortedmulti spellings of the same
	// script (see DeriveWallet). It is not stored as is: see LookupHash.
	WalletHash [32]byte
	// InternalKey is P2TR only: P, the 32-byte x-only internal key of this
	// address.
	InternalKey []byte
	// ControlBlock is P2TR only: the 33-byte control block of the leaf.
	ControlBlock []byte
}

const (
	// maxChildPathSteps is the longest ChildPath accepted.
	maxChildPathSteps = 10

	// maxOriginPathSteps is the longest OriginPath accepted, not counting
	// the leading "m". Real ones have 3 or 4 steps (BIP-45, BIP-48); the cap
	// keeps one request from carrying an unbounded path into the signers
	// column and every response that shows it.
	maxOriginPathSteps = 10

	// walletHashDomain starts the wallet hash preimage.
	walletHashDomain = "koinvote/multisig-lookup/v1"
)

// walletTypeString is the script type as the wallet hash writes it.
func walletTypeString(t ScriptType) (string, bool) {
	switch t {
	case P2WSH:
		return "wsh", true
	case P2SHP2WSH:
		return "sh-wsh", true
	case P2SH:
		return "sh", true
	case P2TR:
		return "tr", true
	}
	return "", false
}

// Wallet hash tail of a P2TR wallet: the form byte of its internal key.
const (
	internalKeyFormXPub  = 0x01 // chain code ‖ compressed key of the node above
	internalKeyFormXOnly = 0x02 // the 32-byte x-only key
)

// DeriveWallet checks a wallet and derives its script, address and wallet
// hash on net.
//
// Every key must be a valid BIP-32 extended public key under one of net's
// accepted versions (an extended private key is refused, whatever its
// version says), with a fingerprint of 8 lowercase hex characters, an origin
// path that is empty or well formed with at most 10 steps, and a ChildPath of
// 1 to 10 non-hardened steps. Each key is derived along its ChildPath with CKDpub; a child BIP-32
// calls invalid is an error, never skipped. There must be 1 to 15 keys,
// 1 <= M <= n, and no two child keys alike. With Sorted the child keys go in
// BIP-67 order, otherwise in the order given; BuildScript writes the
// template, and AddressFromScript gives the address.
//
// The wallet hash is
//
//	SHA-256("koinvote/multisig-lookup/v1" ‖ 0x00 ‖ type ‖ 0x00 ‖ byte(M) ‖ 0x00 ‖ node_1 ‖ … ‖ node_n)
//
// with type "wsh", "sh-wsh" or "sh", and node_i the chain code (32 bytes) and
// compressed public key (33 bytes) of the node one level above the i-th
// script key, that is the extended key derived along ChildPath[:len-1]. So
// an account xpub with path 0/5 and the xpub one level below with path 5
// give the same hash, as do version bytes, fingerprints, origin paths and a
// multi that lists the keys in sorted order.
//
// A P2TR wallet, tr(K, multi_a(...)) or tr(K, sortedmulti_a(...)), must
// carry an InternalKey, and no other type may. The leaf keys are checked and
// derived as above; the leaf holds their x-only keys (the compressed key
// without its first byte), which must all differ, in byte order with Sorted
// and in the order given otherwise; BuildMultiAScript writes the leaf. The
// internal key is either an extended key, checked like a leaf key (without
// fingerprint and origin path) and derived along its own ChildPath, or a
// 32-byte x-only key used as it is; it may equal a leaf key. TaprootCommit
// gives the output key and control block, and the address is the output
// key's. Its wallet hash is
//
//	SHA-256("koinvote/multisig-lookup/v1" ‖ 0x00 ‖ "tr" ‖ 0x00 ‖ byte(M) ‖ 0x00 ‖ node_1 ‖ … ‖ node_n ‖ 0x00 ‖ IK)
//
// with node_i as above in leaf order, and IK either 0x01 ‖ chain code ‖
// compressed key of the node one level above the internal key (an extended
// internal key), or 0x02 ‖ the x-only key. The form byte keeps the two
// spellings of the same internal key apart. The hash of the three other
// types has no tail and is unchanged.
//
// Errors: ErrUnsupportedScriptType for a script type other than the four;
// ErrTooManyKeys (with ErrTemplateInvalid, as everywhere in this package) for
// more than 15 keys; ErrDescriptorInvalid for everything else about the
// wallet. No error text contains a key, fingerprint, path, script or
// address. A nil or unknown net is an unclassified error.
//
// DeriveWallet does not modify w, and is safe for concurrent use.
func DeriveWallet(w Wallet, net *chaincfg.Params) (*DerivedWallet, error) {
	if net == nil {
		return nil, errors.New("multisig: no network parameters given")
	}
	versions, ok := extendedPublicVersions(net)
	if !ok {
		return nil, fmt.Errorf("multisig: no extended public key versions are accepted on %s", net.Name)
	}
	typeString, ok := walletTypeString(w.ScriptType)
	if !ok {
		// The type is not echoed: it came from the request.
		return nil, fmt.Errorf("%w: the wallet's script type is not p2wsh, p2sh-p2wsh, p2sh or p2tr", ErrUnsupportedScriptType)
	}
	taproot := w.ScriptType == P2TR
	switch {
	case taproot && w.InternalKey == nil:
		return nil, fmt.Errorf("%w: a p2tr wallet needs an internal key", ErrDescriptorInvalid)
	case !taproot && w.InternalKey != nil:
		return nil, fmt.Errorf("%w: only a p2tr wallet has an internal key", ErrDescriptorInvalid)
	}

	// Key count and M, before anything is parsed or derived.
	n := len(w.Keys)
	if n > MaxKeys {
		return nil, fmt.Errorf("%w: %w: the wallet has %d keys", ErrTemplateInvalid, ErrTooManyKeys, n)
	}
	if n == 0 {
		return nil, fmt.Errorf("%w: the wallet has no keys", ErrDescriptorInvalid)
	}
	if w.M < 1 || w.M > n {
		return nil, fmt.Errorf("%w: cannot require %d signatures from %d keys", ErrDescriptorInvalid, w.M, n)
	}

	// Check every key, the internal key last, before deriving any.
	checked := make([]checkedKey, n)
	for i, k := range w.Keys {
		c, err := checkWalletKey(k, versions)
		if err != nil {
			return nil, fmt.Errorf("%w: key %d: %v", ErrDescriptorInvalid, i, err)
		}
		checked[i] = c
	}
	var ik checkedInternalKey
	if taproot {
		var err error
		if ik, err = checkInternalKey(*w.InternalKey, versions); err != nil {
			return nil, fmt.Errorf("%w: internal key: %v", ErrDescriptorInvalid, err)
		}
	}

	// Derive: the script key, and the node one level above it. The script
	// holds the compressed key, or for P2TR its x-only key.
	parents := make([]hdNode, n)
	children := make([][]byte, n)
	for i := range checked {
		parent, child, err := derivePath(checked[i].xpub.node, checked[i].childPath)
		if err != nil {
			return nil, fmt.Errorf("%w: key %d: %v", ErrDescriptorInvalid, i, err)
		}
		parents[i] = parent
		if taproot {
			children[i] = append([]byte(nil), child[1:]...)
		} else {
			children[i] = append([]byte(nil), child[:]...)
		}
	}
	// No key twice. For P2TR the x-only keys are compared: two children with
	// the same x and opposite y are the same leaf key.
	seen := make(map[string]int, n)
	for i, c := range children {
		if j, dup := seen[string(c)]; dup {
			return nil, fmt.Errorf("%w: keys %d and %d derive the same public key", ErrDescriptorInvalid, j, i)
		}
		seen[string(c)] = i
	}

	// Script order: byte order of the script keys for sortedmulti (BIP-67)
	// and sortedmulti_a (BIP-387), the input order for multi and multi_a.
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	if w.Sorted {
		sort.Slice(order, func(a, b int) bool {
			return bytes.Compare(children[order[a]], children[order[b]]) < 0
		})
	}

	scriptKeys := make([][]byte, n)
	keys := make([]DerivedKey, n)
	h := sha256.New()
	io.WriteString(h, walletHashDomain)
	h.Write([]byte{0x00})
	io.WriteString(h, typeString)
	h.Write([]byte{0x00, byte(w.M), 0x00})
	for pos, i := range order {
		scriptKeys[pos] = children[i]
		keys[pos] = DerivedKey{
			PubKey:      append([]byte(nil), children[i]...),
			Fingerprint: w.Keys[i].Fingerprint,
			FullPath:    checked[i].fullPath,
			InputIndex:  i,
		}
		h.Write(parents[i].chainCode[:])
		h.Write(parents[i].pubKey[:])
	}

	if !taproot {
		script, err := BuildScript(w.M, scriptKeys)
		if err != nil {
			return nil, err
		}
		addr, err := AddressFromScript(w.ScriptType, script, net)
		if err != nil {
			return nil, err
		}
		dw := &DerivedWallet{
			Script:  script,
			Address: addr.EncodeAddress(),
			Keys:    keys,
		}
		h.Sum(dw.WalletHash[:0])
		return dw, nil
	}

	// P2TR: the internal key of this address and its part of the hash.
	internalKey, err := ik.derive(h)
	if err != nil {
		return nil, fmt.Errorf("%w: internal key: %v", ErrDescriptorInvalid, err)
	}
	leaf, err := BuildMultiAScript(w.M, scriptKeys)
	if err != nil {
		return nil, err
	}
	commit, err := TaprootCommit(internalKey, leaf)
	if err != nil {
		// For a wallet this is a description that cannot be used: the
		// wallet's class, not the cause's.
		return nil, fmt.Errorf("%w: the internal key and the leaf give no taproot output", ErrDescriptorInvalid)
	}
	addr, err := btcutil.NewAddressTaproot(commit.OutputKey, net)
	if err != nil {
		return nil, fmt.Errorf("multisig: taproot address on %s: %v", net.Name, err)
	}
	dw := &DerivedWallet{
		Script:       leaf,
		Address:      addr.EncodeAddress(),
		Keys:         keys,
		InternalKey:  commit.InternalKey,
		ControlBlock: commit.ControlBlock,
	}
	h.Sum(dw.WalletHash[:0])
	return dw, nil
}

// BindWallet is DeriveWallet, and then requires the derived address to be
// exactly address (the standard encoding, compared as a string); anything
// else is ErrAddressMismatch. A wallet DeriveWallet refuses keeps its error.
// A P2TR wallet is bound with BindTaprootAddress (leaf and control block),
// the others with BindAddress.
func BindWallet(w Wallet, address string, net *chaincfg.Params) (*DerivedWallet, error) {
	dw, err := DeriveWallet(w, net)
	if err != nil {
		return nil, err
	}
	if w.ScriptType == P2TR {
		if _, err := BindTaprootAddress(address, dw.Script, dw.ControlBlock, net); err != nil {
			return nil, err
		}
		return dw, nil
	}
	if _, err := BindAddress(address, w.ScriptType, dw.Script, net); err != nil {
		return nil, err
	}
	return dw, nil
}

// LookupHash is the value the multisig request table stores for a wallet,
// an event and an address: SHA-256(walletHash ‖ eventID ‖ address), the
// strings as their bytes, with no separators or lengths. Each (event,
// address) gets its own value, so the stored values do not link one wallet's
// addresses or events.
func LookupHash(walletHash [32]byte, eventID, address string) [32]byte {
	h := sha256.New()
	h.Write(walletHash[:])
	io.WriteString(h, eventID)
	io.WriteString(h, address)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// checkedKey is a WalletKey that passed checkWalletKey.
type checkedKey struct {
	xpub      extendedPublicKey
	childPath []uint32 // a copy of WalletKey.ChildPath
	fullPath  string
}

// checkWalletKey checks everything about one key that needs no derivation.
// Its errors are fixed sentences without any of the key's content.
func checkWalletKey(k WalletKey, versions []hdVersion) (checkedKey, error) {
	var c checkedKey
	xpub, err := parseExtendedPublicKey(k.XPub, versions)
	if err != nil {
		return c, err
	}

	if err := checkChildPath(xpub, k.ChildPath); err != nil {
		return c, err
	}

	if !validFingerprint(k.Fingerprint) {
		return c, errors.New("the fingerprint is not 8 lowercase hex characters")
	}
	origin, err := formatOriginPath(k.OriginPath)
	if err != nil {
		return c, err
	}

	c.xpub = xpub
	c.childPath = append([]uint32(nil), k.ChildPath...)
	c.fullPath = fullPath(origin, c.childPath)
	return c, nil
}

// checkChildPath checks the path from an extended key to a script key: 1 to
// 10 steps, none hardened, and no deeper than BIP-32 depth 255.
func checkChildPath(xpub extendedPublicKey, path []uint32) error {
	if len(path) == 0 {
		return errors.New("there is no path from the extended key to the script key")
	}
	if len(path) > maxChildPathSteps {
		return fmt.Errorf("the path from the extended key has %d steps; at most %d are accepted", len(path), maxChildPathSteps)
	}
	for j, s := range path {
		if s >= hardenedKeyStart {
			return fmt.Errorf("step %d of the path from the extended key is hardened", j)
		}
	}
	if int(xpub.depth)+len(path) > maxDepth {
		return fmt.Errorf("the path from the extended key goes deeper than BIP-32 depth %d", maxDepth)
	}
	return nil
}

// checkedInternalKey is an InternalKey that passed checkInternalKey: an
// extended key and its path, or an x-only key.
type checkedInternalKey struct {
	xpub      extendedPublicKey
	childPath []uint32 // a copy of InternalKey.ChildPath; nil for an x-only key
	xOnly     []byte   // a copy of InternalKey.XOnly; nil for an extended key
}

// checkInternalKey checks a P2TR wallet's internal key: exactly one of XPub
// and XOnly; an x-only key is 32 bytes, a valid x-only point and has no
// path; an extended key passes the checks of a leaf key that need no
// fingerprint or origin path. Its errors are fixed sentences without any of
// the key's content.
func checkInternalKey(k InternalKey, versions []hdVersion) (checkedInternalKey, error) {
	var c checkedInternalKey
	hasXPub, hasXOnly := k.XPub != "", len(k.XOnly) != 0
	switch {
	case hasXPub && hasXOnly:
		return c, errors.New("it is given both as an extended key and as an x-only key")
	case !hasXPub && !hasXOnly:
		return c, errors.New("it is given neither as an extended key nor as an x-only key")
	case hasXOnly:
		if len(k.ChildPath) != 0 {
			return c, errors.New("an x-only key takes no path")
		}
		if len(k.XOnly) != xOnlyKeyLen {
			return c, fmt.Errorf("the x-only key is %d bytes, not 32", len(k.XOnly))
		}
		if _, err := schnorr.ParsePubKey(k.XOnly); err != nil {
			// Not wrapped: the library's error text can carry the coordinate.
			return c, errors.New("the x-only key is not a point on secp256k1")
		}
		c.xOnly = append([]byte(nil), k.XOnly...)
		return c, nil
	}
	xpub, err := parseExtendedPublicKey(k.XPub, versions)
	if err != nil {
		return c, err
	}
	if err := checkChildPath(xpub, k.ChildPath); err != nil {
		return c, err
	}
	c.xpub = xpub
	c.childPath = append([]uint32(nil), k.ChildPath...)
	return c, nil
}

// derive returns the x-only internal key of the address and writes the
// internal key's part of the wallet hash to h: 0x00, then 0x01 ‖ chain code
// ‖ compressed key of the node one level above it (an extended key), or
// 0x02 ‖ the x-only key.
func (c checkedInternalKey) derive(h io.Writer) ([]byte, error) {
	h.Write([]byte{0x00})
	if c.xOnly != nil {
		h.Write([]byte{internalKeyFormXOnly})
		h.Write(c.xOnly)
		return append([]byte(nil), c.xOnly...), nil
	}
	parent, child, err := derivePath(c.xpub.node, c.childPath)
	if err != nil {
		return nil, err
	}
	h.Write([]byte{internalKeyFormXPub})
	h.Write(parent.chainCode[:])
	h.Write(parent.pubKey[:])
	return append([]byte(nil), child[1:]...), nil
}

// derivePath walks path (non-empty, non-hardened) from root with CKDpub and
// returns the node one level above the final key, and the final key.
func derivePath(root hdNode, path []uint32) (parent hdNode, child [compressedKeyLen]byte, err error) {
	node := root
	for j, s := range path {
		parent = node
		if node, err = parent.child(s); err != nil {
			return hdNode{}, child, fmt.Errorf("step %d of the path from the extended key: %v", j, err)
		}
	}
	return parent, node.pubKey, nil
}

// validFingerprint: exactly 8 characters, each 0-9 or a-f.
func validFingerprint(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// formatOriginPath checks an origin path and writes it with ' for hardened
// steps and the indexes in plain decimal: "" stays "", otherwise "m" and then
// "/<index>" with an optional h or ' for each of at most 10 steps, every
// index below 2^31. Its errors say what is wrong without repeating the path.
func formatOriginPath(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	parts := strings.Split(s, "/")
	if parts[0] != "m" {
		return "", errors.New(`the origin path does not start with "m"`)
	}
	if steps := len(parts) - 1; steps > maxOriginPathSteps {
		return "", fmt.Errorf("the origin path has %d steps; at most %d are accepted", steps, maxOriginPathSteps)
	}
	var b strings.Builder
	b.WriteString("m")
	for j, p := range parts[1:] {
		hardened := false
		if last := len(p) - 1; last >= 0 && (p[last] == '\'' || p[last] == 'h') {
			hardened = true
			p = p[:last]
		}
		if p == "" {
			return "", fmt.Errorf("step %d of the origin path has no index", j)
		}
		var v uint64
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return "", fmt.Errorf("step %d of the origin path is not a decimal index", j)
			}
			v = v*10 + uint64(p[i]-'0')
			if v >= hardenedKeyStart {
				return "", fmt.Errorf("step %d of the origin path is 2^31 or more", j)
			}
		}
		b.WriteByte('/')
		b.WriteString(strconv.FormatUint(v, 10))
		if hardened {
			b.WriteByte('\'')
		}
	}
	return b.String(), nil
}

// fullPath is the formatted origin path followed by the child path, or the
// child path alone when there is no origin path.
func fullPath(origin string, childPath []uint32) string {
	var b strings.Builder
	b.WriteString(origin)
	for j, s := range childPath {
		if j > 0 || origin != "" {
			b.WriteByte('/')
		}
		b.WriteString(strconv.FormatUint(uint64(s), 10))
	}
	return b.String()
}
