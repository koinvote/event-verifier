package check

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// ReceiptClass names the receipt line the CLI prints (spec §2.8.3).
type ReceiptClass int

const (
	ReceiptOK           ReceiptClass = iota
	ReceiptNotReceipt                // R-NOT
	ReceiptBadVersion                // R-VER
	ReceiptBadAlg                    // R-ALG
	ReceiptUnknownKID                // R-KID
	ReceiptBadSignature              // R-BADSIG
	ReceiptFieldsDiffer              // R-DIFF
)

// Outcome is Valid for ReceiptOK, NotValid when the server signature or the
// fields are wrong, and CouldNotCheck when the file could not be checked.
func (c ReceiptClass) Outcome() Outcome {
	switch c {
	case ReceiptOK:
		return Valid
	case ReceiptBadSignature, ReceiptFieldsDiffer:
		return NotValid
	default:
		return CouldNotCheck
	}
}

// Receipt holds a receipt's fields as its JSON states them.
type Receipt struct {
	Version, ReceiptID, EventID, Addr, Plaintext, UserSig, Timestamp, KID string
	Alg, Sig, Payload                                                     string
}

// ReceiptResult is the outcome of CheckReceipt.
type ReceiptResult struct {
	Class           ReceiptClass
	Receipt         Receipt // every field that could be read, whatever the class
	UsedOverride    bool    // the key given by the caller was used
	Reason          string  // ReceiptNotReceipt: why
	FirstDifference string  // ReceiptFieldsDiffer: the first field that differs
}

// MaxReceiptBytes is the largest receipt file read (spec §2.6).
const MaxReceiptBytes = 262144

// Reasons a file is not a receipt (spec §2.8.3, R-NOT).
const (
	ReasonNotJSON  = "not JSON"
	ReasonTooLarge = "larger than 262144 bytes"
	ReasonBadSig   = "server_sig.sig is not Base64 of a 64-byte signature"
)

// receiptVersion and receiptAlg are the only ones the backend writes
// (createReceipt, internal/service/reply.go; internal/pkg/receipt_signer).
const (
	receiptVersion = "1.0"
	receiptAlg     = "ed25519"
)

// signedField is one field of the payload the server signs, in its order:
//
//	version=…|receipt_id=…|event_id=…|addr=…|plaintext=…|user_sig=…|timestamp=…|kid=…
type signedField struct {
	name  string
	value func(*Receipt) *string
}

var signedFields = []signedField{
	{"version", func(r *Receipt) *string { return &r.Version }},
	{"receipt_id", func(r *Receipt) *string { return &r.ReceiptID }},
	{"event_id", func(r *Receipt) *string { return &r.EventID }},
	{"addr", func(r *Receipt) *string { return &r.Addr }},
	{"plaintext", func(r *Receipt) *string { return &r.Plaintext }},
	{"user_sig", func(r *Receipt) *string { return &r.UserSig }},
	{"timestamp", func(r *Receipt) *string { return &r.Timestamp }},
	{"kid", func(r *Receipt) *string { return &r.KID }},
}

var serverSigFields = []signedField{
	{"alg", func(r *Receipt) *string { return &r.Alg }},
	{"sig", func(r *Receipt) *string { return &r.Sig }},
	{"payload", func(r *Receipt) *string { return &r.Payload }},
}

// CheckReceipt checks a receipt file (spec §3.7): its shape, its version and
// algorithm, the server's Ed25519 signature over server_sig.payload, and
// that the payload is exactly what the JSON fields make. keys maps a kid to
// its public key; override, when not nil, is used whatever the kid.
//
// The JSON is read with key names matched exactly; unknown fields are
// allowed, and referral_code is not signed and not read.
func CheckReceipt(raw []byte, keys map[string]ed25519.PublicKey, override ed25519.PublicKey) ReceiptResult {
	var res ReceiptResult
	if len(raw) > MaxReceiptBytes {
		res.Class, res.Reason = ReceiptNotReceipt, ReasonTooLarge
		return res
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		// top stays nil for the JSON text null.
		res.Class, res.Reason = ReceiptNotReceipt, ReasonNotJSON
		return res
	}

	// Read every field that is there before naming the first one missing, so
	// the result carries all that could be read.
	missing := ""
	for _, f := range signedFields {
		if !readString(top[f.name], f.value(&res.Receipt)) && missing == "" {
			missing = f.name
		}
	}
	// server_sig must be an object; anything else leaves its three fields
	// unread, and server_sig.alg is then the first one missing.
	var serverSig map[string]json.RawMessage
	if v, ok := top["server_sig"]; ok {
		if err := json.Unmarshal(v, &serverSig); err != nil {
			serverSig = nil
		}
	}
	for _, f := range serverSigFields {
		if !readString(serverSig[f.name], f.value(&res.Receipt)) && missing == "" {
			missing = "server_sig." + f.name
		}
	}
	if missing != "" {
		res.Class, res.Reason = ReceiptNotReceipt, `missing field "`+missing+`"`
		return res
	}

	r := res.Receipt
	if r.Version != receiptVersion {
		res.Class = ReceiptBadVersion
		return res
	}
	if r.Alg != receiptAlg {
		res.Class = ReceiptBadAlg
		return res
	}
	sig, err := base64.StdEncoding.DecodeString(r.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		res.Class, res.Reason = ReceiptNotReceipt, ReasonBadSig
		return res
	}

	key := override
	if key != nil {
		res.UsedOverride = true
	} else if key = keys[r.KID]; key == nil {
		res.Class = ReceiptUnknownKID
		return res
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, []byte(r.Payload), sig) {
		res.Class = ReceiptBadSignature
		return res
	}

	if field := firstDifference(&r); field != "" {
		res.Class, res.FirstDifference = ReceiptFieldsDiffer, field
		return res
	}
	res.Class = ReceiptOK
	return res
}

// readString stores a JSON string in dst and reports whether raw was one.
// A field that is absent, null or of another type is not read.
func readString(raw json.RawMessage, dst *string) bool {
	if len(raw) == 0 || raw[0] != '"' {
		return false
	}
	return json.Unmarshal(raw, dst) == nil
}

// firstDifference rebuilds the signed payload from the JSON fields and, when
// it is not exactly server_sig.payload, names the first field whose
// "name=value" is not where it belongs in the payload (spec §3.7 step 8), or
// "payload" when each is but the whole still differs.
func firstDifference(r *Receipt) string {
	segments := make([]string, len(signedFields))
	for i, f := range signedFields {
		segments[i] = f.name + "=" + *f.value(r)
	}
	if strings.Join(segments, "|") == r.Payload {
		return ""
	}
	last := len(segments) - 1
	for i, seg := range segments {
		var found bool
		switch i {
		case 0:
			found = strings.HasPrefix(r.Payload, seg+"|")
		case last:
			found = strings.HasSuffix(r.Payload, "|"+seg)
		default:
			found = strings.Contains(r.Payload, "|"+seg+"|")
		}
		if !found {
			return signedFields[i].name
		}
	}
	return "payload"
}
