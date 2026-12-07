package cli

// Spec §7 B-30: the cut-off rules of §2.3.1 as one function.
//
// SPEC-AMBIGUITY: B-30 names the function only by example ("例
// cli.looksCutOff") and gives no signature. It is taken to be
//
//	func looksCutOff(k, nbytes int, fallback, valid bool) bool
//
// k: the line's length in characters (runes); nbytes: its length in bytes;
// fallback: the line was read in the canonical-mode fallback (§2.3 item 12);
// valid: the item's result was Valid (signature) or matched (answer).
// T1–T3 (k >= 4,096) hold in every mode and do not depend on the result;
// T4 holds only in the fallback mode. The T1–T3 boundaries are also tested
// through Run (TestRunCutOffBoundaries); T4 can only be reached here, because
// Run cannot be made to take the fallback.

import "testing"

func TestLooksCutOff(t *testing.T) {
	cases := []struct {
		name     string
		k, bytes int
		fallback bool
		valid    bool
		want     bool
	}{
		{"T1-T3: 4,095 characters", 4095, 4095, false, false, false},
		{"T1-T3: 4,096 characters", 4096, 4096, false, false, true},
		{"T1-T3: 4,096 characters, valid", 4096, 4096, false, true, true},
		{"T1-T3: 4,096 three-byte characters", 4096, 12288, false, false, true},
		{"T1-T3: 4,095 three-byte characters", 4095, 12285, false, false, false},
		{"T1-T3: 65,536 characters", 65536, 65536, false, false, true},
		{"T1-T3 in the fallback: 4,096", 4096, 4096, true, true, true},

		{"T4: 999 bytes, not valid", 999, 999, true, false, false},
		{"T4: 1,000 bytes, not valid", 1000, 1000, true, false, true},
		{"T4: 1,000 bytes, valid", 1000, 1000, true, true, false},
		{"T4: 1,023 bytes, not valid", 1023, 1023, true, false, true},
		{"T4 counts bytes: 334 three-byte characters (1,002 bytes)", 334, 1002, true, false, true},
		{"T4 counts bytes: 333 three-byte characters (999 bytes)", 333, 999, true, false, false},
		{"T4 only in the fallback: 1,000 bytes, not valid", 1000, 1000, false, false, false},
		{"T4 only in the fallback: 2,000 bytes, not valid", 2000, 2000, false, false, false},
	}
	for _, c := range cases {
		if got := looksCutOff(c.k, c.bytes, c.fallback, c.valid); got != c.want {
			t.Errorf("%s: looksCutOff(%d, %d, %v, %v) = %v, want %v", c.name, c.k, c.bytes, c.fallback, c.valid, got, c.want)
		}
	}
}
