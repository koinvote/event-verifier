package multisig_test

// Multisig spec 7.5 F: WalletKey.OriginPath has at most 10 steps (not
// counting the leading "m"); more is ErrDescriptorInvalid. Written before
// the implementation, from the spec only.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chaincfg"

	"koinvote/internal/pkg/multisig"
)

// wtOriginPath is "m" followed by n steps, numbered from 4170 so the path
// is easy to spot in error text. style: "" (no marker), "'", "h", or
// "mixed" (', h and none in turn).
func wtOriginPath(n int, style string) string {
	var b strings.Builder
	b.WriteString("m")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "/%d", 4170+i)
		switch style {
		case "'", "h":
			b.WriteString(style)
		case "mixed":
			b.WriteString([]string{"'", "h", ""}[i%3])
		}
	}
	return b.String()
}

var wtOriginStyles = []string{"", "'", "h", "mixed"}

func TestDeriveWalletOriginPathOfTenStepsIsAccepted(t *testing.T) {
	for _, style := range wtOriginStyles {
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			for i := 0; i < 3; i++ {
				origin := wtOriginPath(10, style)
				ctx := fmt.Sprintf("key %d origin %q on %s", i, origin, net.Name)
				w := wtWithKey(t, net, i, func(k *multisig.WalletKey) { k.OriginPath = origin })
				dw := wtDeriveAndCheck(t, ctx, w, net)
				want := wtFullPath(origin, w.Keys[i].ChildPath)
				found := false
				for _, k := range dw.Keys {
					if k.FullPath == want {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: no derived key has FullPath %q", ctx, want)
				}
				if _, err := multisig.BindWallet(w, dw.Address, net); err != nil {
					t.Errorf("%s: BindWallet: %v", ctx, err)
				}
			}
		}
	}
	// The largest index on every one of the ten steps.
	origin := "m" + strings.Repeat("/2147483647'", 10)
	w := wtWithKey(t, wtMain, 0, func(k *multisig.WalletKey) { k.OriginPath = origin })
	wtDeriveAndCheck(t, "ten steps of 2147483647'", w, wtMain)
}

func TestDeriveWalletOriginPathOfElevenStepsIsRefused(t *testing.T) {
	scripts := map[*chaincfg.Params][]byte{}
	for _, net := range []*chaincfg.Params{wtMain, wtTest} {
		scripts[net] = wtExpect(t, wtBase(t, net), net).script
	}
	paths := []string{"m" + strings.Repeat("/2147483647'", 11), "m" + strings.Repeat("/0", 11), wtOriginPath(12, "'"), wtOriginPath(30, "")}
	for _, style := range wtOriginStyles {
		paths = append(paths, wtOriginPath(11, style))
	}
	for _, origin := range paths {
		for _, net := range []*chaincfg.Params{wtMain, wtTest} {
			for i := 0; i < 3; i++ {
				ctx := fmt.Sprintf("key %d origin %q on %s", i, origin, net.Name)
				w := wtWithKey(t, net, i, func(k *multisig.WalletKey) { k.OriginPath = origin })
				dw, err := multisig.DeriveWallet(w, net)
				wtCheckClass(t, "DeriveWallet: "+ctx, dw, err, multisig.ErrDescriptorInvalid)
				var l wtLeak
				l.addWallet(w)
				l.addScriptAndAddresses(t, scripts[net], net)
				l.check(t, "DeriveWallet: "+ctx, err)

				address := wtExpectedAddress(t, multisig.P2WSH, scripts[net], net)
				dw, err = multisig.BindWallet(w, address, net)
				wtCheckClass(t, "BindWallet: "+ctx, dw, err, multisig.ErrDescriptorInvalid)
				l.check(t, "BindWallet: "+ctx, err)
			}
		}
	}
}
