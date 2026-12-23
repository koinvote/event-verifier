//go:build darwin || linux

package cli_test

// Off a terminal nothing changes: when neither stdin nor stdout is a
// terminal (a file, a pipe, another program), the tool prints on stdout and
// stderr what release 1.2.0 prints for the same input and flags, and exits
// with the same status, byte for byte. Only --version (which names 1.2.1)
// and the usage text (which lists --answer) differ, and runs with --answer,
// which 1.2.0 does not have. The same holds on a terminal whose width cannot
// be found: there the tool breaks no line of its own.

import (
	"strings"
	"testing"
)

// printsUsageOrVersion reports whether a run of release 1.2.0 printed the
// usage text or the version: the outputs this version changes in every run.
func printsUsageOrVersion(args []string, ref outcome) bool {
	return isVersionRun(args) || strings.Contains(ref.stdout, usageHead) || strings.Contains(ref.stderr, usageHead)
}

func TestOffTerminalOutputIsRelease120s(t *testing.T) {
	ref := buildRelease120(t)
	bin := buildBinary(t)
	cases := unchangedCases(t)
	type pair struct {
		c         compareCase
		got, want outcome
	}
	var same, changed []pair
	for _, c := range cases {
		p := pair{c, runProgram(t, bin, c.args, c.stdin(t)), runProgram(t, ref, c.args, c.stdin(t))}
		if printsUsageOrVersion(c.args, p.want) {
			changed = append(changed, p)
		} else {
			same = append(same, p)
		}
	}
	t.Run("the same output", func(t *testing.T) {
		for _, p := range same {
			sameAsRelease120(t, p.c.name, p.c.args, p.got, p.want)
		}
		t.Logf("%d runs compared with release 1.2.0", len(same))
	})
	t.Run("the version and the usage text", func(t *testing.T) {
		for _, p := range changed {
			sameAsRelease120(t, p.c.name, p.c.args, p.got, p.want)
		}
	})

	// With the fourth line given, --answer changes nothing: the output is
	// what 1.2.0 prints for the same lines.
	t.Run("with --answer and the fourth line", func(t *testing.T) {
		n := 0
		for _, c := range cases {
			ls := strings.Split(c.input, "\n")
			if c.args != nil || c.file != "" || len(ls) < 4 || strings.TrimSpace(strings.TrimSuffix(ls[3], "\r")) == "" {
				continue
			}
			n++
			want := runProgram(t, ref, nil, c.stdin(t))
			got := runProgram(t, bin, []string{"--answer"}, c.stdin(t))
			sameAsRelease120(t, c.name+", with --answer", nil, got, want)
		}
		if n < 20 {
			t.Errorf("only %d inputs with a fourth line were run with --answer", n)
		}
	})
}

// On a terminal that reports no width, with stdin a pipe, the output is
// 1.2.0's too, its colours included.
func TestUnknownWidthOutputIsRelease120s(t *testing.T) {
	ref := buildRelease120(t)
	bin := buildBinary(t)
	var same, changed []func(*testing.T)
	for _, c := range unchangedCases(t) {
		input := c.text(t)
		want := runOnPty(t, ref, 0, c.args, input)
		got := runOnPty(t, bin, 0, c.args, input)
		check := func(t *testing.T) { sameAsRelease120(t, c.name+", on a terminal of no width", c.args, got, want) }
		if printsUsageOrVersion(c.args, want) {
			changed = append(changed, check)
		} else {
			same = append(same, check)
		}
	}
	t.Run("the same output", func(t *testing.T) {
		for _, check := range same {
			check(t)
		}
	})
	t.Run("the version and the usage text", func(t *testing.T) {
		for _, check := range changed {
			check(t)
		}
	})
}
