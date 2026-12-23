package main

// The README for --answer: run without flags the tool asks three questions,
// --answer asks the fourth, and nothing says the fourth question can be
// skipped with Enter.

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"koinvote/cli"
)

func readme(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// section is the part of the README under heading, up to the next heading
// of the same level.
func section(t *testing.T, text, heading string) string {
	t.Helper()
	_, s, ok := strings.Cut(text, "\n"+heading+"\n")
	if !ok {
		t.Fatalf("README has no %q", heading)
	}
	if i := strings.Index(s, "\n## "); i >= 0 {
		s = s[:i]
	}
	return s
}

// No sentence of the README says the fourth question is optional or can be
// skipped with Enter, and no prompt shown in it says so.
func TestReadmeFourthQuestionNotSkippable(t *testing.T) {
	text := readme(t)
	for _, prompt := range []string{"Answer text (optional, press Enter to skip):", "SHA-256 preimage (optional, press Enter to skip):"} {
		if strings.Contains(text, prompt) {
			t.Errorf("README still shows the prompt %q", prompt)
		}
	}
	flat := strings.Join(strings.Fields(text), " ")
	for _, s := range regexp.MustCompile(`[.:]\s`).Split(flat, -1) {
		l := strings.ToLower(s)
		if strings.Contains(l, "skip") && strings.Contains(l, "enter") || strings.Contains(l, "fourth") && strings.Contains(l, "optional") {
			t.Errorf("README says the fourth question can be skipped: %q", s)
		}
	}
}

// The fourth question is asked only with --answer: no sentence of the README
// says it is asked (in receipt mode, say) without naming --answer.
func TestReadmeFourthAskedOnlyWithAnswer(t *testing.T) {
	flat := strings.Join(strings.Fields(readme(t)), " ")
	asked := regexp.MustCompile(`(?i)\bfourth (question|one) (is|gets) asked\b|\basks? (for )?the fourth\b`)
	for _, s := range regexp.MustCompile(`[.:;]\s`).Split(flat, -1) {
		if asked.MatchString(s) && !strings.Contains(s, "--answer") {
			t.Errorf("README says the fourth question is asked, without --answer: %q", s)
		}
	}
}

// README names the flag, and its first example of a run without flags, under
// Usage, asks for the address, the plaintext and the signature only.
func TestReadmeUsageAsksThree(t *testing.T) {
	text := readme(t)
	if !strings.Contains(text, "`--answer`") {
		t.Error("README does not name `--answer`")
	}
	usage := section(t, text, "## Usage")
	_, run, ok := strings.Cut(usage, "```\n$ ./verify-reply\n")
	if !ok {
		t.Fatal("README's Usage shows no run of ./verify-reply without flags")
	}
	asked, _, _ := strings.Cut(run, "\n\n")
	for _, p := range []string{"Bitcoin address: ", "Plaintext: ", "Signature: "} {
		if !strings.Contains(asked, "\n"+p) && !strings.HasPrefix(asked, p) {
			t.Errorf("README's run without flags does not ask %q:\n%s", p, asked)
		}
	}
	for _, p := range []string{"Answer text", "SHA-256 preimage"} {
		if strings.Contains(asked, p) {
			t.Errorf("README's run without flags asks %q:\n%s", p, asked)
		}
	}

	// What it prints: the verdict, once, and the signature's line, which a
	// terminal shows broken at spaces (its further rows indented); nothing
	// about the answer.
	_, result, _ := strings.Cut(run, "\n\n")
	result, _, _ = strings.Cut(result, "```")
	var shown []string
	for _, l := range strings.Split(strings.TrimSuffix(result, "\n"), "\n") {
		if n := len(shown); n > 0 && strings.HasPrefix(l, "  ") {
			shown[n-1] += " " + strings.TrimLeft(l, " ")
			continue
		}
		shown = append(shown, l)
	}
	want := []string{"Verification passed.", "Signature: valid. This address is a 2-of-3 multisig; the signature contains 2 valid signatures over exactly this plaintext."}
	if strings.Join(shown, "\n") != strings.Join(want, "\n") {
		t.Errorf("README's run without flags prints, its rows joined back,\n%s\nwant\n%s", strings.Join(shown, "\n"), strings.Join(want, "\n"))
	}
}

// No example in the README tells to run again with --answer (no result
// does), and the README does not say without a condition that the last line
// is the verdict again: by hand, with the result on a terminal whose width
// the tool finds, the verdict is repeated last only under a result that
// shows text the tool did not write. It gives the Note a narrow window then
// shows after a verdict printed once.
func TestReadmeVerdictOnceByHand(t *testing.T) {
	flat := strings.Join(strings.Fields(readme(t)), " ")
	for _, gone := range []string{
		"To check the answer too, run again with --answer.",
		"The first line and the last line of what it prints are the verdict, the same sentence twice: read the verdict there, whatever the lines between hold.",
		"The verdict is printed again as the last line, so the line left at the bottom of the screen is always the tool's.",
		"The first line is the verdict, the lines under it say what each check found, and the last line is the verdict again.",
	} {
		if strings.Contains(flat, gone) {
			t.Errorf("README still says %q", gone)
		}
	}
	for _, note := range []string{
		"Note: this window is narrower than 80 columns, so long lines wrap. The first line is the result.",
		"Note: this window is narrower than 80 columns, so long lines wrap. The first and the last line are the result.",
	} {
		if !strings.Contains(flat, note) {
			t.Errorf("README does not give the Note %q", note)
		}
	}
}

// The README's changes in 1.2.1 name --answer, the lines about the answer
// that a result by hand leaves out (the Plaintext line), and the verdict
// printed once (the last line).
func TestReadmeChangesIn121(t *testing.T) {
	changes := section(t, readme(t), "## Changes in 1.2.1")
	lower := strings.ToLower(strings.Join(strings.Fields(changes), " "))
	if !strings.Contains(changes, "--answer") || !(strings.Contains(lower, "plaintext:") || strings.Contains(lower, "plaintext line")) || !strings.Contains(lower, "last line") {
		t.Errorf("Changes in 1.2.1 do not name --answer, the Plaintext line and the last line:\n%s", changes)
	}
}

// sentences splits text, its white space made single spaces, at the end of
// each sentence or clause (". ", ": ", "; ").
func sentences(text string) []string {
	flat := strings.Join(strings.Fields(text), " ")
	return regexp.MustCompile(`[.:;]\s`).Split(flat, -1)
}

// The Usage section says, in one sentence, what is read of what is pasted
// into the questions: a fourth line (the answer) pasted with the other three
// is not read.
func TestReadmeUsageSaysOnlyTheThreeAreRead(t *testing.T) {
	usage := section(t, readme(t), "## Usage")
	notRead := regexp.MustCompile(`(?i)\b(not read|never read|ignored|not used|unread|discarded|dropped)\b`)
	for _, s := range regexp.MustCompile(`\.\s`).Split(strings.Join(strings.Fields(usage), " "), -1) {
		l := strings.ToLower(s)
		if strings.Contains(l, "past") && strings.Contains(l, "fourth") && notRead.MatchString(s) {
			return
		}
	}
	t.Error("README's Usage has no sentence saying that a fourth line pasted into the questions with the other three is not read")
}

// The README's changes in 1.2.1 say that in receipt mode the receipt's
// address and plaintext are shown on the terminal first.
func TestReadmeChangesShowTheReceiptsReply(t *testing.T) {
	changes := section(t, readme(t), "## Changes in 1.2.1")
	var items []string
	for _, l := range strings.Split(changes, "\n") {
		switch {
		case strings.HasPrefix(l, "- "):
			items = append(items, l)
		case strings.HasPrefix(l, "  ") && len(items) > 0:
			items[len(items)-1] += " " + strings.TrimSpace(l)
		}
	}
	for _, it := range items {
		l := strings.ToLower(it)
		if strings.Contains(l, "receipt") && strings.Contains(l, "address") && strings.Contains(l, "plaintext") && regexp.MustCompile(`\b(show|shows|shown|display|displays|displayed|print|prints|printed)\b`).MatchString(l) {
			return
		}
	}
	t.Errorf("Changes in 1.2.1 have no item saying that the receipt's address and plaintext are shown:\n%s", changes)
}

// "Try it first" says nothing that is false for one of the eight examples:
// not that every file holds the answer, nor that read from a file the answer
// is checked, when an example's run prints "Answer: not checked." (its
// fourth line is empty). A sentence that says so must name such an example
// or say when the answer is checked.
func TestReadmeTryItFirstHoldsForEveryExample(t *testing.T) {
	entries, err := os.ReadDir("examples")
	if err != nil {
		t.Fatal(err)
	}
	var unchecked []string
	for _, e := range entries {
		f, err := os.Open(filepath.Join("examples", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		cli.Run(cli.BuildInfo{Version: toolVersion}, nil, f, &out, &errb)
		f.Close()
		if strings.Contains(out.String(), "\nAnswer: not checked.\n") {
			unchecked = append(unchecked, e.Name())
		}
	}
	if len(unchecked) == 0 {
		t.Log("every example checks its answer: nothing to check")
		return
	}
	every := regexp.MustCompile(`(?i)\b(each|every|all)\b`)
	checked := regexp.MustCompile(`(?i)\banswer is (also )?checked\b|\bchecks the answer\b|\banswer,? too\b`)
	qualifiers := append([]string{"not checked", "empty", "no answer", "without an answer", "without the answer", "some", "most", "except", "but for", "if ", "when ", "where "}, unchecked...)
	for _, s := range sentences(section(t, readme(t), "## Try it first")) {
		l := strings.ToLower(s)
		if !strings.Contains(l, "answer") || !(every.MatchString(s) || checked.MatchString(s)) {
			continue
		}
		qualified := false
		for _, q := range qualifiers {
			qualified = qualified || strings.Contains(l, strings.ToLower(q))
		}
		if !qualified {
			t.Errorf("README's Try it first says %q, which is false for %q: its answer is not checked", s, unchecked)
		}
	}
}
