package cli

import (
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// maxShownColumns is the most columns of a value one line holds (answer v2
// spec 6.1 item 3), the closing quote aside (spec 6.6). With the longest
// field name in front of it, a line stays within 80 columns counted by
// displayWidth, which no terminal draws wider: a terminal that wide or
// wider then never folds one, and the text of a value can never reach the
// start of a row, where it could pass for a line of the tool's own.
const maxShownColumns = 60

// maxLineColumns is the width every line that holds text that came in stays
// within (spec 6.6).
const maxLineColumns = 80

// continuationPrefix starts each further line of a value broken by
// wrapShown. Nothing the tool prints otherwise starts with it.
const continuationPrefix = "        | "

// displayWidth is the number of terminal columns s is counted to take
// (answer v2 spec 6.6 rule one): 1 for each printable ASCII character
// (U+0020 to U+007E), 2 for any other. No table: every terminal draws a
// character in at most two columns, so whatever its fonts and settings, no
// line is drawn wider than it is counted. The cost is that lines of other
// text are shorter than they could be.
func displayWidth(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			n++
		} else {
			n += 2
		}
	}
	return n
}

// layout is how wide the lines written to one terminal may be (spec 6.6,
// 6.7 item 2). It is worked out once, at the start, for stdout (the
// result) and for stderr (prompts, echo, usage), and handed down as a value:
// there is no state shared between runs, which tests make at once on
// terminals of different sizes.
type layout struct {
	shownCap  int  // the most columns of a value on one line
	lineCols  int  // a value ends within this many columns of its line
	echoLimit int  // the last column the echo reaches while typing
	narrow    bool // the terminal is narrower than 80 columns: say so

	// ownCols is the most columns a row of the tool's own words takes on a
	// terminal whose width W is known: min(W, 80) - 1, so that a row ends
	// before the last column and the terminal does not fold it. 0 when the
	// output is not a terminal or its width cannot be found: the tool's own
	// lines are then written whole. stdout's breaks the result's lines; the
	// verdict is written once only when stdout's and stderr's are both above
	// 0 (report.print).
	ownCols int
}

// wideLayout is the layout for output that is not a terminal and when the
// width cannot be found, and, but for ownCols, for a terminal of 80 columns
// or more.
var wideLayout = layout{shownCap: maxShownColumns, lineCols: maxLineColumns, echoLimit: maxEchoColumn}

// layoutFor is the layout for output to w: wideLayout, unless w is a
// terminal whose width W can be found. On a terminal of 80 columns or more
// the tool's own lines are then broken to rows of at most 79 columns. Under 80
// (spec 6.7 item 2) a value takes at most W - 20 columns of a line (20 at
// least), ends within W columns, the echo ends by column W - 1, and so does
// a row of the tool's own words.
func layoutFor(w io.Writer) layout {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return wideLayout
	}
	cols, ok := terminalWidth(f)
	if !ok || cols <= 0 {
		return wideLayout
	}
	if cols >= maxLineColumns {
		l := wideLayout
		l.ownCols = maxLineColumns - 1
		return l
	}
	return layout{shownCap: max(cols-20, 20), lineCols: cols, echoLimit: max(cols-1, 1), narrow: true, ownCols: max(cols-1, 1)}
}

// breakOwn lays out line, a line of the tool's own words, for a terminal:
// when it takes more than l.ownCols columns it is broken at its spaces into
// rows of at most that many columns, each filled as far as the next word
// allows, the first indented as the line is and each further one two spaces
// more. A word longer than a row (a hash) starts a row of its own and is
// left whole for the window to fold: nothing is put inside a word. Joined
// back at single spaces, the rows without their indentation are the line
// without its own; no character is added or dropped.
//
// It is given only lines the tool wrote whole, never one made by wrap or
// fit: a space there may be part of text that came in, and breaking at it
// would move that text to the start of a row. With l.ownCols 0 the line is
// left as it is.
func (l layout) breakOwn(line string) []string {
	if l.ownCols <= 0 || displayWidth(line) <= l.ownCols {
		return []string{line}
	}
	text := strings.TrimLeft(line, " ")
	indent := line[:len(line)-len(text)]
	words := strings.Split(text, " ")
	var rows []string
	row := indent + words[0]
	w := displayWidth(row)
	for _, word := range words[1:] {
		ww := displayWidth(word)
		// Of two spaces side by side (none of the tool's lines has them)
		// the line is broken only at the second, so that no row starts with
		// a space.
		if word == "" || w+1+ww <= l.ownCols {
			row += " " + word
			w += 1 + ww
			continue
		}
		rows = append(rows, row)
		row = indent + "  " + word
		w = displayWidth(row)
	}
	return append(rows, row)
}

// wrapShown is layout.wrap for a terminal of 80 columns or more.
func wrapShown(prefix, shown string) []string { return wideLayout.wrap(prefix, shown) }

// fitShown is layout.fit for a terminal of 80 columns or more.
func fitShown(head, shown, tail string) []string { return wideLayout.fit(head, shown, tail) }

// wrap breaks shown, a value as shownValue writes it, into the lines that
// print it after prefix (answer v2 spec 6.1 item 3, 6.6, 6.7): lines of at
// most l.shownCap columns of shown each, filled in order, the first after
// prefix and the others after eight spaces and "| ", none of them past
// column l.lineCols. The closing quote may take one column more than the
// cap, so that it never stands on a line of its own; where even that does
// not fit, the unit before it goes down with it. The lines have no line
// break at their end.
//
// With 60 and 80 and the tool's prefixes, of at most 19 columns, a line is
// 60 columns of the value and the closing quote.
//
// No escape is cut, the short ones (\n, \", \\, \u001b) included: half of
// one at the end of a line and the rest on the next would read as other
// text.
func (l layout) wrap(prefix, shown string) []string {
	var lines []string
	var units []string // of the line being filled
	w := 0
	capOf := func(prefix string) int {
		return max(1, min(l.shownCap, l.lineCols-displayWidth(prefix)))
	}
	linePrefix := prefix
	flush := func() {
		lines = append(lines, linePrefix+strings.Join(units, ""))
		units, w = nil, 0
		linePrefix = continuationPrefix
	}
	for rest := shown; rest != ""; {
		unit := nextUnit(rest)
		rest = rest[len(unit):]
		uw := displayWidth(unit)
		c := capOf(linePrefix)
		if rest == "" && unit == `"` && w > 0 && w+uw > c {
			// The closing quote: one column past the cap, while the line
			// stays within l.lineCols; or else with the unit before it.
			if w+uw <= l.shownCap+1 && displayWidth(linePrefix)+w+uw <= l.lineCols {
				units = append(units, unit)
				w += uw
				continue
			}
			if len(units) > 1 {
				last := units[len(units)-1]
				units = units[:len(units)-1]
				flush()
				units, w = []string{last, unit}, displayWidth(last)+uw
				continue
			}
		}
		if w > 0 && w+uw > c {
			flush()
		}
		units = append(units, unit)
		w += uw
	}
	flush()
	return lines
}

// fit lays out a line of the tool's own words, head and tail, around shown,
// text that came in as shownValue writes it (spec 6.6 rule two). When the
// value ends within l.lineCols columns the three are one line. Otherwise
// head and tail make the first line, which holds none of the value, and the
// value follows on continuation lines of its own, broken by wrap: the
// tool's words are never pushed along by the value, and no line of the
// value is wider than l.lineCols columns.
func (l layout) fit(head, shown, tail string) []string {
	if displayWidth(head+shown) <= l.lineCols {
		return []string{head + shown + tail}
	}
	first := strings.TrimRight(head, " ") + tail
	return append([]string{first}, l.wrap(continuationPrefix, shown)...)
}

// nextUnit is the first unit of s that wrapShown keeps whole: an escape as
// shownValue writes them (\u{X}, \x{XX}, \u00xx, or a backslash and the one
// character after it), or else one character. A backslash written as \\ is
// a unit of its own, so text that spells out "\u{...}" after it is read as
// the characters it is.
func nextUnit(s string) string {
	if s[0] == '\\' && len(s) > 1 {
		switch {
		case strings.HasPrefix(s, `\u{`), strings.HasPrefix(s, `\x{`):
			if j := strings.IndexByte(s, '}'); j > 0 {
				return s[:j+1]
			}
		case strings.HasPrefix(s, `\u`) && len(s) >= 6:
			return s[:6]
		}
		_, size := utf8.DecodeRuneInString(s[1:])
		return s[:1+size]
	}
	_, size := utf8.DecodeRuneInString(s)
	return s[:size]
}
