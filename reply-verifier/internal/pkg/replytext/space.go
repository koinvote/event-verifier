package replytext

import "unicode/utf8"

// IsSpace reports whether r is one of the 25 code points of spec 3.4.
//
// The table is written out rather than taken from unicode.IsSpace: it is
// what open answers are hashed with (in v1 too, via strings.TrimSpace), so a
// later Go whose Unicode tables differ must not change a hash. A test checks
// the two agree at every code point, so such a change shows up as a red test.
func IsSpace(r rune) bool {
	switch r {
	case 0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020, 0x0085, 0x00A0, 0x1680,
		0x2028, 0x2029, 0x202F, 0x205F, 0x3000:
		return true
	}
	return 0x2000 <= r && r <= 0x200A
}

// TrimSpace removes the white space of spec 3.4 from both ends of s.
//
// Only the ends are touched; white space inside is kept. This is not
// JavaScript's trim(): trim() removes U+FEFF and leaves U+0085, and here it
// is the other way round. U+200B and U+180E are not white space either. A
// byte that is not UTF-8 decodes as utf8.RuneError, which is not white
// space, so trimming stops there, as strings.TrimSpace does.
func TrimSpace(s string) string {
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if !IsSpace(r) {
			break
		}
		s = s[size:]
	}
	for len(s) > 0 {
		r, size := utf8.DecodeLastRuneInString(s)
		if !IsSpace(r) {
			break
		}
		s = s[:len(s)-size]
	}
	return s
}
