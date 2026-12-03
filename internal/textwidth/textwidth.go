// Package textwidth measures text the way a terminal lays it out, so that
// translated text lines up in columns. fmt's %-10s counts characters, but a
// combining mark (a Bengali vowel sign, an accent typed as its own
// character) takes no column, and a Chinese, Japanese or Korean character
// takes two.
//
// The rules are those of wcwidth, which most terminals follow: nonspacing
// and enclosing marks and invisible format characters take no column, East
// Asian wide and fullwidth characters take two, everything else one.
// Control characters, which wcwidth leaves undefined, count as one column,
// as they did before this package.
package textwidth

import (
	"strings"
	"unicode"
)

// wide lists the East Asian wide and fullwidth ranges, as in Markus Kuhn's
// wcwidth.
var wide = []struct{ lo, hi rune }{
	{0x1100, 0x115F},   // Hangul Jamo initial consonants
	{0x2E80, 0x303E},   // CJK radicals, Kangxi, CJK symbols and punctuation
	{0x3041, 0x33FF},   // Hiragana, Katakana, Bopomofo, Hangul compatibility Jamo, CJK compatibility
	{0x3400, 0x4DBF},   // CJK unified ideographs extension A
	{0x4E00, 0x9FFF},   // CJK unified ideographs
	{0xA000, 0xA4CF},   // Yi
	{0xAC00, 0xD7A3},   // Hangul syllables
	{0xF900, 0xFAFF},   // CJK compatibility ideographs
	{0xFE30, 0xFE4F},   // CJK compatibility forms
	{0xFF00, 0xFF60},   // fullwidth forms
	{0xFFE0, 0xFFE6},   // fullwidth signs
	{0x1F300, 0x1F64F}, // pictographs and emoticons
	{0x1F900, 0x1F9FF}, // supplemental symbols and pictographs
	{0x20000, 0x2FFFD}, // CJK extensions B and later
	{0x30000, 0x3FFFD}, // CJK extension G and later
}

// Rune returns the number of columns r takes: 0, 1 or 2.
func Rune(r rune) int {
	switch {
	case unicode.In(r, unicode.Mn, unicode.Me):
		return 0
	case unicode.Is(unicode.Cf, r) && r != '­': // a soft hyphen may show
		return 0
	case r >= 0x1160 && r <= 0x11FF: // Hangul medial vowels and final consonants
		return 0
	}
	for _, w := range wide {
		if r >= w.lo && r <= w.hi {
			return 2
		}
	}
	return 1
}

// String returns the number of columns s takes. s must not hold escape
// sequences (colors): strip them first.
func String(s string) int {
	n := 0
	for _, r := range s {
		n += Rune(r)
	}
	return n
}

// PadRight returns s followed by enough spaces to fill n columns, like
// fmt's %-ns. s longer than n is returned as it is.
func PadRight(s string, n int) string {
	if w := String(s); w < n {
		return s + strings.Repeat(" ", n-w)
	}
	return s
}

// PadLeft returns s preceded by enough spaces to fill n columns, like fmt's
// %ns. s longer than n is returned as it is.
func PadLeft(s string, n int) string {
	if w := String(s); w < n {
		return strings.Repeat(" ", n-w) + s
	}
	return s
}
