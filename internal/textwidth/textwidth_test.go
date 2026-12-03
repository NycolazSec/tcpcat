package textwidth

import (
	"fmt"
	"testing"
)

func TestString(t *testing.T) {
	for _, c := range []struct {
		s    string
		want int
	}{
		{"", 0},
		{"Dictionary", 10},
		{"Entraînée", 9},             // precomposed î and é: one column each
		{"Entrai\u0302ne\u0301e", 9}, // the same, accents typed as their own characters
		{"বাংলা", 5},                 // ব া ং ল া: two spacing vowel signs, one column each
		{"সম্পূর্ণ", 5},              // স ম ্ প ূ র ্ ণ: the two viramas and ূ take no column
		{"中文", 4},
		{"한국어", 6},
		{"a\u200Db", 2}, // a zero-width joiner takes no column
		{"9\u00A0878", 5},
		{"J\x00\x00", 3}, // control characters (raw banners) count as one, as before
	} {
		if got := String(c.s); got != c.want {
			t.Errorf("String(%q) = %d, want %d", c.s, got, c.want)
		}
	}
}

// For text without combining marks or wide characters (English, French),
// the padding is exactly fmt's, so their output does not change.
func TestPadMatchesFmtForPlainText(t *testing.T) {
	for _, s := range []string{"", "why", "pourquoi", "Entraînée", "service", "toolongforthecolumn"} {
		if got, want := PadRight(s, 13), fmt.Sprintf("%-13s", s); got != want {
			t.Errorf("PadRight(%q) = %q, want %q", s, got, want)
		}
		if got, want := PadLeft(s, 9), fmt.Sprintf("%9s", s); got != want {
			t.Errorf("PadLeft(%q) = %q, want %q", s, got, want)
		}
	}
}

func TestPadCountsColumns(t *testing.T) {
	// সম্পূর্ণ is 8 characters but 5 columns: %-8s would add nothing.
	if got := PadRight("সম্পূর্ণ", 8); String(got) != 8 {
		t.Errorf("PadRight gives %d columns, want 8", String(got))
	}
	if got := PadLeft("中文", 6); got != "  中文" {
		t.Errorf("PadLeft(中文, 6) = %q", got)
	}
}
