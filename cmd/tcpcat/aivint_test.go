package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NycolazSec/tcpcat/internal/ai"
)

func TestUnknownPortsOncePerPortAtMostThree(t *testing.T) {
	known := ai.Finding{Port: 22, Service: ai.Identification{ID: "ssh"}}
	unknown := func(p int) ai.Finding { return ai.Finding{Port: p, Service: ai.Identification{Name: "?"}} }
	all := []ai.Finding{known, unknown(7000), unknown(7000), unknown(5355), unknown(1), unknown(2), unknown(3)}
	if got := unknownPorts(all, vintDeep.questions); len(got) != 5 {
		t.Errorf("--ai-deep asks about every unknown port up to %d: got %v", vintDeep.questions, got)
	}
	got := unknownPorts(all, vintQuick.questions)
	want := []int{7000, 5355, 1}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestVintQuestionLanguage(t *testing.T) {
	if q := vintQuestion("fr", 7000); q != "Mon scan montre 7000/tcp ouvert. Que dois-je en penser ?" {
		t.Errorf("fr: %q", q)
	}
	// Vint speaks French and English only: other languages get English.
	if q := vintQuestion("es", 7000); q != "My scan shows 7000/tcp open. What should I make of it?" {
		t.Errorf("es: %q", q)
	}
}

// fakeVint writes a vint that answers each question on stdin with the JSON
// line answer(question) gives, and records its arguments.
func fakeVint(t *testing.T, lines string) (args string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake vint is a shell script")
	}
	dir := t.TempDir()
	args = filepath.Join(dir, "args")
	fake := filepath.Join(dir, "vint")
	script := "#!/bin/sh\nprintf '%s|' \"$@\" > " + args + "\ncat > /dev/null\ncat <<'EOF'\n" + lines + "EOF\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TCPCAT_VINT", fake)
	return args
}

func stdoutOf(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	f()
	os.Stdout = old
	_ = w.Close()
	return <-done
}

func TestPrintVintAsksAboutUnknownPorts(t *testing.T) {
	args := fakeVint(t,
		`{"question": "Mon scan montre 7000/tcp ouvert. Que dois-je en penser ?", "status": "ok", "answer": "Le registre IANA attribue 7000/tcp à afs3-fileserver.", "calls": [{"call": "port(7000)", "result": "registre IANA 7000/tcp : afs3-fileserver"}], "tries": 9, "agree": 7}
{"question": "Mon scan montre 5355/tcp ouvert. Que dois-je en penser ?", "status": "unknown", "answer": "", "calls": [], "tries": 9, "agree": 2}
`)
	findings := []ai.Finding{
		{Port: 22, Service: ai.Identification{ID: "ssh"}},
		{Port: 7000, Service: ai.Identification{Name: "?"}},
		{Port: 5355, Service: ai.Identification{Name: "?"}},
	}
	out := stdoutOf(t, func() { printVint(findings, "fr", vintQuick, "--ai-vint=false") })
	flat := strings.Join(strings.Fields(out), " ") // the answers are wrapped
	for _, want := range []string{
		"Vint, l'assistant de tcpcat",
		"afs3-fileserver",
		"7 de ses 9 essais sont d'accord",
		"Vint ne connaît pas assez ce port",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	got, _ := os.ReadFile(args)
	if string(got) != "--json|--model|pulse|--max-time|30|" {
		t.Errorf("vint was run with %q", got)
	}
	stdoutOf(t, func() { printVint(findings, "fr", vintDeep, "--ai-vint=false") })
	got, _ = os.ReadFile(args)
	if string(got) != "--json|--model|astral|--max-time|30|" {
		t.Errorf("with --ai-deep, vint was run with %q", got)
	}
}

// The report says what backs each answer, never more than Vint does.
func TestVintBacking(t *testing.T) {
	for _, c := range []struct {
		a      vintAnswer
		en, fr string
	}{
		{vintAnswer{Status: "ok", Check: "verified", Tries: 3, Agree: 3}, "backed by its sources", "appuyé par ses sources"},
		{vintAnswer{Status: "ok", Check: "ok", Tries: 2, Agree: 2}, "2 of its 2 tries agree", "2 de ses 2 essais sont d'accord"},
		{vintAnswer{Status: "ok", Check: "ok", Tries: 1, Agree: 1}, "a single try, which its tools do not contradict", "un seul essai, que ses outils ne contredisent pas"},
		{vintAnswer{Status: "ok", Check: "sourced", Tries: 3, Agree: 1}, "quoted from its documents", "extraits cités de ses documents"},
		{vintAnswer{Status: "unsure", Check: "unconfirmed", Tries: 3, Agree: 3}, "unsure: its tools do not confirm it", "peu sûr : ses outils ne le confirment pas"},
		{vintAnswer{Status: "unsure", Check: "unsure", Tries: 5, Agree: 1}, "unsure: no two of its 5 tries agree", "peu sûr : ses 5 essais ne s'accordent pas"},
		{vintAnswer{Status: "unsure", Check: "unsure", Tries: 7, Agree: 2}, "unsure: only 2 of its 7 tries agree", "peu sûr : seuls 2 de ses 7 essais sont d'accord"},
		{vintAnswer{Status: "unsure", Check: "unconfirmed", Tries: 1, Notes: []string{"Not confirmed: RFC 1."}}, "", ""},
		{vintAnswer{Status: "unsure", Check: "clarify"}, "", ""},
	} {
		if en, fr := vintBacking("en", c.a), vintBacking("fr", c.a); en != c.en || fr != c.fr {
			t.Errorf("%s: got %q and %q, want %q and %q", c.a.Check, en, fr, c.en, c.fr)
		}
	}
}

// An answer its tools contradict is not shown, even with a warning: the
// report gives what the tools returned.
func TestPrintVintLeavesOutAContradictedAnswer(t *testing.T) {
	fakeVint(t, `{"question": "My scan shows 2066/tcp open. What should I make of it?", "status": "unsure", "check": "unconfirmed", "answer": "The IANA registry assigns port 2066/tcp to \"engine\".", "notes": ["Careful."], "calls": [{"call": "port(2066)", "result": "IANA registry 2066/tcp: aura"}], "tries": 2, "agree": 1, "verification": {"contradictions": ["name \"engine\""]}}
`)
	out := stdoutOf(t, func() {
		printVint([]ai.Finding{{Port: 2066, Service: ai.Identification{Name: "?"}}}, "en", vintQuick, "--ai-vint=false")
	})
	flat := strings.Join(strings.Fields(out), " ")
	if strings.Contains(flat, "engine") || !strings.Contains(flat, "left out. They say: IANA registry 2066/tcp: aura") {
		t.Errorf("printed %q", out)
	}
}

func TestPrintVintSilentWhenNothingToAsk(t *testing.T) {
	args := fakeVint(t, "")
	out := stdoutOf(t, func() {
		printVint([]ai.Finding{{Port: 22, Service: ai.Identification{ID: "ssh"}}}, "fr", vintQuick, "--ai-vint=false")
	})
	if out != "" {
		t.Errorf("printed %q with every port known", out)
	}
	if _, err := os.Stat(args); err == nil {
		t.Error("vint was run with nothing to ask")
	}
}

// Without Vint, one line says so and names the ports it would have been
// asked about, and how to hide that line.
func TestPrintVintSaysWhenVintIsMissing(t *testing.T) {
	t.Setenv("TCPCAT_VINT", "")
	t.Setenv("PATH", t.TempDir())
	unknown := []ai.Finding{{Port: 7000, Service: ai.Identification{Name: "?"}}, {Port: 5355, Service: ai.Identification{Name: "?"}}}
	out := stdoutOf(t, func() { printVint(unknown, "fr", vintQuick, "--ai-vint=false") })
	for _, want := range []string{"Vint, l'assistant facultatif de tcpcat, n'est pas installé", "(7000, 5355)", "--ai-vint=false masque cette note"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	out = stdoutOf(t, func() { printVint(unknown, "en", vintQuick, "-vint=false") })
	if !strings.Contains(out, "is not installed") || !strings.Contains(out, "-vint=false hides this note") {
		t.Errorf("English: %q", out)
	}
}

// A TCPCAT_VINT that names no program is a mistake to report, not a reason
// to stay silent.
func TestPrintVintReportsABadTCPCATVINT(t *testing.T) {
	t.Setenv("TCPCAT_VINT", t.TempDir())
	out := stdoutOf(t, func() {
		printVint([]ai.Finding{{Port: 7000, Service: ai.Identification{Name: "?"}}}, "fr", vintQuick, "--ai-vint=false")
	})
	if !strings.Contains(out, "n'est pas un programme : Vint n'a pas été interrogé") {
		t.Errorf("printed %q", out)
	}
}

// A Vint that does not answer in time is stopped, and the report says so in
// its language.
func TestAskVintStopsAtItsTimeLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake vint is a shell script")
	}
	fake := filepath.Join(t.TempDir(), "vint")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := askVint(fake, "pulse", []string{vintQuestion("fr", 7000)}, 300*time.Millisecond)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("askVint took %s past a 300 ms limit", took)
	}
	var te vintTimeoutError
	if !errors.As(err, &te) {
		t.Fatalf("got %v, want a timeout", err)
	}
	if got := vintFailure("fr", vintTimeoutError{2 * time.Minute}); got != "Vint n'a pas répondu en 2 min : ses réponses sont laissées de côté." {
		t.Errorf("fr: %q", got)
	}
}

func TestSpokenDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Second:  "30 s",
		2 * time.Minute:   "2 min",
		400 * time.Second: "6 min 40 s",
	} {
		if got := spokenDuration(d); got != want {
			t.Errorf("%s: got %q, want %q", d, got, want)
		}
	}
}

func TestFindVint(t *testing.T) {
	t.Setenv("TCPCAT_VINT", t.TempDir())
	if _, err := findVint(); err == nil {
		t.Fatal("a directory as TCPCAT_VINT was taken for Vint")
	}
	t.Setenv("TCPCAT_VINT", "")
	t.Setenv("PATH", t.TempDir())
	if _, err := findVint(); err == nil {
		t.Fatal("found a vint on an empty PATH")
	}
}
