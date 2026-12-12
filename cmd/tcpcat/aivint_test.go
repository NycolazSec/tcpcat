package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/NycolazSec/tcpcat/internal/ai"
)

func TestUnknownPortsOncePerPortAtMostThree(t *testing.T) {
	known := ai.Finding{Port: 22, Service: ai.Identification{ID: "ssh"}}
	unknown := func(p int) ai.Finding { return ai.Finding{Port: p, Service: ai.Identification{Name: "?"}} }
	all := []ai.Finding{known, unknown(7000), unknown(7000), unknown(5355), unknown(1), unknown(2), unknown(3)}
	if got := unknownPorts(all, vintQuestionsDeep); len(got) != 5 {
		t.Errorf("--ai-deep asks about every unknown port up to %d: got %v", vintQuestionsDeep, got)
	}
	got := unknownPorts(all, vintQuestions)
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
	out := stdoutOf(t, func() { printVint(findings, "fr", vintQuestions) })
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
	if string(got) != "--json|--effort|max|" {
		t.Errorf("vint was run with %q", got)
	}
}

func TestPrintVintSilentWhenNothingToAsk(t *testing.T) {
	args := fakeVint(t, "")
	out := stdoutOf(t, func() {
		printVint([]ai.Finding{{Port: 22, Service: ai.Identification{ID: "ssh"}}}, "fr", vintQuestions)
	})
	if out != "" {
		t.Errorf("printed %q with every port known", out)
	}
	if _, err := os.Stat(args); err == nil {
		t.Error("vint was run with nothing to ask")
	}
}

func TestPrintVintSilentWithoutVint(t *testing.T) {
	t.Setenv("TCPCAT_VINT", "")
	t.Setenv("PATH", t.TempDir())
	out := stdoutOf(t, func() {
		printVint([]ai.Finding{{Port: 7000, Service: ai.Identification{Name: "?"}}}, "fr", vintQuestions)
	})
	if out != "" {
		t.Errorf("printed %q without Vint installed", out)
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
