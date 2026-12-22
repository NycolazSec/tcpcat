package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/NycolazSec/tcpcat/config"
	"github.com/NycolazSec/tcpcat/internal/ai"
)

// With --ai, tcpcat's AI judges every port from its dictionary and its
// banner model. Some open ports run a service the dictionary does not know:
// the AI can only say it is unknown. When Vint, tcpcat's assistant (a small
// language model, a separate program), is installed, it is asked about those
// ports: it looks them up in the IANA registry and the RFCs, and says what
// to make of them. It never changes a verdict: its answers come after the
// report, marked as its own, with how many of its tries agree.
//
// Vint is found in $TCPCAT_VINT, then as vint on the PATH. It is not
// released yet: it will be once it has learned from answers written by
// people (https://github.com/NycolazSec/vint-data).

const (
	vintQuestions     = 3     // with --ai, at most, so a big scan does not wait on it
	vintQuestionsDeep = 10    // with --ai-deep, which takes its time anyway
	vintEffort        = "max" // 9 tries and a vote: it says when it does not know
)

// vintTimeout leaves Vint about 40 seconds a question, 2 minutes at least.
func vintTimeout(questions int) time.Duration {
	return max(2*time.Minute, time.Duration(questions)*40*time.Second)
}

// vintTimeoutError is Vint not answering within its time limit.
type vintTimeoutError struct{ after time.Duration }

func (e vintTimeoutError) Error() string {
	return fmt.Sprintf("no answer within %s", e.after)
}

// spokenDuration writes a time limit the way a person says it, the same in
// English and French: "2 min", "6 min 40 s", "30 s".
func spokenDuration(d time.Duration) string {
	s := int(d.Round(time.Second).Seconds())
	switch {
	case s < 60:
		return fmt.Sprintf("%d s", s)
	case s%60 == 0:
		return fmt.Sprintf("%d min", s/60)
	}
	return fmt.Sprintf("%d min %d s", s/60, s%60)
}

// vintAnswer is one line of `vint --json`.
type vintAnswer struct {
	Question string `json:"question"`
	Status   string `json:"status"` // ok, unsure or unknown
	Answer   string `json:"answer"`
	Calls    []struct {
		Call   string `json:"call"`
		Result string `json:"result"`
	} `json:"calls"`
	Tries int `json:"tries"`
	Agree int `json:"agree"`
}

// unknownPorts are the open ports, each once, whose service the dictionary
// does not know: what Vint is asked about.
func unknownPorts(findings []ai.Finding, limit int) []int {
	var ports []int
	seen := map[int]bool{}
	for _, f := range findings {
		if f.Service.ID != "" || f.Port <= 0 || seen[f.Port] {
			continue
		}
		seen[f.Port] = true
		ports = append(ports, f.Port)
		if len(ports) == limit {
			break
		}
	}
	return ports
}

// vintQuestion asks about a port the way Vint was taught to be asked: in
// French for French, in English otherwise (Vint speaks only those two).
func vintQuestion(lang string, port int) string {
	if lang == "fr" {
		return fmt.Sprintf("Mon scan montre %d/tcp ouvert. Que dois-je en penser ?", port)
	}
	return fmt.Sprintf("My scan shows %d/tcp open. What should I make of it?", port)
}

// askVint runs `vint --json` once for all the questions, for timeout at most.
func askVint(path string, questions []string, timeout time.Duration) ([]vintAnswer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--json", "--effort", vintEffort)
	cmd.WaitDelay = 2 * time.Second // a process Vint left behind must not hold tcpcat
	cmd.Stdin = strings.NewReader(strings.Join(questions, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, vintTimeoutError{timeout}
	}
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			lines := strings.Split(msg, "\n")
			return nil, fmt.Errorf("%v: %s", err, lines[len(lines)-1])
		}
		return nil, err
	}
	var answers []vintAnswer
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var a vintAnswer
		if json.Unmarshal(sc.Bytes(), &a) == nil && a.Question != "" {
			answers = append(answers, a)
		}
	}
	return answers, sc.Err()
}

// printVint asks Vint about the ports the dictionary does not know (limit
// of them at most), when it is installed, and prints its answers. It prints
// nothing when there is nothing to ask. Without a Vint to ask, it says so in
// one line that offFlag, the option that leaves Vint out, hides.
func printVint(findings []ai.Finding, lang string, limit int, offFlag string) {
	ports := unknownPorts(findings, limit)
	if len(ports) == 0 {
		return
	}
	l := ai.Lang(lang)
	path, err := findVint()
	if err != nil {
		printVintMissing(l, ports, offFlag)
		return
	}
	qs := make([]string, len(ports))
	for i, p := range ports {
		qs[i] = vintQuestion(lang, p)
	}
	sp := startSpinner(l, vintVerbs)
	answers, err := askVint(path, qs, vintTimeout(len(qs)))
	sp.Stop()
	fmt.Printf("\n%s%s%s\n", config.Bold, msg(l, "Vint, tcpcat's assistant, on the ports the dictionary does not know",
		"Vint, l'assistant de tcpcat, sur les ports que le dictionnaire ne connaît pas"), config.Reset)
	fmt.Printf("%s%s%s\n", config.Gray, msg(l, "A small language model: check what it says before acting on it.",
		"Un petit modèle de langage : vérifiez ce qu'il dit avant d'agir."), config.Reset)
	if err != nil {
		fmt.Printf("%s[!] %s%s\n", config.Red, vintFailure(l, err), config.Reset)
		return
	}
	byQuestion := map[string]vintAnswer{}
	for _, a := range answers {
		byQuestion[a.Question] = a
	}
	for i, p := range ports {
		label := fmt.Sprintf("port %d", p)
		a, ok := byQuestion[qs[i]]
		switch {
		case !ok:
			printWrapped(label, msg(l, "no answer.", "pas de réponse."))
		case a.Status == "unknown" || a.Answer == "":
			printWrapped(label, msg(l, "Vint does not know this port well enough to say.",
				"Vint ne connaît pas assez ce port pour en dire quelque chose."))
		default:
			text := a.Answer
			if a.Tries > 0 {
				agree := fmt.Sprintf(msg(l, "%d of its %d tries agree", "%d de ses %d essais sont d'accord"), a.Agree, a.Tries)
				if a.Status == "unsure" {
					agree = fmt.Sprintf(msg(l, "unsure: only %d of its %d tries agree", "peu sûr : seuls %d de ses %d essais sont d'accord"), a.Agree, a.Tries)
				}
				text += " (" + agree + ")"
			}
			printWrapped(label, text)
		}
	}
}

// printVintMissing says why Vint was not asked about ports: TCPCAT_VINT
// names something that is not a program, or no vint is installed.
func printVintMissing(l string, ports []int, offFlag string) {
	if env := os.Getenv("TCPCAT_VINT"); env != "" {
		fmt.Printf("\n%s[!] %s%s\n", config.Red, fmt.Sprintf(msg(l,
			"TCPCAT_VINT=%s is not a program: Vint was not asked about the ports the dictionary does not know.",
			"TCPCAT_VINT=%s n'est pas un programme : Vint n'a pas été interrogé sur les ports que le dictionnaire ne connaît pas."),
			env), config.Reset)
		return
	}
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = fmt.Sprint(p)
	}
	fmt.Printf("\n%s%s%s\n", config.Gray, fmt.Sprintf(msg(l,
		"Vint, tcpcat's optional assistant, is not installed: nothing explains the ports the dictionary does not know (%s). %s hides this note.",
		"Vint, l'assistant facultatif de tcpcat, n'est pas installé : rien n'explique les ports que le dictionnaire ne connaît pas (%s). %s masque cette note."),
		strings.Join(list, ", "), offFlag), config.Reset)
}

// vintFailure says, in the report's language, why Vint gave no answers.
func vintFailure(l string, err error) string {
	var te vintTimeoutError
	if errors.As(err, &te) {
		return fmt.Sprintf(msg(l, "Vint did not answer within %s: its answers are left out.",
			"Vint n'a pas répondu en %s : ses réponses sont laissées de côté."), spokenDuration(te.after))
	}
	return fmt.Sprintf(msg(l, "Vint failed: %v", "Vint a échoué : %v"), err)
}

// vintVerbs are what the spinner says while Vint thinks.
var vintVerbs = [][2]string{
	{"Asking Vint", "Question à Vint"},
	{"Vint is comparing its tries", "Vint compare ses essais"},
}

// findVint returns the vint program: $TCPCAT_VINT when it names a file, or
// vint on the PATH.
func findVint() (string, error) {
	if p := os.Getenv("TCPCAT_VINT"); p != "" {
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			return "", fmt.Errorf("TCPCAT_VINT=%s is not a program", p)
		}
		return p, nil
	}
	return exec.LookPath("vint")
}
