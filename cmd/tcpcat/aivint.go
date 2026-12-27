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
// to make of them. It never changes a verdict: each answer is shown in the
// report under the port it is about, on a line marked vint, with what backs
// it, and goes into the JSON report with the finding (Finding.Assistant).
//
// Vint is found in $TCPCAT_VINT, then as vint on the PATH. It is not
// released yet: it will be once it has learned from answers written by
// people (https://github.com/NycolazSec/vint/tree/main/qa).

// vintRun is how Vint is asked: about how many ports at most, and with which
// of its profiles, all on the same model.
type vintRun struct {
	questions int
	profile   string
}

var (
	// --ai: one try, checked against its tools and made again if they
	// contradict it; few questions, so a big scan does not wait on it.
	vintQuick = vintRun{questions: 3, profile: "pulse"}
	// --ai-deep, which takes its time anyway: more tries, compared.
	vintDeep = vintRun{questions: 10, profile: "astral"}
)

// vintMaxTime is how long, in seconds, Vint may spend on one question. It is
// below what vintTimeout allows, which also covers loading the model.
const vintMaxTime = "30"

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
	// Check says what backs the answer: verified (its claims are in its
	// sources), ok (nothing contradicts them), sourced (extracts quoted from
	// its documents), clarify (a question back), unconfirmed, unsure,
	// cannot_confirm or no_answer.
	Check string   `json:"check"`
	Notes []string `json:"notes"` // what it could not confirm
	// Verification lists what the answer says and its tools contradict.
	Verification struct {
		Contradictions []string `json:"contradictions"`
	} `json:"verification"`
}

// toolResults is what the tools Vint called returned, for the report to give
// in place of an answer that contradicts them.
func (a vintAnswer) toolResults() string {
	var out []string
	for _, c := range a.Calls {
		if r := strings.TrimSpace(c.Result); r != "" {
			out = append(out, r)
		}
	}
	return strings.Join(out, "; ")
}

// vintBacking says, in the report's language, how far to trust an answer.
func vintBacking(l string, a vintAnswer) string {
	switch {
	case a.Check == "clarify", a.Check == "unconfirmed" && len(a.Notes) > 0:
		return "" // a question back claims nothing; the notes already say what is not confirmed
	case a.Check == "sourced":
		return msg(l, "quoted from its documents", "extraits cités de ses documents")
	case a.Check == "unconfirmed":
		return msg(l, "unsure: its tools do not confirm it", "peu sûr : ses outils ne le confirment pas")
	case a.Check == "verified":
		return msg(l, "backed by its sources", "appuyé par ses sources")
	case a.Tries < 1:
		return ""
	case a.Status == "unsure" && a.Agree <= 1:
		return fmt.Sprintf(msg(l, "unsure: no two of its %d tries agree", "peu sûr : ses %d essais ne s'accordent pas"), a.Tries)
	case a.Status == "unsure":
		return fmt.Sprintf(msg(l, "unsure: only %d of its %d tries agree", "peu sûr : seuls %d de ses %d essais sont d'accord"), a.Agree, a.Tries)
	case a.Tries == 1:
		return msg(l, "a single try, which its tools do not contradict", "un seul essai, que ses outils ne contredisent pas")
	}
	return fmt.Sprintf(msg(l, "%d of its %d tries agree", "%d de ses %d essais sont d'accord"), a.Agree, a.Tries)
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

// askVint runs `vint --json` once for all the questions, with one of its
// profiles, for timeout at most. It never passes --online: Vint then answers
// from its own documents and sends nothing out.
func askVint(path, profile string, questions []string, timeout time.Duration) ([]vintAnswer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--json", "--model", profile, "--max-time", vintMaxTime) // #nosec G204 -- path is the vint the user installed or named in TCPCAT_VINT; profile is "pulse" or "astral" and the other arguments are fixed; no shell is invoked
	// a process Vint left behind must not hold tcpcat
	cmd.WaitDelay = 2 * time.Second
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

// askVintAbout asks Vint, when it is installed, about the ports the
// dictionary does not know, the way run says, and writes each answer into the
// findings it is about (Finding.Assistant), for the report to show in place.
// It asks nothing when every port is known. It returns what to print after
// the report when Vint could not be asked or failed (a line that offFlag,
// the option that leaves Vint out, hides when Vint is not installed), else "".
func askVintAbout(findings []ai.Finding, lang string, run vintRun, offFlag string) string {
	ports := unknownPorts(findings, run.questions)
	if len(ports) == 0 {
		return ""
	}
	l := ai.Lang(lang)
	path, err := findVint()
	if err != nil {
		return vintMissing(l, ports, offFlag)
	}
	qs := make([]string, len(ports))
	for i, p := range ports {
		qs[i] = vintQuestion(lang, p)
	}
	sp := startSpinner(l, vintVerbs)
	answers, err := askVint(path, run.profile, qs, vintTimeout(len(qs)))
	sp.Stop()
	if err != nil {
		return config.Red + "[!] " + vintFailure(l, err) + config.Reset
	}
	byQuestion := map[string]vintAnswer{}
	for _, a := range answers {
		byQuestion[a.Question] = a
	}
	for i, p := range ports {
		a, ok := byQuestion[qs[i]]
		note := vintNote(l, a, ok)
		for j := range findings {
			if findings[j].Port == p && findings[j].Service.ID == "" {
				n := note
				findings[j].Assistant = &n
			}
		}
	}
	return ""
}

// vintNote is one answer of Vint as the report shows it.
func vintNote(l string, a vintAnswer, ok bool) ai.AssistantNote {
	switch {
	case !ok:
		return ai.AssistantNote{Status: "no_answer", Text: msg(l, "no answer.", "pas de réponse.")}
	case a.Status == "unknown" || a.Answer == "":
		return ai.AssistantNote{Status: "unknown", Text: msg(l, "Vint does not know this port well enough to say.",
			"Vint ne connaît pas assez ce port pour en dire quelque chose.")}
	case len(a.Verification.Contradictions) > 0:
		text := msg(l, "Vint's answer contradicts its own tools, so it is left out.",
			"La réponse de Vint contredit ses propres outils : elle est laissée de côté.")
		if r := a.toolResults(); r != "" {
			text += " " + fmt.Sprintf(msg(l, "They say: %s", "Ils disent : %s"), r)
		}
		return ai.AssistantNote{Status: "contradicted", Text: text}
	}
	return ai.AssistantNote{Status: "answered", Text: strings.Join(append([]string{a.Answer}, a.Notes...), " "), Backing: vintBacking(l, a)}
}

// printAssistant prints Vint's note under the finding it is about.
func printAssistant(n *ai.AssistantNote) {
	if n == nil {
		return
	}
	text := n.Text
	if n.Backing != "" {
		text += " (" + n.Backing + ")"
	}
	printWrapped("vint", text)
}

// vintLegend says once, under the report, what the lines marked vint are.
func vintLegend(l string, findings []ai.Finding) string {
	for _, f := range findings {
		if f.Assistant != nil {
			return config.Gray + msg(l, "Lines marked vint: Vint, tcpcat's assistant (a small language model), on the ports the dictionary does not know. Check what it says before acting on it; the verdicts are the AI's.",
				"Lignes « vint » : Vint, l'assistant de tcpcat (un petit modèle de langage), sur les ports que le dictionnaire ne connaît pas. Vérifiez ce qu'il dit avant d'agir ; les verdicts restent ceux de l'IA de tcpcat.") + config.Reset
		}
	}
	return ""
}

// vintMissing says why Vint was not asked about ports: TCPCAT_VINT names
// something that is not a program, or no vint is installed.
func vintMissing(l string, ports []int, offFlag string) string {
	if env := os.Getenv("TCPCAT_VINT"); env != "" {
		return config.Red + "[!] " + fmt.Sprintf(msg(l,
			"TCPCAT_VINT=%s is not a program: Vint was not asked about the ports the dictionary does not know.",
			"TCPCAT_VINT=%s n'est pas un programme : Vint n'a pas été interrogé sur les ports que le dictionnaire ne connaît pas."),
			env) + config.Reset
	}
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = fmt.Sprint(p)
	}
	return config.Gray + fmt.Sprintf(msg(l,
		"Vint, tcpcat's optional assistant, is not installed: nothing explains the ports the dictionary does not know (%s). %s hides this note.",
		"Vint, l'assistant facultatif de tcpcat, n'est pas installé : rien n'explique les ports que le dictionnaire ne connaît pas (%s). %s masque cette note."),
		strings.Join(list, ", "), offFlag) + config.Reset
}

// printAfter prints a line said after the report, when there is one.
func printAfter(line string) {
	if line != "" {
		fmt.Printf("\n%s\n", line)
	}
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
