package ai

import (
	"regexp"
	"strings"
	"testing"

	"github.com/NycolazSec/tcpcat/internal/scan"
)

// The names -sV gives the self-hosted AI stack (internal/service/aistack.go)
// reach the dictionary, and what they prove is judged and said in French.
func TestAIStackIsJudged(t *testing.T) {
	a := analyzer(t)
	type want struct {
		id, verdict string
	}
	cases := []struct {
		r scan.TargetResult
		want
	}{
		{withFindings(open(11434, "ollama", ""), "no authentication: anyone can use its 2 model(s)"), want{"ollama", Fix}},
		{withFindings(open(8000, "vllm", "uvicorn"), "no API key: anyone can use its 1 model(s)"), want{"vllm", Fix}},
		{withFindings(open(8080, "llama.cpp", ""), "no API key: anyone can use its 1 model(s)"), want{"llama-cpp", Fix}},
		{withFindings(open(1234, "openai-api", ""), "no API key: anyone can use its 3 model(s)"), want{"openai-api", Fix}},
		{withFindings(open(8188, "comfyui", ""), "no login: anyone can run jobs on it and see its images"), want{"comfyui", Fix}},
		{withFindings(open(3000, "open-webui", ""), "no account yet: the first to sign up becomes admin"), want{"open-webui", Review}},
		{withFindings(open(8001, "mcp", "files 1.2.0"), "no authentication: anyone can call its 2 tool(s)"), want{"mcp", Fix}},
		{withFindings(open(8002, "mcp", "uvicorn"), "no authentication: anyone can connect (old SSE transport)"), want{"mcp", Fix}},
		{open(8003, "mcp-oauth", ""), want{"mcp-oauth", Review}},
	}
	var results []scan.TargetResult
	for _, c := range cases {
		results = append(results, c.r)
	}
	flag := regexp.MustCompile(`--[a-z][a-z-]*`)
	english := regexp.MustCompile(`(?i)\b(anyone|authentication|login|sign|tools?|models?|key|jobs|connect)\b`)
	for _, lang := range []string{"en", "fr"} {
		rep := a.Analyze(results, Options{Lang: lang, Vantage: Internet})
		for _, c := range cases {
			f := find(t, rep, c.r.Port)
			if f.Service.ID != c.id || f.Verdict != c.verdict {
				t.Errorf("%s port %d: got %s/%s, want %s/%s", lang, c.r.Port, f.Service.ID, f.Verdict, c.id, c.verdict)
			}
			text := strings.Join(f.Evidence, " ")
			if lang == "en" && len(c.r.Findings) > 0 && !strings.Contains(text, c.r.Findings[0]) {
				t.Errorf("port %d: the proof is missing from %q", c.r.Port, text)
			}
			if lang == "fr" {
				// Command-line options (--api-key) stay as they are.
				all := flag.ReplaceAllString(strings.Join([]string{f.Title, f.Why, f.Fix, text}, " "), "")
				if m := english.FindString(all); m != "" {
					t.Errorf("port %d: English %q in %q", c.r.Port, m, all)
				}
			}
		}
	}
}

func withFindings(r scan.TargetResult, f ...string) scan.TargetResult {
	r.Findings = f
	return r
}

// A firewall rule does not close a port Docker publishes, and AI servers
// often run in Docker: the fix to close a private service says so.
func TestPrivateFixCoversDocker(t *testing.T) {
	a := analyzer(t)
	for lang, want := range map[string]string{
		"en": "-p 127.0.0.1:11434:<container port>",
		"fr": "-p 127.0.0.1:11434:<port du conteneur>",
	} {
		rep := a.Analyze([]scan.TargetResult{open(11434, "ollama", "")}, Options{Lang: lang, Vantage: Internet})
		if f := find(t, rep, 11434); f.Verdict != Fix || !strings.Contains(f.Fix, want) {
			t.Errorf("%s: fix %q lacks %q", lang, f.Fix, want)
		}
	}
}
