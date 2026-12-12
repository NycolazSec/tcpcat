package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
)

// tcpcat vint: Vint, the network and security assistant trained for
// tcpcat, as a tcpcat command. Vint is a separate program (a small language
// model in Python, with its own weights): tcpcat finds it and hands it the
// terminal, every argument passed on as is (tcpcat vint --web,
// tcpcat vint "c'est quoi un SYN flood ?").
//
// It is looked up in $TCPCAT_VINT, then as vint on the PATH. Vint is not
// released yet: it will be once it has learned from answers written by
// people (vintData).

const vintData = "https://github.com/NycolazSec/vint-data"

func runVint(args []string) int {
	lang := defaultLang()
	if p := os.Getenv("TCPCAT_VINT"); p != "" {
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			fmt.Fprintln(os.Stderr, msg(lang, "tcpcat vint: TCPCAT_VINT="+p+" is not a program.",
				"tcpcat vint : TCPCAT_VINT="+p+" n'est pas un programme."))
			return 2
		}
	}
	path, err := findVint()
	if err != nil {
		fmt.Fprintln(os.Stderr, msg(lang,
			"tcpcat vint: Vint is not installed. Vint is tcpcat's assistant, a small language model that answers network and security questions. It is not released yet: it will be once it has learned from answers written by people.\n  Help write them: "+vintData+"\n  If you have the vint program, point TCPCAT_VINT to it.",
			"tcpcat vint : Vint n'est pas installé. Vint est l'assistant de tcpcat, un petit modèle de langage qui répond aux questions de réseau et de sécurité. Il n'est pas encore publié : il le sera quand il aura appris sur des réponses écrites par des humains.\n  Aidez à les écrire : "+vintData+"\n  Si vous avez le programme vint, indiquez-le dans TCPCAT_VINT."))
		return 2
	}
	cmd := exec.Command(path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt) // Ctrl-C is for Vint, which shares the terminal
	defer signal.Reset(os.Interrupt)
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "tcpcat vint: %v\n", err)
		return 1
	}
	return 0
}

func findVint() (string, error) {
	if p := os.Getenv("TCPCAT_VINT"); p != "" {
		return p, nil
	}
	return exec.LookPath("vint")
}
