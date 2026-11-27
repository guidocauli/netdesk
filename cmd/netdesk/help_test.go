package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCmdHelp(t *testing.T) {
	var b bytes.Buffer
	if err := cmdHelp(&b, nil); err != nil || !strings.Contains(b.String(), "gestione") || !strings.Contains(b.String(), "Guido Cauli") {
		t.Errorf("elenco: %v\n%s", err, b.String())
	}
	b.Reset()
	if err := cmdHelp(&b, []string{"correlazione"}); err != nil || !strings.HasPrefix(b.String(), "# Correlazione") || strings.Contains(b.String(), "help:") {
		t.Errorf("argomento: %v", err)
	}
	b.Reset()
	if err := cmdHelp(&b, []string{"REST", "API"}); err != nil || !strings.Contains(b.String(), "/api/v1/") {
		t.Errorf("titolo su più parole: %v", err)
	}
	b.Reset()
	if err := cmdHelp(&b, []string{"--search", "token"}); err != nil || !strings.Contains(b.String(), "sicurezza") {
		t.Errorf("ricerca: %v\n%s", err, b.String())
	}
	if err := cmdHelp(&b, []string{"--search"}); err == nil {
		t.Error("ricerca vuota")
	}
	if err := cmdHelp(&b, []string{"merge"}); err == nil || !strings.Contains(err.Error(), "ne parlano") {
		t.Errorf("parola non argomento: %v", err)
	}
	if err := cmdHelp(&b, []string{"zzzz"}); err == nil {
		t.Error("argomento inesistente")
	}
}
