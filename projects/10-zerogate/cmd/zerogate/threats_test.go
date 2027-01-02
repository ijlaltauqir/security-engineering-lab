package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The threat model names a test for each protection. If somebody deletes or renames this test, the document would
// promise something that nobody checks any more.
func TestEachThreatHasARealTest(t *testing.T) {
	document, err := os.ReadFile("../../THREATS.md")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("../../*/*/*_test.go")
	if err != nil || len(files) < 20 {
		t.Fatalf("there are %d files with tests, error %v", len(files), err)
	}
	known := map[string]bool{}
	for _, file := range files {
		code, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(`).FindAllSubmatch(code, -1) {
			known[string(found[1])] = true
		}
	}

	_, questions, _ := strings.Cut(string(document), "## The six questions")
	questions, _, _ = strings.Cut(questions, "## What I found")
	rows := 0
	name := regexp.MustCompile("`((?:Test|Fuzz)\\w+)`")
	for row := range strings.Lines(questions) {
		if !strings.HasPrefix(row, "|") || strings.HasPrefix(row, "|---") || strings.HasPrefix(row, "| Attack") {
			continue
		}
		rows++
		names := name.FindAllStringSubmatch(row, -1)
		if len(names) == 0 {
			t.Errorf("there is no test for %s", row)
		}
		for _, found := range names {
			if !known[found[1]] {
				t.Errorf("there is no %s, but this row needs it: %s", found[1], row)
			}
		}
	}
	if rows < 30 {
		t.Errorf("there are only %d rows, so this test does not read the document correctly", rows)
	}
}
