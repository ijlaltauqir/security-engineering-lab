package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// build makes a program of this project, as the Dockerfile does it.
func build(t *testing.T, name string) string {
	t.Helper()
	return buildIn(t, "../..", name)
}

func buildIn(t *testing.T, project, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	command := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/"+name)
	command.Dir = project
	command.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	return path
}

func purls(list bom) (found []string) {
	for _, part := range list.Components {
		found = append(found, part.PURL)
	}
	return found
}

// The README says that the gate has no package of other people in it. This is the proof.
func TestTheGateIsOnlyGo(t *testing.T) {
	path := build(t, "zerogate")
	var out bytes.Buffer
	if err := run(path, "", &out); err != nil {
		t.Fatal(err)
	}
	var list bom
	if err := json.Unmarshal(out.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if want := []string{"pkg:golang/std@" + strings.TrimPrefix(runtime.Version(), "go")}; !slices.Equal(purls(list), want) {
		t.Errorf("there is %q in it, and not only %q", purls(list), want)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	program := list.Metadata.Component
	if len(program.Hashes) != 1 || program.Hashes[0].Content != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Errorf("the hash is %v", program.Hashes)
	}
	if list.Format != "CycloneDX" || list.SpecVersion != "1.6" || !strings.HasSuffix(program.Name, "/10-zerogate") {
		t.Errorf("the list is %s %s for %s", list.Format, list.SpecVersion, program.Name)
	}
	if len(list.Dependencies) != 1 || list.Dependencies[0].Ref != program.Ref || list.Dependencies[0].DependsOn[0] != list.Components[0].Ref {
		t.Errorf("who needs what: %+v", list.Dependencies)
	}
	// This was built without Git, so nobody knows the version. Then there is none, and not the word "(devel)".
	if program.Version != "" || strings.Contains(program.PURL, "@") {
		t.Errorf("the program is %q, %q", program.Version, program.PURL)
	}
	// The same program gives the same list, so two lists can be compared.
	var again bytes.Buffer
	if err := run(path, "", &again); err != nil || !bytes.Equal(out.Bytes(), again.Bytes()) {
		t.Errorf("the second list is different, error %v", err)
	}
}

// So you can look if the program in the image is really from this source code. Without -trimpath, the name of the folder
// would be in the program, and it would be different on each computer.
func TestEverybodyBuildsTheSameProgram(t *testing.T) {
	other := t.TempDir()
	for _, name := range []string{"cmd", "internal"} {
		if err := os.CopyFS(filepath.Join(other, name), os.DirFS("../../"+name)); err != nil {
			t.Fatal(err)
		}
	}
	module, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "go.mod"), module, 0o600); err != nil {
		t.Fatal(err)
	}
	here, errHere := os.ReadFile(build(t, "zerogate"))
	there, errThere := os.ReadFile(buildIn(t, other, "zerogate"))
	if errHere != nil || errThere != nil || len(here) == 0 || !bytes.Equal(here, there) {
		t.Errorf("the two programs are different: %d and %d bytes, %v, %v", len(here), len(there), errHere, errThere)
	}
}

// The gate has no packages, so this needs a program that does not exist.
func TestPackagesOfOthers(t *testing.T) {
	list := describe(&buildinfo.BuildInfo{
		GoVersion: "go1.27.5",
		Main:      debug.Module{Path: "example.com/program", Version: "v1.2.3"},
		Deps: []*debug.Module{
			{Path: "example.com/a", Version: "v1.0.0"},
			{Path: "example.com/b", Version: "v2.0.0+incompatible"},
			// Somebody has put his own copy there. A list with the old name would be wrong.
			{Path: "example.com/c", Version: "v3.0.0", Replace: &debug.Module{Path: "example.org/fork", Version: "v3.0.1"}},
			{Path: "example.com/d", Version: "v4.0.0", Replace: &debug.Module{Path: "../d"}},
		},
	}, [32]byte{})
	want := []string{"pkg:golang/std@1.27.5", "pkg:golang/example.com/a@v1.0.0", "pkg:golang/example.com/b@v2.0.0%2Bincompatible",
		"pkg:golang/example.org/fork@v3.0.1", "pkg:golang/../d"}
	if !slices.Equal(purls(list), want) {
		t.Errorf("%q, and not %q", purls(list), want)
	}
	if list.Metadata.Component.PURL != "pkg:golang/example.com/program@v1.2.3" {
		t.Errorf("the program is %+v", list.Metadata.Component)
	}
}

const tzdata = "Package: tzdata\nVersion: 2026c-0+deb13u1\nArchitecture: all\nDescription: time zones\n Package: this is only text\n"

func packages(t *testing.T, files map[string]string) string {
	t.Helper()
	folder := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

func TestDebianPackages(t *testing.T) {
	folder := packages(t, map[string]string{
		"tzdata": tzdata, "tzdata.md5sums": "0123  usr/share/zoneinfo/UTC\n",
		"base": "Package: base-files\nVersion: 1:13.8\nArchitecture: amd64\n",
	})
	found, err := readPackages(folder)
	want := []string{"pkg:deb/debian/base-files@1%3A13.8?arch=amd64", "pkg:deb/debian/tzdata@2026c-0%2Bdeb13u1?arch=all"}
	if got := purls(bom{Components: found}); err != nil || !slices.Equal(got, want) {
		t.Errorf("%q, and not %q, error %v", got, want, err)
	}
}

// A list that is not complete is worse than none, because somebody will believe it.
func TestWithAMistakeThereIsNoList(t *testing.T) {
	good := build(t, "echo")
	text := filepath.Join(t.TempDir(), "text")
	if err := os.WriteFile(text, []byte("this is no program"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct{ program, packages, want string }{
		"no program":      {"does-not-exist", "", "no such file"},
		"a text":          {text, "", "unrecognized file format"},
		"no folder":       {good, "does-not-exist", "no such file"},
		"an empty folder": {good, packages(t, nil), "no packages"},
		"only md5sums":    {good, packages(t, map[string]string{"a.md5sums": tzdata}), "no packages"},
		"something else":  {good, packages(t, map[string]string{"a": tzdata, "b": "hello"}), "b: this is not about a Debian package"},
		"no version":      {good, packages(t, map[string]string{"a": "Package: a\nArchitecture: all\n"}), "not about a Debian package"},
	} {
		var out bytes.Buffer
		if err := run(test.program, test.packages, &out); err == nil || !strings.Contains(err.Error(), test.want) || out.Len() > 0 {
			t.Errorf("%s: error %v, and not %q. The output has %d bytes", name, err, test.want, out.Len())
		}
	}
}
