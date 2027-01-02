// Command sbom writes the list of everything that is in a Go program: an SBOM (software bill of materials), in the
// format CycloneDX. When there is news about a hole in some package, this list says if we have it.
//
//	sbom zerogate > zerogate.cdx.json
//	sbom --packages /var/lib/dpkg/status.d zerogate      with the Debian packages around it, for a container
//
// It reads the finished program, and not go.mod, because Go writes into each program what it was built from. So
// the list cannot be about another version than the one that runs.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// These are the parts of CycloneDX 1.6 that we need.
type (
	bom struct {
		Schema       string       `json:"$schema"`
		Format       string       `json:"bomFormat"`
		SpecVersion  string       `json:"specVersion"`
		Version      int          `json:"version"`
		Metadata     metadata     `json:"metadata"`
		Components   []component  `json:"components"`
		Dependencies []dependency `json:"dependencies"`
	}
	metadata struct {
		Component component `json:"component"`
	}
	component struct {
		Type       string     `json:"type"`
		Ref        string     `json:"bom-ref"`
		Name       string     `json:"name"`
		Version    string     `json:"version,omitempty"`
		PURL       string     `json:"purl"` // the name of a package that all scanners understand
		Hashes     []hash     `json:"hashes,omitempty"`
		Properties []property `json:"properties,omitempty"`
	}
	hash struct {
		Algorithm string `json:"alg"`
		Content   string `json:"content"`
	}
	property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	dependency struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}
)

func main() {
	packages := flag.String("packages", "", "a folder with one file for each Debian package, as in distroless images")
	flag.Usage = func() { fmt.Fprintln(os.Stderr, "usage: sbom [--packages FOLDER] PROGRAM") }
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Arg(0), *packages, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "sbom:", err)
		os.Exit(1)
	}
}

func run(program, packages string, out io.Writer) error {
	list, err := read(program)
	if err != nil {
		return err
	}
	if packages != "" {
		debian, err := readPackages(packages)
		if err != nil {
			return err
		}
		list.Components = append(list.Components, debian...)
	}
	// There is no time and no random number in it. So the same program always gives the same list.
	text, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	_, err = out.Write(append(text, '\n'))
	return err
}

// read makes the list for one program.
func read(path string) (bom, error) {
	// Only once, so the hash and the list are about the same bytes.
	data, err := os.ReadFile(path)
	if err != nil {
		return bom{}, err
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return bom{}, fmt.Errorf("%s: %w", path, err)
	}
	if info.Main.Path == "" {
		return bom{}, fmt.Errorf("%s: it does not say from which module it is", path)
	}
	return describe(info, sha256.Sum256(data)), nil
}

func describe(info *buildinfo.BuildInfo, sum [sha256.Size]byte) bom {
	program := golang("application", info.Main.Path, info.Main.Version)
	program.Hashes = []hash{{"SHA-256", fmt.Sprintf("%x", sum)}}
	for _, setting := range info.Settings {
		program.Properties = append(program.Properties, property{"go:" + setting.Key, setting.Value})
	}

	// Most of the code in a Go program is from Go itself, and this is easy to forget: it is not in go.mod as a package.
	components := []component{golang("library", "std", strings.TrimPrefix(info.GoVersion, "go"))}
	for _, module := range info.Deps {
		if module.Replace != nil { // then this is the code that is really in it
			module = module.Replace
		}
		components = append(components, golang("library", module.Path, module.Version))
	}
	needs := dependency{Ref: program.Ref}
	for _, part := range components {
		needs.DependsOn = append(needs.DependsOn, part.Ref)
	}
	return bom{
		Schema: "http://cyclonedx.org/schema/bom-1.6.schema.json", Format: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Metadata: metadata{program}, Components: components, Dependencies: []dependency{needs},
	}
}

func golang(kind, name, version string) component {
	purl := "pkg:golang/" + name
	if version == "(devel)" { // Go says this if it does not know the version
		version = ""
	}
	if version != "" {
		purl += "@" + url.QueryEscape(version)
	}
	return component{Type: kind, Ref: purl, Name: name, Version: version, PURL: purl}
}

// readPackages reads what is in the image around the program. Distroless has no dpkg, but it keeps one file for
// each package with the same lines that dpkg has.
func readPackages(folder string) (found []component, err error) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".md5sums") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(folder, entry.Name()))
		if err != nil {
			return nil, err
		}
		fields := map[string]string{}
		for lines := bufio.NewScanner(bytes.NewReader(data)); lines.Scan(); {
			if name, value, ok := strings.Cut(lines.Text(), ": "); ok {
				fields[name] = value
			}
		}
		name, version, machine := fields["Package"], fields["Version"], fields["Architecture"]
		if name == "" || version == "" || machine == "" {
			return nil, fmt.Errorf("%s: this is not about a Debian package", filepath.Join(folder, entry.Name()))
		}
		purl := fmt.Sprintf("pkg:deb/debian/%s@%s?arch=%s", name, url.QueryEscape(version), machine)
		found = append(found, component{Type: "library", Ref: purl, Name: name, Version: version, PURL: purl})
	}
	// An empty list would look as if there was nothing to worry about.
	if len(found) == 0 {
		return nil, errors.New(folder + ": there are no packages in it")
	}
	slices.SortFunc(found, func(a, b component) int { return cmp.Compare(a.Ref, b.Ref) })
	return found, nil
}
