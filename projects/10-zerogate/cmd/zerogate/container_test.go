package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// docker calls Docker in the folder of the project, and gives the output. What fails on purpose has its own test.
func docker(t *testing.T, args ...string) []byte {
	t.Helper()
	command := exec.Command("docker", args...)
	command.Dir = "../.."
	var problems bytes.Buffer
	command.Stderr = &problems
	output, err := command.Output()
	if err != nil {
		t.Fatalf("docker %q: %v\n%s\n%s", args, err, output, &problems)
	}
	return output
}

// needsDocker skips the test if nobody has asked for it. It needs Docker and some minutes.
func needsDocker(t *testing.T) {
	t.Helper()
	if os.Getenv("ZEROGATE_CONTAINER") != "1" {
		t.Skip("only with ZEROGATE_CONTAINER=1")
	}
}

// The demo from the README, and then everything that should not be possible.
func TestTheDemoWithContainers(t *testing.T) {
	needsDocker(t)
	t.Cleanup(func() { docker(t, "compose", "down", "--volumes") })
	docker(t, "compose", "up", "--build", "--detach")
	certs := filepath.Join(t.TempDir(), "certs")
	docker(t, "compose", "cp", "zerogate:/certs", certs)

	laptop, err := tls.LoadX509KeyPair(filepath.Join(certs, "laptop-8.pem"), filepath.Join(certs, "laptop-8.key"))
	if err != nil {
		t.Fatal(err)
	}
	// At the start, the gate is faster than the provider. Then it has no keys, and asks again after 10 seconds.
	status, body := 0, ""
	for start := time.Now(); status != 200 && time.Since(start) < time.Minute; time.Sleep(time.Second) {
		status, body = ask(t, certs, "/help", "alice")
	}
	if status != 200 || !strings.Contains(body, "X-Zerogate-User: alice") {
		t.Fatalf("status %d: %s", status, body)
	}
	for _, test := range []struct {
		path, user string
		laptop     []tls.Certificate
		want       int
	}{
		{"/help", "", nil, 401}, {"/", "alice", nil, 403}, {"/", "alice", []tls.Certificate{laptop}, 200},
		{"/admin", "alice", []tls.Certificate{laptop}, 403},
	} {
		if status, body := ask(t, certs, test.path, test.user, test.laptop...); status != test.want {
			t.Errorf("%s as %q: status %d, and not %d: %s", test.path, test.user, status, test.want, body)
		}
	}

	t.Run("walls", func(t *testing.T) {
		for _, service := range []string{"zerogate", "wiki", "provider"} {
			checkWalls(t, service)
		}
	})
	t.Run("the way around the gate", func(t *testing.T) {
		id := containerID(t, "wiki")
		if ports := docker(t, "port", id); len(ports) > 0 {
			t.Errorf("the wiki has a port: %s", ports)
		}
		// Here, Linux writes all ways out of a network. The one to everywhere has the destination 0.
		routes := proc(t, id, "net/route")
		if !strings.Contains(routes, "eth0") || regexp.MustCompile(`(?m)^\w+\t00000000\t`).MatchString(routes) {
			t.Errorf("the wiki can reach the internet, or has no network:\n%s", routes)
		}
		// This computer can reach the network of the containers. So somebody here finds the wiki, but has no certificate.
		address := strings.TrimSpace(string(docker(t, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", id)))
		for name, certificates := range map[string][]tls.Certificate{"nothing": nil, "a laptop": {laptop}} {
			client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, Certificates: certificates, // the attacker does not care whom he speaks to
			}}}
			answer, err := client.Get("https://" + net.JoinHostPort(address, "9443") + "/")
			if err == nil {
				answer.Body.Close()
				t.Errorf("with %s, the wiki says %s", name, answer.Status)
			} else if !strings.Contains(err.Error(), "remote error: tls:") {
				t.Errorf("with %s: %v. So this test shows nothing", name, err)
			}
		}
	})
}

// ask opens a page of the wiki through the gate. Without a user, there is no token.
func ask(t *testing.T, certs, path, user string, laptop ...tls.Certificate) (status int, body string) {
	t.Helper()
	ca, err := os.ReadFile(filepath.Join(certs, "public-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: laptop, ServerName: "wiki.example.com"},
	}}
	request, err := http.NewRequest("GET", "https://127.0.0.1:8443"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "wiki.example.com"
	if user != "" {
		answer, err := client.PostForm("http://127.0.0.1:9100/token", url.Values{"user": {user}, "groups": {"staff"}})
		if err != nil {
			return 0, err.Error() // it has not started yet
		}
		token, _ := io.ReadAll(answer.Body)
		answer.Body.Close()
		request.Header.Set("Authorization", "Bearer "+string(token))
	}
	answer, err := client.Do(request)
	if err != nil {
		return 0, err.Error()
	}
	defer answer.Body.Close()
	text, _ := io.ReadAll(answer.Body)
	return answer.StatusCode, string(text)
}

func containerID(t *testing.T, service string) string {
	t.Helper()
	id := strings.TrimSpace(string(docker(t, "compose", "ps", "--quiet", service)))
	if id == "" {
		t.Fatalf("%s does not work: %s", service, docker(t, "compose", "logs", service))
	}
	return id
}

// proc reads what Linux says about the first process in a container. The settings of Docker only say what we want.
func proc(t *testing.T, id, name string) string {
	t.Helper()
	pid := strings.TrimSpace(string(docker(t, "inspect", "--format", "{{.State.Pid}}", id)))
	data, err := os.ReadFile(filepath.Join("/proc", pid, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func checkWalls(t *testing.T, service string) {
	t.Helper()
	id := containerID(t, service)
	status := proc(t, id, "status")
	for _, want := range []string{
		`Uid:\t65532\t65532\t65532\t65532`, `Gid:\t65532\t65532\t65532\t65532`, `NoNewPrivs:\t1`, `Seccomp:\t2`,
		`CapInh:\t0{16}`, `CapPrm:\t0{16}`, `CapEff:\t0{16}`, `CapBnd:\t0{16}`, `CapAmb:\t0{16}`,
	} {
		if !regexp.MustCompile(`(?m)^` + want + `$`).MatchString(status) {
			t.Errorf("%s: there is no %s in\n%s", service, want, status)
		}
	}
	// In each line: number, number, device, folder, place, options.
	found := 0
	for line := range strings.Lines(proc(t, id, "mountinfo")) {
		fields := strings.Fields(line)
		if place := fields[4]; place == "/" || place == "/settings/zerogate.json" || place == "/certs" {
			found++
			if !slices.Contains(strings.Split(fields[5], ","), "ro") {
				t.Errorf("%s: %s can be changed", service, place)
			}
		}
	}
	if found == 0 {
		t.Errorf("%s: there is no filesystem, so this test shows nothing", service)
	}
}

// What is in the image of the gate? One program, and nothing that helps an intruder.
func TestTheImage(t *testing.T) {
	needsDocker(t)
	docker(t, "build", "--target", "zerogate", "--tag", "zerogate", ".")
	id := strings.TrimSpace(string(docker(t, "create", "zerogate")))
	t.Cleanup(func() { docker(t, "rm", id) })

	programs, lists := map[string]string{}, 0
	var list struct {
		Metadata struct {
			Component struct{ Hashes []struct{ Content string } }
		}
		Components []struct{ Name string }
	}
	files := tar.NewReader(bytes.NewReader(docker(t, "export", id)))
	for {
		file, err := files.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if file.Mode&0o6000 != 0 {
			t.Errorf("%s runs with the rights of somebody else (setuid)", file.Name)
		}
		if file.Name == "log/" && (file.Uid != 65532 || file.Mode&0o777 != 0o700) {
			t.Errorf("the folder for the log belongs to %d, and has the mode %o", file.Uid, file.Mode)
		}
		content := bufio.NewReader(files)
		if start, _ := content.Peek(4); string(start) == "\x7fELF" { // a program or a library
			sum := sha256.New()
			io.Copy(sum, content)
			programs[file.Name] = fmt.Sprintf("%x", sum.Sum(nil))
		}
		if file.Name == "zerogate.cdx.json" {
			lists++
			if err := json.NewDecoder(content).Decode(&list); err != nil {
				t.Errorf("the SBOM: %v", err)
			}
		}
	}
	if len(programs) != 1 || programs["zerogate"] == "" {
		t.Errorf("the programs are %v, and not only zerogate", programs)
	}
	if lists != 1 || len(list.Metadata.Component.Hashes) != 1 || list.Metadata.Component.Hashes[0].Content != programs["zerogate"] {
		t.Errorf("the SBOM is not about this program: %+v", list)
	}
	for _, want := range []string{"std", "tzdata"} {
		if !slices.ContainsFunc(list.Components, func(part struct{ Name string }) bool { return part.Name == want }) {
			t.Errorf("there is no %s in the SBOM: %+v", want, list.Components)
		}
	}
	t.Logf("in the image: %+v", list.Components)
}

// The gate can write only one thing: its log. And this must also work without root, in a new volume.
func TestTheLogInAContainer(t *testing.T) {
	needsDocker(t)
	docker(t, "build", "--target", "zerogate", "--tag", "zerogate", ".")
	const volume = "zerogate-test-log"
	t.Cleanup(func() { docker(t, "volume", "rm", "--force", volume) })
	settings := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(settings, []byte(`{"without_login": true, "routes": [{"host": "a", "upstream": "http://127.0.0.1:9001"}],
		"audit": {"log": "/log/audit.log", "state": "/log/audit.state"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	walls := []string{"--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--volume", volume + ":/log", "--volume", settings + ":/settings/zerogate.json:ro"}
	gate := func(args ...string) string {
		t.Helper()
		return string(docker(t, slices.Concat([]string{"run", "--rm"}, walls, []string{"zerogate"}, args)...))
	}
	gate("new-log", "--key", "/log/audit.key", "--state", "/log/audit.state")
	id := strings.TrimSpace(string(docker(t, slices.Concat([]string{"run", "--detach"}, walls, []string{"zerogate"})...)))
	t.Cleanup(func() { docker(t, "rm", "--force", id) })
	for start := time.Now(); !strings.Contains(string(docker(t, "logs", id)), `"msg":"start"`); time.Sleep(100 * time.Millisecond) {
		if time.Since(start) > 30*time.Second {
			t.Fatal("the gate does not start")
		}
	}
	docker(t, "stop", id)
	if code := strings.TrimSpace(string(docker(t, "inspect", "--format", "{{.State.ExitCode}}", id))); code != "0" {
		t.Errorf("after docker stop, the exit code is %s", code)
	}
	// This gives an error if something is missing in the log.
	gate("verify-log", "--key", "/log/audit.key", "--state", "/log/audit.state", "/log/audit.log")
	// The image has the time zones for the rules, and can test them.
	examples, err := filepath.Abs("../../examples")
	if err != nil {
		t.Fatal(err)
	}
	walls = append(walls, "--volume", examples+":/examples:ro")
	if output := gate("test-policy", "--config", "/examples/zerogate.json", "--tests", "/examples/policy-tests.json"); !strings.Contains(output, "ok     allow") {
		t.Errorf("the rules: %s", output)
	}
}
