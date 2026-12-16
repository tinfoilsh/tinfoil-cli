package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"

	"golang.org/x/crypto/ssh"
)

func TestInteractiveInstallDemo(t *testing.T) {
	if os.Getenv("ATTEST_SSH_DEMO") == "" {
		t.Skip("set ATTEST_SSH_DEMO=1 to exercise the install prompt")
	}
	home := os.Getenv("ATTEST_SSH_DEMO_HOME")
	if home == "" {
		home = t.TempDir()
	}
	profile := sshProfile{name: "demo-enclave", hostName: "enclave.example.com", port: 22, user: "root", hostKey: testHostKey(t)}
	t.Logf("Installing into %s", home)
	fmt.Fprintln(os.Stderr, "Attestation successful.")
	if err := profile.installTo(home, os.Stdin, os.Stderr, true, false); err != nil {
		t.Fatal(err)
	}
}

func testHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestHasTopLevelInclude(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"empty", "", false},
		{"first line", "Include tinfoil/*.conf\n\nHost other\n", true},
		{"after comment", "# comment\nInclude tinfoil/*.conf\n", true},
		{"after host", "Host other\nInclude tinfoil/*.conf\n", false},
		{"wrong glob", "Include other/*.conf\n", false},
		{"commented", "# Include tinfoil/*.conf\nHost other\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := hasTopLevelInclude([]byte(tc.in)); got != tc.want {
				t.Fatalf("hasTopLevelInclude(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestInstallToAddsProfileAndPromptsInclude(t *testing.T) {
	home := t.TempDir()
	profile := sshProfile{name: "my-container", hostName: "enclave.example.com", port: 22, user: "root", hostKey: testHostKey(t)}

	var out bytes.Buffer
	if err := profile.installTo(home, strings.NewReader("y\n"), &out, true, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Added SSH profile my-container") {
		t.Fatalf("added message missing: %s", out.String())
	}
	if !strings.Contains(out.String(), "Added Include tinfoil/*.conf") {
		t.Fatalf("include message missing: %s", out.String())
	}
	if !strings.HasSuffix(strings.TrimSpace(out.String()), "Connect with: ssh my-container") {
		t.Fatalf("connect should be last: %s", out.String())
	}

	conf, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(conf, []byte("Include tinfoil/*.conf\n")) {
		t.Fatalf("config = %q", conf)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh", "tinfoil", "my-container.conf")); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if err := profile.installTo(home, strings.NewReader(""), &out, true, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Updated SSH profile my-container") {
		t.Fatalf("updated message missing: %s", out.String())
	}
	if strings.Contains(out.String(), "Add it now") {
		t.Fatalf("prompted again after include exists: %s", out.String())
	}
	if !strings.HasSuffix(strings.TrimSpace(out.String()), "Connect with: ssh my-container") {
		t.Fatalf("connect should be last: %s", out.String())
	}
}

func TestInstallToDeclinedIncludeLeavesConfig(t *testing.T) {
	home := t.TempDir()
	profile := sshProfile{name: "my-container", hostName: "enclave.example.com", port: 22, user: "root", hostKey: testHostKey(t)}

	var out bytes.Buffer
	if err := profile.installTo(home, strings.NewReader("n\n"), &out, true, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Note: For your SSH client to use this profile") {
		t.Fatalf("help missing: %s", out.String())
	}
	if strings.Contains(out.String(), "Then connect with") {
		t.Fatalf("stale connect line in help: %s", out.String())
	}
	if !strings.HasSuffix(strings.TrimSpace(out.String()), "Connect with: ssh my-container") {
		t.Fatalf("connect should be last: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh", "config")); !os.IsNotExist(err) {
		t.Fatalf("config should not be created, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh", "tinfoil", "my-container.conf")); err != nil {
		t.Fatal(err)
	}
}

func TestInstallToNonInteractiveDoesNotWriteConfig(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	existing := []byte("Host other\n  HostName example.com\n")
	if err := os.WriteFile(filepath.Join(home, ".ssh", "config"), existing, 0o600); err != nil {
		t.Fatal(err)
	}
	profile := sshProfile{name: "my-container", hostName: "enclave.example.com", port: 22, user: "root", hostKey: testHostKey(t)}

	var out bytes.Buffer
	if err := profile.installTo(home, strings.NewReader(""), &out, false, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, existing) {
		t.Fatalf("config changed without consent: %q", got)
	}
	if !strings.Contains(out.String(), "Note: For your SSH client to use this profile") {
		t.Fatalf("help missing: %s", out.String())
	}
}

func TestInstallToExistingIncludeIsSilent(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	existing := []byte("Include tinfoil/*.conf\n\nHost other\n")
	configPath := filepath.Join(home, ".ssh", "config")
	if err := os.WriteFile(configPath, existing, 0o600); err != nil {
		t.Fatal(err)
	}
	profile := sshProfile{name: "my-container", hostName: "enclave.example.com", port: 22, user: "root", hostKey: testHostKey(t)}

	var out bytes.Buffer
	if err := profile.installTo(home, strings.NewReader("y\n"), &out, true, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, existing) {
		t.Fatalf("config changed: %q", got)
	}
	if strings.Contains(out.String(), "Include") {
		t.Fatalf("mentioned Include when it already existed: %s", out.String())
	}
}

func TestInstallToYesFlagWritesInclude(t *testing.T) {
	home := t.TempDir()
	profile := sshProfile{name: "my-container", hostName: "enclave.example.com", port: 22, user: "root", hostKey: testHostKey(t)}

	var out bytes.Buffer
	if err := profile.installTo(home, strings.NewReader(""), &out, false, true); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(conf, []byte("Include tinfoil/*.conf\n")) {
		t.Fatalf("config = %q", conf)
	}
}

func TestUnsafeProfileIsNeitherInstalledNorPrinted(t *testing.T) {
	const directive = "\nMatch exec true"
	valid := func() sshProfile {
		jump := sshProfile{name: "work.perimeter", hostName: "perimeter.example.com", port: 22, user: "device", hostKey: testHostKey(t), hostKeyAlias: "perimeter.example.com"}
		return sshProfile{resourceID: "https://cp.example/org/user/11111111-1111-4111-8111-111111111111", name: "work", hostName: "work.example.com", port: 22, user: "sandbox", hostKey: testHostKey(t), hostKeyAlias: "work.example.com", jump: &jump}
	}
	cases := []struct {
		name   string
		change func(*sshProfile)
	}{
		{"name adds a directive", func(p *sshProfile) { p.name += directive + "\nHost work" }},
		{"name leaves the profile directory", func(p *sshProfile) { p.name = "../config" }},
		{"jump name", func(p *sshProfile) { p.jump.name += directive }},
		{"resource", func(p *sshProfile) { p.resourceID += directive }},
		{"host name", func(p *sshProfile) { p.hostName += directive }},
		{"user", func(p *sshProfile) { p.user += directive }},
		{"host key alias", func(p *sshProfile) { p.hostKeyAlias += directive }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			profile := valid()
			tc.change(&profile)
			var out bytes.Buffer
			if err := profile.installTo(home, strings.NewReader(""), &out, false, true); err == nil {
				t.Fatalf("installed an unsafe profile: %s", out.String())
			}
			if written, err := os.ReadDir(home); err != nil || len(written) != 0 {
				t.Fatalf("install wrote %v (err=%v)", written, err)
			}
			out.Reset()
			if err := profile.printTo(&out); err == nil || out.Len() != 0 {
				t.Fatalf("printed an unsafe profile (err=%v): %s", err, out.String())
			}
		})
	}

	var out bytes.Buffer
	if err := valid().printTo(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Host work\n", "  ProxyJump work.perimeter\n", "# ~/.ssh/tinfoil/work.known_hosts\nperimeter.example.com "} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("printed profile lacks %q:\n%s", want, out.String())
		}
	}
}

func TestConnectionProgressRepeatsAndStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		stop := startConnectionProgress(&out, "Looking up work")
		defer stop()
		time.Sleep(25 * time.Second)
		synctest.Wait()
		stop()
		before := out.String()
		time.Sleep(time.Minute)
		if strings.Count(before, "Looking up work") != 3 || out.String() != before {
			t.Fatalf("progress must repeat every 10s and stop when finished: %q", out.String())
		}
	})
}

type testEvidence struct {
	expires time.Time
	keys    []document.CryptoMaterialItem
}

func (v *testEvidence) FreshnessExpiresAt() time.Time { return v.expires }
func (v *testEvidence) CryptoMaterialData(id, format string) (string, bool) {
	return verify.CryptoMaterialData(v.keys, id, format)
}
