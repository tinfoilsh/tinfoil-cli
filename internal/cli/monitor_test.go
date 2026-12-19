package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	perimeter "github.com/tinfoilsh/confidential-agent-monitor/client/owner"
	"github.com/tinfoilsh/tinfoil-cli/internal/connection"
	"github.com/tinfoilsh/tinfoil-cli/internal/owner"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"golang.org/x/crypto/ssh"
)

func TestManagedTrustPrecedesCredentials(t *testing.T) {
	commandState := newCommandFixture()
	t.Setenv(envKnownConfigs, filepath.Join(t.TempDir(), "known-configs.json"))
	for _, test := range []struct{ kind, prefix string }{{"sandbox", "/tinfoil/containers"}, {"monitor", "/tinfoil/containers"}, {"monitor", "/acme/confidential-agent-monitor"}, {"sandbox", "/user-9c4a7f21-e0b8-36d5-6a13-c8fe42d907ab/confidential-agent-sandbox"}} {
		require.NoError(t, os.WriteFile(os.Getenv(envKnownConfigs), []byte(`{"mode":"frozen","allow":{}}`), 0600))
		row := containerView{Repo: managedRepo(test.kind), Domain: "work.example", Config: "containers: [{env: [{OWNER: owner}]}]"}
		row.ConfigName = test.prefix + "/" + storageHash([]byte(row.Config))
		_, err := resolveWorkload(testStreams(), commandState.rootOpts, commandState.trustOpts, row, row.Repo, verify.Pin{})
		require.ErrorContains(t, err, "mode: frozen")
		target, err := resolveWorkload(testStreams(), commandState.rootOpts, commandState.trustOpts, row, row.Repo, projectPin(strings.TrimPrefix(test.prefix, "/")))
		require.NoError(t, err)
		row.Config += "\n# changed"
		_, err = resolveWorkload(testStreams(), commandState.rootOpts, commandState.trustOpts, row, row.Repo, target.source)
		require.ErrorContains(t, err, "digest")
		row.ConfigName = test.prefix + "/" + storageHash([]byte(row.Config))
		_, err = resolveWorkload(testStreams(), commandState.rootOpts, commandState.trustOpts, row, row.Repo, target.source)
		require.ErrorContains(t, err, "does not match --project")
	}
	for _, env := range []string{"[{OWNER: null}]", "[{}]", "[{OWNER: a}, {OWNER: b}]"} {
		_, err := measuredEnvironment("containers: [{env: " + env + "}]")
		require.Error(t, err)
	}
}

type monitorTestVerifier struct{ host ssh.PublicKey }

func (v monitorTestVerifier) MonitorHost(string, verify.Pin) (ssh.PublicKey, error) {
	return v.host, nil
}
func (v monitorTestVerifier) MonitorSession(string, verify.Pin) ([]byte, error) {
	panic("unexpected Perimeter session verification")
}
func (v monitorTestVerifier) RelayEvidence(verify.Pin, []byte, []byte) (connection.Evidence, error) {
	panic("unexpected sandbox verification")
}

func TestMonitorPanelAndNativeTransportAgainstRealMonitor(t *testing.T) {
	source := os.Getenv("TINFOIL_MONITOR_TEST_SOURCE")
	if source == "" {
		source = filepath.Join("..", "..", "..", "confidential-agent-monitor")
	}
	if _, err := os.Stat(filepath.Join(source, "internal", "tinfoil", "ownerauth")); err != nil {
		t.Skip("no Monitor checkout next to tinfoil-cli")
	}
	binary := filepath.Join(t.TempDir(), "monitor")
	build := exec.Command("go", "build", "-o", binary, ".")
	build.Dir, build.Env = source, append(os.Environ(), "GOWORK=off")
	output, err := build.CombinedOutput()
	require.NoError(t, err, string(output))
	home := t.TempDir()
	seed := testSeed(t)
	identity := filepath.Join(home, "owner")
	require.NoError(t, ensureOwnerSSHKey(identity, seed))
	hostPath := filepath.Join(home, "host")
	hostSigner, err := ensureSSHIdentity(hostPath, nil)
	require.NoError(t, err)
	sshAddress := freeAddress(t)
	cmd := exec.Command(binary, "-production", "-ssh-host-key", hostPath, "-owner-session-key", monitorOwnerSessionKey(t), "-bucket", "file://"+t.TempDir()+"?no_tmp_dir=1", "-api", freeAddress(t), "-listen", sshAddress)
	cmd.Env = append(os.Environ(), "MONITOR_OWNER_PUBLIC_KEY="+ed25519PublicKeyString(seed))
	var logs bytes.Buffer
	cmd.Stderr = &logs
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	})
	require.Eventually(t, func() bool {
		conn, err := net.Dial("tcp", sshAddress)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}, 10*time.Second, 50*time.Millisecond)
	host, port, err := net.SplitHostPort(sshAddress)
	require.NoError(t, err)
	number, err := strconv.Atoi(port)
	require.NoError(t, err)
	scope := owner.Scope{ControlplaneURL: "https://cp.example", UserID: "user_owner"}
	row := owner.Workload{Container: containerView{ID: "11111111-1111-4111-8111-111111111111", Name: "monitor", Domain: host, SSHPort: number, Status: statusRunning, OwnerKeyMode: "umk"}, Environment: map[string]string{monitorOwnerEnv: ed25519PublicKeyString(seed)}}
	service := &owner.Service{ConfigPath: filepath.Join(home, "config.json"), Home: func() (string, error) { return home, nil }, IdentityFile: identity}
	session, err := service.ConnectMonitor(t.Context(), scope, nil, &row, true, monitorTestVerifier{host: hostSigner.PublicKey()})
	require.NoError(t, err)
	defer session.Close()
	synced := containerView{ID: "22222222-2222-4222-8222-222222222222", Name: "synced", Status: statusRunning, ClerkUserID: scope.UserID, OwnerKeyMode: "tmk"}
	policy := sandboxNetworkPolicy(row.ID)
	synced.NetworkPolicy = &policy
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/containers/"+synced.ID, r.URL.Path)
		json.NewEncoder(w).Encode(synced)
	}))
	defer api.Close()
	commandState := newCommandFixture()
	err = relinkSandbox(testStreams(), commandState.identityOpts, commandState.rootOpts, commandState.trustOpts, t.Context(), accountScope(scope), testCPClient(cliConfig{ControlplaneURL: api.URL}), &monitorSession{session}, row.ID, synced.ID)
	require.ErrorContains(t, err, "a UMK Perimeter cannot serve the synced bunker", "custody must be checked before reviewing the missing workload configuration")
	dir := fixtureResourceDirectory(service.ConfigPath, accountScope(scope), row.ID, row.Name)
	nativeSandboxTransport(t, sshAddress, hostSigner.PublicKey(), dir)
	ownerProfile := sshProfile{name: "personal", hostName: host, port: number, user: "owner", identityFile: identity, hostKey: hostSigner.PublicKey(), hostKeyAlias: "monitor.example"}
	config, pins := filepath.Join(home, "owner_config"), filepath.Join(home, "owner_pins")
	require.NoError(t, os.WriteFile(config, []byte(ownerProfile.render()), 0o600))
	if _, err := exec.LookPath("ssh"); err == nil {
		for index, key := range []ssh.PublicKey{hostSigner.PublicKey(), testHostKey(t)} {
			ownerProfile.hostKey = key
			require.NoError(t, os.WriteFile(pins, []byte(ownerProfile.pin()), 0o600))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			output, err := exec.CommandContext(ctx, "ssh", "-F", config, "-o", "BatchMode=yes", "-o", "UserKnownHostsFile="+pins, "personal", "true").CombinedOutput()
			cancel()
			require.Error(t, err, "Monitor refuses interactive sessions")
			require.Equal(t, index != 0, strings.Contains(string(output), "Host key verification failed"), string(output))
			if index == 0 {
				require.Contains(t, string(output), "open failed")
			}
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	var stderr bytes.Buffer
	command := &cobra.Command{}
	command.SetContext(ctx)
	input, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer input.Close()
	command.SetIn(input)
	command.SetOut(writer)
	command.SetErr(&stderr)
	done := make(chan error, 1)
	go func() {
		err := serveMonitorPanel(command, &monitorSession{session}, "127.0.0.1:0", openBrowser)
		writer.Close()
		done <- err
	}()
	line, err := bufio.NewReader(reader).ReadString('\n')
	require.NoError(t, err)
	panelURL := strings.TrimSpace(strings.TrimPrefix(line, "Local Perimeter panel: "))
	response, err := http.Get(panelURL)
	require.NoError(t, err)
	response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("panel did not stop after cancellation")
	}
	require.NotContains(t, stderr.String(), "Press Enter", "noninteractive forwarding must not prompt")
}

// nativeSandboxTransport runs native ssh and scp with an installed sandbox profile that
// jumps through the real Monitor to a real sshd published on a sandbox reverse route.
func nativeSandboxTransport(t *testing.T, monitorAddress string, monitorKey ssh.PublicKey, monitorDir string) {
	t.Helper()
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		t.Log("native transport not exercised: no sshd")
		return
	}
	work := t.TempDir()
	hostSigner, err := ensureSSHIdentity(filepath.Join(work, "sandbox_host"), nil)
	require.NoError(t, err)
	identity := filepath.Join(work, "owner")
	ownerSigner, err := ensureSSHIdentity(identity, testSeed(t))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(work, "authorized_keys"), ssh.MarshalAuthorizedKey(ownerSigner.PublicKey()), 0o600))
	sshdAddress := freeAddress(t)
	host, port, err := net.SplitHostPort(sshdAddress)
	require.NoError(t, err)
	config := filepath.Join(work, "sshd_config")
	sftp := "/usr/lib/ssh/sftp-server"
	for _, candidate := range []string{"/usr/lib/ssh/sftp-server", "/usr/lib/openssh/sftp-server", "/usr/libexec/sftp-server", "/usr/libexec/openssh/sftp-server"} {
		if _, err := os.Stat(candidate); err == nil {
			sftp = candidate
			break
		}
	}
	require.NoError(t, os.WriteFile(config, []byte(fmt.Sprintf("ListenAddress %s\nPort %s\nHostKey %s\nAuthorizedKeysFile %s\nStrictModes no\nUsePAM no\nPidFile none\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nSubsystem sftp %s\n", host, port, filepath.Join(work, "sandbox_host"), filepath.Join(work, "authorized_keys"), sftp)), 0o600))
	daemon := exec.Command(sshd, "-D", "-e", "-f", config)
	var daemonLog bytes.Buffer
	daemon.Stderr = &daemonLog
	require.NoError(t, daemon.Start())
	t.Cleanup(func() {
		daemon.Process.Kill()
		daemon.Wait()
		if t.Failed() {
			t.Log(daemonLog.String())
		}
	})
	require.Eventually(t, func() bool {
		conn, err := net.Dial("tcp", sshdAddress)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}, 10*time.Second, 50*time.Millisecond)
	// The sandbox publishes its sshd on its reverse route with its boot host key.
	conn, err := net.Dial("tcp", monitorAddress)
	require.NoError(t, err)
	publisher, err := connectOwnerSigner(conn, "localhost", monitorKey, hostSigner, "sandbox-v2:44444444-4444-4444-8444-444444444444")
	require.NoError(t, err)
	t.Cleanup(func() { publisher.Close() })
	route, err := publisher.Listen("tcp", "127.0.0.1:22")
	require.NoError(t, err)
	go func() {
		for {
			inbound, err := route.Accept()
			if err != nil {
				return
			}
			go func() {
				defer inbound.Close()
				outbound, err := net.Dial("tcp", sshdAddress)
				if err != nil {
					return
				}
				defer outbound.Close()
				done := make(chan struct{})
				go func() { io.Copy(outbound, inbound); outbound.(*net.TCPConn).CloseWrite(); close(done) }()
				io.Copy(inbound, outbound)
				inbound.Close()
				<-done
			}()
		}
	}()
	current, err := user.Current()
	require.NoError(t, err)
	monitorHost, monitorPort, err := net.SplitHostPort(monitorAddress)
	require.NoError(t, err)
	monitorPortNumber, err := strconv.Atoi(monitorPort)
	require.NoError(t, err)
	home := t.TempDir()
	profile := sshProfile{name: "work", hostName: routeName(hostSigner.PublicKey()), port: defaultSSHPort, hostKeyAlias: "work.sandbox.example", user: current.Username, identityFile: identity, hostKey: hostSigner.PublicKey(), resourceID: "cp/org/user/resource", jump: monitorJump("work", monitorHost, monitorPortNumber, monitorDir, monitorKey, "monitor.example")}
	require.NoError(t, installSandboxAlias(testStreams(), profile, home))
	// ssh expands ~ from the passwd entry, so keep the run inside the temporary home.
	installed, err := os.ReadFile(filepath.Join(home, ".ssh", "tinfoil", "work.conf"))
	require.NoError(t, err)
	clientConfig := filepath.Join(home, "client_config")
	require.NoError(t, os.WriteFile(clientConfig, []byte(strings.ReplaceAll(string(installed), "~/.ssh/tinfoil/", filepath.Join(home, ".ssh", "tinfoil")+"/")), 0o600))
	native := func(stdin []byte, program string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, program, append([]string{"-F", clientConfig, "-o", "BatchMode=yes"}, args...)...)
		command.Env = append(os.Environ(), "SSH_AUTH_SOCK=")
		command.Stdin = bytes.NewReader(stdin)
		return command.CombinedOutput()
	}
	content := []byte("written through Monitor by native ssh\n")
	remote := filepath.Join(work, "remote.txt")
	output, err := native(content, "ssh", "work", "cat > "+remote)
	require.NoError(t, err, string(output))
	output, err = native(nil, "ssh", "work", "cat "+remote)
	require.NoError(t, err, string(output))
	require.Equal(t, content, output)
	upload := filepath.Join(home, "upload.bin")
	data := make([]byte, 256<<10)
	rand.Read(data)
	require.NoError(t, os.WriteFile(upload, data, 0o600))
	output, err = native(nil, "scp", upload, "work:"+filepath.Join(work, "copied.bin"))
	require.NoError(t, err, string(output))
	output, err = native(nil, "scp", "work:"+filepath.Join(work, "copied.bin"), filepath.Join(home, "downloaded.bin"))
	require.NoError(t, err, string(output))
	downloaded, err := os.ReadFile(filepath.Join(home, "downloaded.bin"))
	require.NoError(t, err)
	require.Equal(t, data, downloaded, "scp round-trips bytes through the Monitor route")
	// A sandbox pin for another key is refused before authentication.
	profile.hostKey = testHostKey(t)
	require.NoError(t, os.WriteFile(filepath.Join(home, ".ssh", "tinfoil", "work.known_hosts"), []byte(profile.pin()), 0o600))
	output, err = native(nil, "ssh", "work", "true")
	require.Error(t, err)
	require.Contains(t, string(output), "Host key verification failed")
}

func TestOpenMonitorBrowserOnEnter(t *testing.T) {
	opener := "xdg-open"
	if runtime.GOOS == "darwin" {
		opener = "open"
	} else if runtime.GOOS != "linux" {
		t.Skip("browser launch is supported on Linux and macOS")
	}
	dir := t.TempDir()
	record := filepath.Join(dir, "browser-arguments")
	t.Setenv("PATH", dir)
	t.Setenv("TINFOIL_TEST_BROWSER_RECORD", record)
	require.NoError(t, os.WriteFile(filepath.Join(dir, opener), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$TINFOIL_TEST_BROWSER_RECORD\"\n"), 0700))
	const panelURL = "http://127.0.0.1:43210/app/#session=test-token"
	for _, test := range []struct {
		name, input      string
		canceled, opened bool
	}{{name: "Enter", input: "\n", opened: true}, {name: "CRLF", input: "\r\n", opened: true}, {name: "EOF"}, {name: "EOF without Enter", input: " "}, {name: "canceled", input: "\n", canceled: true}} {
		t.Run(test.name, func(t *testing.T) {
			os.Remove(record)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.canceled {
				cancel()
			}
			require.NoError(t, openMonitorBrowserOnEnter(ctx, strings.NewReader(test.input), panelURL, openBrowser))
			args, err := os.ReadFile(record)
			if test.opened {
				require.NoError(t, err)
				require.Equal(t, panelURL+"\n", string(args), "open the exact URL, including the session fragment")
			} else {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
	t.Run("canceled while waiting for Enter", func(t *testing.T) {
		os.Remove(record)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		input, writer := io.Pipe()
		defer input.Close()
		defer writer.Close()
		done := make(chan error, 1)
		go func() { done <- openMonitorBrowserOnEnter(ctx, input, panelURL, openBrowser) }()
		_, err := io.WriteString(writer, " ")
		require.NoError(t, err)
		cancel()
		_, err = io.WriteString(writer, "\n")
		require.NoError(t, err)
		require.NoError(t, <-done)
		_, err = os.Stat(record)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("launcher failure", func(t *testing.T) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, opener), []byte("#!/bin/sh\nexit 7\n"), 0700))
		require.ErrorContains(t, openMonitorBrowserOnEnter(t.Context(), strings.NewReader("\n"), panelURL, openBrowser), "exit status 7")
	})
}

// The names of the owner channel, as a Perimeter's server has them.
const (
	perimeterChannelType       = "tinfoil-owner-http-v1"
	perimeterGenerationRequest = "tinfoil-owner-generation-v1"
	perimeterSessionHeader     = "X-Tinfoil-Session"
)

const (
	fakePerimeterGeneration = 7
	fakePerimeterRevision   = 3
	fakePerimeterConsole    = "Perimeter console"
	// A Perimeter lists its requests newest first.
	fakePerimeterRequests = `[
		{"id": "C", "state": "pending", "time": "2026-12-19T01:02:00Z", "facts": {"principal": {"name": "work"}, "connection": "github", "operation": null, "title": "Push to main"}},
		{"id": "B", "state": "allowed", "time": "2026-12-19T01:01:00Z", "facts": {"principal": {"name": "work"}, "connection": "github", "operation": {"id": "repos.get"}, "title": ""}},
		{"id": "A", "state": "denied", "time": "2026-12-19T01:00:00Z", "facts": {"principal": {"name": "laptop"}, "connection": "", "operation": null, "title": "Delete a repository"}}]`
	fakePerimeterPending = `{"id": "C", "state": "pending", "time": "2026-12-19T01:02:00Z", "facts": {}, "decision": {"gaps": [{"id": "write", "message": "writes"}, {"id": "unknown", "message": "unlisted"}]}}`
)

// fakePerimeter serves the owner channel as a Perimeter does: it refuses a device that has seen a newer generation,
// and has the device save its generation before it answers.
type fakePerimeter struct {
	host       ssh.Signer
	address    string
	generation atomic.Uint64
	mu         sync.Mutex
	answers    map[string]http.HandlerFunc
	seen       perimeterCalls
}

type perimeterCalls struct {
	connections int
	// minimums are the generations that the channels were opened with.
	minimums []uint64
	api      []string
	bodies   map[string]map[string]any
}

func newFakePerimeter(t *testing.T, ownerKey ssh.PublicKey) *fakePerimeter {
	t.Helper()
	p := &fakePerimeter{host: testSigner(t), answers: map[string]http.HandlerFunc{}}
	p.generation.Store(fakePerimeterGeneration)
	config := &ssh.ServerConfig{PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if conn.User() != "owner" || !bytes.Equal(key.Marshal(), ownerKey.Marshal()) {
			return nil, errors.New("not the owner")
		}
		return nil, nil
	}}
	config.AddHostKey(p.host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	p.address = listener.Addr().String()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			p.seen.connections++
			p.mu.Unlock()
			go p.serve(conn, config)
		}
	}()
	return p
}

func (p *fakePerimeter) serve(conn net.Conn, config *ssh.ServerConfig) {
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	for incoming := range channels {
		var options struct {
			Host, Token string
			Generation  uint64
		}
		if incoming.ChannelType() != perimeterChannelType || ssh.Unmarshal(incoming.ExtraData(), &options) != nil {
			incoming.Reject(ssh.Prohibited, "owner connections only serve the owner UI and API")
			continue
		}
		if token, err := base64.RawURLEncoding.DecodeString(options.Token); err != nil || len(token) != 32 {
			incoming.Reject(ssh.Prohibited, "invalid owner channel options")
			continue
		}
		if p.generation.Load() < options.Generation {
			incoming.Reject(ssh.Prohibited, "stale generation")
			continue
		}
		channel, pending, err := incoming.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.seen.minimums = append(p.seen.minimums, options.Generation)
		p.mu.Unlock()
		go ssh.DiscardRequests(pending)
		go func() {
			defer channel.Close()
			request, err := http.ReadRequest(bufio.NewReader(channel))
			if err != nil {
				return
			}
			reply := httptest.NewRecorder()
			switch {
			case request.Host != options.Host:
				http.Error(reply, "foreign browser origin refused", http.StatusForbidden)
			case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/app/"):
				io.WriteString(reply, fakePerimeterConsole)
			case !strings.HasPrefix(request.URL.Path, "/api/"):
				http.NotFound(reply, request)
			case request.Header.Get(perimeterSessionHeader) != options.Token:
				http.Error(reply, "local panel session required", http.StatusUnauthorized)
			default:
				request.URL.Path = strings.TrimPrefix(request.URL.Path, "/api")
				p.answer(reply, request)
			}
			saved, err := channel.SendRequest(perimeterGenerationRequest, true, ssh.Marshal(struct{ Generation uint64 }{p.generation.Load()}))
			if err != nil || !saved {
				reply = httptest.NewRecorder()
				http.Error(reply, "owner CLI did not save the generation", http.StatusInternalServerError)
			}
			reply.Result().Write(channel)
		}()
	}
}

func (p *fakePerimeter) answer(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	call := r.Method + " " + r.URL.Path
	p.mu.Lock()
	if p.seen.bodies == nil {
		p.seen.bodies = map[string]map[string]any{}
	}
	p.seen.api, p.seen.bodies[call] = append(p.seen.api, call), body
	answer := p.answers[call]
	p.mu.Unlock()
	switch {
	case answer != nil:
		answer(w, r)
	case call == "GET /healthz":
		io.WriteString(w, `{"state": "absent"}`)
	case call == "POST /unlock":
		json.NewEncoder(w).Encode(map[string]any{"generation": p.generation.Load(), "revision": fakePerimeterRevision, "host_key": authorizedLine(p.host)})
	case call == "GET /requests":
		io.WriteString(w, fakePerimeterRequests)
	case call == "GET /requests/C":
		io.WriteString(w, fakePerimeterPending)
	case call == "GET /policy":
		fmt.Fprintf(w, `{"source": "", "revision": %d}`, fakePerimeterRevision)
	case call == "POST /requests/C":
		io.WriteString(w, "{}")
	default:
		http.Error(w, "no such request", http.StatusNotFound)
	}
}

// answerWith replaces the Perimeter's answer to one API call.
func (p *fakePerimeter) answerWith(call string, answer http.HandlerFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers[call] = answer
}

func (p *fakePerimeter) calls() perimeterCalls {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := p.seen
	seen.bodies = maps.Clone(seen.bodies)
	return seen
}

// perimeterFixture is an account whose controlplane lists one running Perimeter, which a fakePerimeter serves.
type perimeterFixture struct {
	perimeter *fakePerimeter
	row       containerView
	owner     string
	identity  string
	rootOpts  *rootOptions
	// restores is what each connection that the command asked for said about restoring the device.
	restores []bool
}

func newPerimeterFixture(t *testing.T) *perimeterFixture {
	t.Helper()
	home := t.TempDir()
	seed := testSeed(t)
	f := &perimeterFixture{owner: ed25519PublicKeyString(seed), identity: filepath.Join(home, "owner")}
	signer, err := ensureSSHIdentity(f.identity, seed)
	require.NoError(t, err)
	f.perimeter = newFakePerimeter(t, signer.PublicKey())
	host, port, err := net.SplitHostPort(f.perimeter.address)
	require.NoError(t, err)
	number, err := strconv.Atoi(port)
	require.NoError(t, err)
	config := fmt.Sprintf("containers: [{env: [{%s: %q}]}]", monitorOwnerEnv, f.owner)
	f.row = containerView{ID: "11111111-1111-4111-8111-111111111111", Name: "personal", Repo: monitorRepo, CurrentTag: "v1", Domain: host, SSHPort: number, Status: statusRunning,
		OwnerKeyMode: "umk", ClerkUserID: "user_owner", Config: config, ConfigName: "/tinfoil/containers/" + storageHash([]byte(config))}
	// Re-linking bunkers would list the account's containers, which this controlplane refuses.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/auth/context":
			io.WriteString(w, `{"context_type":"personal","organization":null,"user_id":"user_owner"}`)
		case "GET /api/containers/" + f.row.ID:
			json.NewEncoder(w).Encode(f.row)
		default:
			t.Errorf("unexpected controlplane request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)
	t.Setenv(envCPURL, api.URL)
	t.Setenv(envAdminKey, "admin_test")
	t.Setenv(envConfigPath, filepath.Join(home, "config.json"))
	t.Setenv(envKnownConfigs, filepath.Join(home, "known-configs.json"))
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	f.rootOpts = &rootOptions{project: "tinfoil/containers", connections: connectionDependencies{verifyRelease: func(commandIO, containerView, bool) error { return nil }}}
	return f
}

// session opens the Perimeter's owner connection with the fixture's host key in place of an attested one.
func (f *perimeterFixture) session(t *testing.T) *monitorSession {
	t.Helper()
	service := &owner.Service{ConfigPath: os.Getenv(envConfigPath), Home: os.UserHomeDir, IdentityFile: f.identity}
	workload := &owner.Workload{Container: f.row, Environment: map[string]string{monitorOwnerEnv: f.owner}}
	m, err := service.ConnectMonitor(t.Context(), owner.Scope{ControlplaneURL: os.Getenv(envCPURL), UserID: "user_owner"}, nil, workload, false, monitorTestVerifier{host: f.perimeter.host.PublicKey()})
	require.NoError(t, err)
	t.Cleanup(m.Close)
	return &monitorSession{m}
}

// activity is the activity command in the perimeter group as the root command builds it, except that the Perimeter's
// host key comes from the fixture instead of an attestation.
func (f *perimeterFixture) activity(ctx context.Context, out io.Writer, args ...string) *cobra.Command {
	identityOpts := &identityOptions{}
	connect := func(streams commandIO, identityOpts *identityOptions, rootOpts *rootOptions, ctx context.Context, scope accountScope, cp *cpClient, row *workloadTarget, restoreDevice bool) (*monitorSession, error) {
		f.restores = append(f.restores, restoreDevice)
		service, err := ownerService(streams, identityOpts, cp)
		if err != nil {
			return nil, err
		}
		m, err := service.ConnectMonitor(ctx, owner.Scope(scope), cp.transport(), ownerWorkload(row), restoreDevice, monitorTestVerifier{host: f.perimeter.host.PublicKey()})
		if err != nil {
			return nil, err
		}
		return &monitorSession{m}, nil
	}
	group := newMonitorCommand()
	group.AddCommand(newMonitorActivityCommand(testScopeClient, connect, identityOpts, f.rootOpts, &trustOptions{}))
	addManagedCommands(defaultPollingOptions(), testAuthedClient, testScopeClient, identityOpts, &outputOptions{}, f.rootOpts, group)
	group.SetContext(ctx)
	if out != nil {
		group.SetOut(out)
	}
	group.SetErr(io.Discard)
	group.SilenceErrors, group.SilenceUsage = true, true
	group.SetArgs(append([]string{"activity", f.row.ID, "--identity", f.identity}, args...))
	return group
}

// run shows the Perimeter's activity on the process's own output, which is a pipe here.
func (f *perimeterFixture) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	out, err := captureTestStdout(f.activity(t.Context(), nil, args...).Execute)
	return string(out), err
}

func TestMonitorActivityPrintsRequestsWithoutRelinkingOrRestoringTheDevice(t *testing.T) {
	f := newPerimeterFixture(t)
	out, err := f.run(t)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	require.Len(t, lines, 3, out)
	for i, request := range []string{"  denied  laptop  -  Delete a repository", "  allowed  work  github  repos.get", "  pending  work  github  Push to main"} {
		require.True(t, strings.HasSuffix(lines[i], request), "line %d is %q", i+1, lines[i])
	}
	require.Equal(t, []bool{false}, f.restores)
	seen := f.perimeter.calls()
	require.Equal(t, []string{"GET /healthz", "POST /unlock", "GET /requests"}, seen.api)
	unlock := seen.bodies["POST /unlock"]
	require.NotEmpty(t, unlock["storage_key"])
	require.NotContains(t, unlock, "device_key", "showing activity does not restore this device")
	// Each channel opens with the generation saved before it, and the one the Perimeter reports is saved.
	require.Equal(t, []uint64{0, fakePerimeterGeneration, fakePerimeterGeneration}, seen.minimums)
	require.EqualValues(t, fakePerimeterGeneration, unlock["generation"])
	dir := fixtureResourceDirectory(os.Getenv(envConfigPath), accountScope{ControlplaneURL: os.Getenv(envCPURL), UserID: "user_owner"}, f.row.ID, f.row.Name)
	data, err := os.ReadFile(filepath.Join(dir, monitorProfileFile))
	require.NoError(t, err)
	var profile monitorProfile
	require.NoError(t, json.Unmarshal(data, &profile))
	require.EqualValues(t, fakePerimeterGeneration, profile.Generation)
}

func TestMonitorActivityFollowsAsJSONLinesUntilInterrupted(t *testing.T) {
	f := newPerimeterFixture(t)
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		err := f.activity(ctx, writer, "--follow", "--output", "json").Execute()
		writer.Close()
		done <- err
	}()
	lines := bufio.NewReader(reader)
	for _, id := range []string{"A", "B", "C"} {
		line, err := lines.ReadString('\n')
		if err != nil {
			t.Fatalf("no line for request %s: %v", id, <-done)
		}
		var record struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &record), line)
		require.Equal(t, id, record.ID)
	}
	interrupt()
	select {
	case err := <-done:
		require.NoError(t, err, "an interrupted command ends without an error")
	case <-time.After(5 * time.Second):
		t.Fatal("the command did not end when interrupted")
	}
}

func TestMonitorActivityEndsWhenInterruptedDuringARequest(t *testing.T) {
	f := newPerimeterFixture(t)
	asked, release := make(chan struct{}, 1), make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.perimeter.answerWith("GET /requests", func(http.ResponseWriter, *http.Request) {
		asked <- struct{}{}
		<-release
	})
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	done := make(chan error, 1)
	go func() { done <- f.activity(ctx, io.Discard).Execute() }()
	select {
	case <-asked:
	case err := <-done:
		t.Fatalf("the command ended before it asked for the requests: %v", err)
	}
	interrupt()
	select {
	case err := <-done:
		require.NoError(t, err, "an interrupted command ends without an error")
	case <-time.After(5 * time.Second):
		t.Fatal("the command waited for the Perimeter after it was interrupted")
	}
}

func TestMonitorActivityRefusesAnUntrustedPerimeterBeforeConnecting(t *testing.T) {
	for _, test := range []struct {
		name, refusal string
		distrust      func(*testing.T, *perimeterFixture)
	}{
		{"its config is not in a frozen trust file", "mode: frozen", func(t *testing.T, f *perimeterFixture) {
			f.rootOpts.project = ""
			require.NoError(t, os.WriteFile(os.Getenv(envKnownConfigs), []byte(`{"mode":"frozen","allow":{}}`), 0o600))
		}},
		{"its config is not its release's", "--dangerous skips this check", func(_ *testing.T, f *perimeterFixture) {
			f.rootOpts.connections.verifyRelease = func(commandIO, containerView, bool) error {
				return errors.New("its config differs from the release template")
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPerimeterFixture(t)
			test.distrust(t, f)
			_, err := f.run(t)
			require.ErrorContains(t, err, test.refusal)
			require.Empty(t, f.restores, "the command asked for a connection")
			require.Zero(t, f.perimeter.calls().connections)
		})
	}
}

func TestMonitorActivityReportsWhatThePerimeterRefuses(t *testing.T) {
	f := newPerimeterFixture(t)
	f.perimeter.answerWith("GET /requests", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "requests.read is not allowed", http.StatusForbidden)
	})
	_, err := f.run(t)
	require.EqualError(t, err, "Perimeter: 403 Forbidden: requests.read is not allowed")
	// That run saved the Perimeter's generation, so a Perimeter that then serves an older state gets no channel.
	f.perimeter.generation.Store(fakePerimeterGeneration - 1)
	_, err = f.run(t)
	var refused *ssh.OpenChannelError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, ssh.Prohibited, refused.Reason)
	require.Equal(t, "stale generation", refused.Message)
}

func TestMonitorActivityRefusesAPerimeterThatReportsAnotherHostKey(t *testing.T) {
	f := newPerimeterFixture(t)
	f.perimeter.answerWith("POST /unlock", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"generation": fakePerimeterGeneration, "host_key": authorizedLine(testSigner(t))})
	})
	_, err := f.run(t)
	require.ErrorContains(t, err, "Perimeter reports a host key other than its attested one")
	require.NotContains(t, f.perimeter.calls().api, "GET /requests")
}

func TestMonitorAnswersReachThePerimeterAsItsConsoleSendsThem(t *testing.T) {
	f := newPerimeterFixture(t)
	api := f.session(t).API()
	require.NoError(t, api.Answer(t.Context(), "C", perimeter.Once, 0))
	require.Equal(t, map[string]any{"decision": "once", "gaps": []any{"write", "unknown"}, "minutes": float64(0), "revision": float64(fakePerimeterRevision)},
		f.perimeter.calls().bodies["POST /requests/C"], "an approval waives the gaps of the full record at the current policy revision")
	require.NoError(t, api.Answer(t.Context(), "C", perimeter.Deny, 0))
	require.Equal(t, map[string]any{"decision": "deny", "gaps": []any{}, "minutes": float64(0), "revision": float64(fakePerimeterRevision)},
		f.perimeter.calls().bodies["POST /requests/C"], "a denial waives nothing")
	require.Equal(t, []string{"GET /healthz", "POST /unlock", "GET /requests/C", "GET /policy", "POST /requests/C", "GET /policy", "POST /requests/C"}, f.perimeter.calls().api)
	require.EqualError(t, api.Answer(t.Context(), "gone", perimeter.Once, 0), "Perimeter: 404 Not Found: no such request")
}

func TestMonitorPanelForwardsTheConsoleAndItsSession(t *testing.T) {
	f := newPerimeterFixture(t)
	session := f.session(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	reader, writer := io.Pipe()
	defer reader.Close()
	command := &cobra.Command{}
	command.SetContext(ctx)
	command.SetIn(strings.NewReader(""))
	command.SetOut(writer)
	command.SetErr(io.Discard)
	done := make(chan error, 1)
	go func() {
		err := serveMonitorPanel(command, session, "127.0.0.1:0", openBrowser)
		writer.Close()
		done <- err
	}()
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil {
		t.Fatalf("no panel: %v", <-done)
	}
	panel, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "Local Perimeter panel: ")))
	require.NoError(t, err)
	get := func(path, token string) (int, string) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+panel.Host+path, nil)
		require.NoError(t, err)
		if token != "" {
			request.Header.Set(perimeterSessionHeader, token)
		}
		response, err := http.DefaultClient.Do(request)
		require.NoError(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		return response.StatusCode, string(body)
	}
	status, body := get(panel.Path, "")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, fakePerimeterConsole, body)
	status, body = get("/api/requests", strings.TrimPrefix(panel.Fragment, "session="))
	require.Equal(t, http.StatusOK, status)
	require.JSONEq(t, fakePerimeterRequests, body)
	status, _ = get("/api/requests", "")
	require.Equal(t, http.StatusUnauthorized, status, "the Perimeter's API needs the panel's session")
	stop()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the panel did not stop when the command ended")
	}
}

func TestMonitorActivityHelpNamesItsKeys(t *testing.T) {
	t.Setenv(envConfigPath, t.TempDir())
	var out bytes.Buffer
	root := newRootCommandWithDependencies(commandDependencies{out: &out, err: io.Discard})
	root.SetArgs([]string{"perimeter", "activity", "--help"})
	require.NoError(t, root.Execute())
	for _, want := range []string{"j/k move", "a allows", "t allows", "15 minutes", "d denies", "q quits", "oldest first", "--follow", "--dangerous", "--output", "--identity"} {
		require.Contains(t, out.String(), want)
	}
}

func freeAddress(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	return listener.Addr().String()
}
func testSigner(t *testing.T) ssh.Signer {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(private)
	require.NoError(t, err)
	return signer
}
func authorizedLine(signer ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func monitorOwnerSessionKey(t *testing.T) string {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "owner-session.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return path
}
