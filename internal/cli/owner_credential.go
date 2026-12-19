package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/tinfoilsh/tinfoil-cli/internal/connection"
	"github.com/tinfoilsh/tinfoil-cli/internal/keybundle"
	"github.com/tinfoilsh/tinfoil-cli/internal/owner"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

type noLocalKeys = owner.NoLocalKeys

func removeExportedKeys() error {
	path, err := configPath()
	if err != nil {
		return err
	}
	agentSocket, _ := sshIdentities()
	return owner.RemoveExportedKeys(path, agentSocket)
}

// sshDefaultsHost matches only wildcard Host blocks, so ssh -G reports a user's general key settings.
const sshDefaultsHost = "tinfoil.invalid"

// sshIdentities is the agent socket and key files OpenSSH would use, as the user's ssh_config sets them.
func sshIdentities() (agentSocket string, keyFiles []string) {
	agentSocket = os.Getenv("SSH_AUTH_SOCK")
	out, _ := exec.Command("ssh", "-G", sshDefaultsHost).Output()
	for line := range strings.Lines(string(out)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch {
		case key == "identityfile":
			keyFiles = append(keyFiles, value)
		case key == "identityagent" && value == "none":
			agentSocket = ""
		case key == "identityagent" && (value == "SSH_AUTH_SOCK" || strings.HasPrefix(value, "$")):
			agentSocket = os.Getenv(strings.TrimPrefix(value, "$"))
		case key == "identityagent":
			agentSocket = value
		}
	}
	return agentSocket, keyFiles
}

func ownerService(streams commandIO, identityOpts *identityOptions, cp *cpClient) (*owner.Service, error) {
	path, err := configPath()
	if err != nil {
		return nil, err
	}
	credentials, err := cp.auth()
	if err != nil {
		return nil, err
	}
	agentSocket, keyFiles := sshIdentities()
	s := &owner.Service{ConfigPath: path, Home: os.UserHomeDir, IdentityFile: identityOpts.attestSSHIdentity, KeyFiles: keyFiles, AgentSocket: agentSocket}
	s.ActiveGrant = func(write func() error) error { return credentials.WhileSignedIn(cp.login, write) }
	s.BundleKey = func(user string) (keybundle.Context, []byte, error) {
		dek, err := credentials.SyncedKey(cp.login, user)
		if err != nil {
			return keybundle.Context{}, nil, err
		}
		if dek == nil {
			reason, next := "this machine doesn't have your synced keys", "run `tinfoil login --sync`"
			if cp.login == nil {
				reason = "synced keys need a browser login, not an admin API key"
				if source := credentialEnvSource(); source != "" {
					next = "unset " + source + ", then " + next
				}
			}
			return keybundle.Context{}, nil, owner.NoLocalKeys(reason + "; " + next)
		}
		return keybundle.Context{APIOrigin: cp.authOrigin, UserID: user, DEKID: dek.DEKID}, dek.DEK, nil
	}
	if term.IsTerminal(streamFD(streams.in)) {
		s.Passphrase = func(path string) ([]byte, error) {
			fmt.Fprintf(streams.err, "Passphrase for %s: ", path)
			password, err := term.ReadPassword(streamFD(streams.in))
			fmt.Fprintln(streams.err)
			return password, err
		}
	}
	s.Backup = func(path string) {
		fmt.Fprintf(streams.err, "Back up %s: it holds this resource's storage keys, which your SSH key cannot recover.\n", path)
	}
	s.Notify = func(event owner.Event) { renderOwnerEvent(streams, event) }
	s.Progress = func(stage owner.Stage, name string) func() {
		message := "Requesting bunker attestation through Perimeter's relay"
		if stage == owner.SandboxVerifying {
			message = "Verifying bunker attestation and SSH host key for " + name
		}
		return startConnectionProgress(streams.err, message)
	}
	return s, nil
}

func renderOwnerEvent(streams commandIO, event owner.Event) {
	switch event.Stage {
	case owner.MonitorRunning:
		fmt.Fprintf(streams.err, "Perimeter %s: running.\n", event.Name)
	case owner.MonitorVerified:
		fmt.Fprintf(streams.err, "Perimeter %s attestation verified.\n", event.Name)
	case owner.MonitorConnecting:
		fmt.Fprintln(streams.err, "Connecting to Perimeter "+event.Name+" over attested SSH")
	case owner.MonitorUnlocking:
		fmt.Fprintln(streams.err, "Unlocking Perimeter "+event.Name+" encrypted state")
	case owner.MonitorUnlocked:
		fmt.Fprintf(streams.err, "Perimeter %s unlocked.\n", event.Name)
	case owner.MonitorCheckpointFailed:
		fmt.Fprintf(streams.err, "%s Perimeter generation %d is saved only on this machine; synchronizing it to your key bundle failed: %v\n", askText("Warning:"), event.Generation, humanControlplaneError(event.Err))
	case owner.SandboxVerified:
		fmt.Fprintf(streams.err, "Bunker %s attestation verified.\n", event.Name)
	case owner.SandboxDirectVerified:
		fmt.Fprintf(streams.err, "Bunker %s attestation verified.\n%s bunker has NO_MONITOR=1; its network traffic is not being tunneled through Perimeter.\n", event.Name, errText("Warning:"))
	case owner.SandboxRegistering:
		fmt.Fprintln(streams.err, "Registering bunker "+event.Name+" with Perimeter")
	case owner.SandboxRelinking:
		fmt.Fprintln(streams.err, "Re-linking bunker "+event.Name+" to the current Perimeter boot")
	case owner.SandboxUnlocking:
		fmt.Fprintln(streams.err, "Unlocking bunker "+event.Name+" encrypted workspace")
	case owner.SandboxPrepared:
		fmt.Fprintf(streams.err, "Prepared %s over attested SSH.\n", event.Name)
	}
}

func ownerWorkload(target *workloadTarget) *owner.Workload {
	return &owner.Workload{Container: target.containerView, Pin: target.source, Environment: target.env}
}

type ownerVerifier struct {
	streams  commandIO
	rootOpts *rootOptions
	// config pins a bunker deployed from a config file instead of its pin.
	config *connection.Config
}

func (v ownerVerifier) MonitorHost(domain string, pin verify.Pin) (ssh.PublicKey, error) {
	return attestedHostKey(v.streams, v.rootOpts, domain, pin, "")
}
func (v ownerVerifier) MonitorSession(domain string, pin verify.Pin) ([]byte, error) {
	input, err := verificationInput(v.rootOpts, pin, "")
	if err != nil {
		return nil, err
	}
	return connection.AttestedSessionKey(context.Background(), domain, input)
}
func (v ownerVerifier) RelayEvidence(pin verify.Pin, doc, nonce []byte) (connection.Evidence, error) {
	if verifyEvidence := v.rootOpts.connections.verifySandboxEvidence; verifyEvidence != nil {
		return verifyEvidence(doc, nonce, pin)
	}
	verification := connection.Verification{Config: v.config, PublicRegistry: v.rootOpts.publicRegistry}
	if v.config == nil {
		var err error
		if verification, err = verificationInput(v.rootOpts, pin, ""); err != nil {
			return nil, err
		}
	}
	verifier, err := verification.Verifier()
	if err != nil {
		return nil, err
	}
	report, err := verifier.VerifyV3(doc, nonce, pin)
	if err != nil {
		return nil, err
	}
	return report.VerifiedFacts, nil
}
