package owner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tinfoilsh/tinfoil-cli/internal/connection"
	"github.com/tinfoilsh/tinfoil-cli/internal/controlplane"
	"github.com/tinfoilsh/tinfoil-cli/internal/keybundle"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"golang.org/x/crypto/ssh"
)

const (
	DefaultSandboxRepo = "tinfoilsh/confidential-agent-sandbox"
	SandboxOwnerEnv    = "SANDBOX_OWNER_PUBLIC_KEY"
	// SandboxWorkspaceSlot is the volume mount that holds a sandbox's workspace.
	SandboxWorkspaceSlot = "workspace"
)

// The fixed endpoint is usable only with an explicit matching alias policy.
func SandboxNetworkMatches(row controlplane.Container) bool {
	policy := row.NetworkPolicy
	if policy == nil || policy.Public || policy.EgressMode != "restricted" || len(policy.Egress) != 1 || len(policy.Destinations) != 0 {
		return false
	}
	peer := policy.Egress[0]
	return resourceIDPattern.MatchString(peer.ContainerID) && peer.Port == 22 && peer.Alias != nil &&
		*peer.Alias == (controlplane.Alias{IP: "10.254.0.1", Port: 22})
}

func ValidateSandboxNetwork(row controlplane.Container, env map[string]string) error {
	if env["NO_MONITOR"] == "1" {
		if row.NetworkPolicy != nil {
			return errors.New("bunker with NO_MONITOR=1 must have no network policy")
		}
		return nil
	}
	if !SandboxNetworkMatches(row) {
		return errors.New("bunker requires a private TCP alias for its selected Perimeter; update its network policy")
	}
	return nil
}

const (
	sandboxOwnerProtocol = "sandbox-owner-v1"
	sandboxOwnerSocket   = "/run/workspace/owner.sock"
	// Released bunkers refuse the owner socket's forwarding and take owner calls through sudo and curl.
	sandboxOwnerRequest = "sudo -n -- curl -sS --fail-with-body --unix-socket " + sandboxOwnerSocket + " http://sandbox"
	sandboxStatusPath   = "/status"
	sandboxEnrollPath   = "/enroll"
	sandboxMembersPath  = "/members"
	sandboxUnlockPath   = "/unlock"
	sandboxEndorsedPath = "/endorsement"
	sandboxAttestPath   = "/api/containers/%s/owner/attestation"

	// Monitor routes to a sandbox boot by a name derived from its SSH host key.
	sandboxRouteSuffix = ".sandbox.invalid"
)

// One command keeps one verified sandbox connection through enrollment and SSH setup.
type Sandbox struct {
	service   *Service
	box       controlplane.Container
	ownerKey  string
	keys      *resourceKeys
	binding   mkBinding
	expires   time.Time
	monitor   *Monitor
	owner     *sandboxOwner
	profile   ConnectionInfo
	noMonitor bool
}

// OpenSandbox transfers the Monitor connection to the returned sandbox session.
// On failure, the caller still owns the Monitor.
func (s *Service) OpenSandbox(ctx context.Context, scope Scope, cp *controlplane.Client, target *Workload, monitor *Monitor, verifier Verifier) (_ *Sandbox, err error) {
	row := target.Container
	binding, err := SandboxBinding(scope, target)
	if err != nil {
		return nil, err
	}
	dir, err := resourceDirectory(s.ConfigPath, scope, row.ID, row.Name)
	if err != nil {
		return nil, err
	}
	owner := target.Environment[SandboxOwnerEnv]
	var keys *resourceKeys
	name, grant := monitor.membership(row.ID)
	switch {
	case grant != nil:
		keys, err = monitor.adminKeys(name, grant, owner, *binding.InstanceID)
	case name != "":
		keys = &resourceKeys{service: s, mode: "tmk", member: true, signer: monitor.keys.signer, identity: monitor.keys.identity, ownerSeed: bytes.Clone(monitor.keys.ownerSeed)}
	default:
		keys, err = s.resolveResourceKeys(ctx, cp, scope, row, owner, "sandbox", binding, dir, true)
	}
	if err != nil {
		return nil, err
	}
	sandbox, err := s.openSandbox(ctx, scope, cp, target, binding, monitor, keys, dir, verifier)
	if err != nil || !keys.member {
		return sandbox, err
	}
	// A member trusts the bunker by the endorsement its owner stored on it, which the Perimeter's owner signed.
	var endorsement string
	if err = sandbox.owner.call(ctx, sandboxEndorsedPath, nil, &endorsement); err == nil && !endorsed(endorsement, name, owner, monitor.owner) {
		err = fmt.Errorf("bunker %s was not shared with you by the Perimeter's owner", row.Name)
	}
	if err != nil {
		sandbox.monitor = nil
		sandbox.close()
		return nil, err
	}
	return sandbox, nil
}

func SandboxBinding(scope Scope, target *Workload) (keybundle.Binding, error) {
	row, env := target.Container, target.Environment
	if err := requireRunningConnection("Bunker", row); err != nil {
		return mkBinding{}, err
	}
	volumeID, instance := row.Volumes[SandboxWorkspaceSlot], env["SANDBOX_INSTANCE_ID"]
	if !validLowerUUID(volumeID) {
		return mkBinding{}, errors.New("bunker has no workspace volume binding")
	}
	if !validLowerUUID(instance) {
		return mkBinding{}, errors.New("bunker release lacks a measured instance ID; use compatible templates")
	}
	if err := ValidateSandboxNetwork(row, env); err != nil {
		return mkBinding{}, err
	}
	if env["NO_MONITOR"] == "1" && (row.SSHPort < 1 || row.SSHPort > maxConnectionPort) {
		return mkBinding{}, errors.New("bunker has no published SSH port")
	}
	return mkBinding{Account: scope.Account(), ContainerID: row.ID, InstanceID: &instance, VolumeID: &volumeID}, nil
}

func (service *Service) openSandbox(ctx context.Context, scope Scope, cp *controlplane.Client, target *Workload, binding mkBinding, monitor *Monitor, keys *resourceKeys, dir string, verifier Verifier) (_ *Sandbox, err error) {
	row := target.Container
	noMonitor := monitor == nil
	s := &Sandbox{service: service, box: row, ownerKey: target.Environment[SandboxOwnerEnv], noMonitor: noMonitor, binding: binding, keys: keys, monitor: monitor}
	defer func() {
		if err != nil {
			keys.close()
		}
	}()
	if !noMonitor {
		if err := monitor.ValidateSandboxCustody(row.Name, keys.mode); err != nil {
			return nil, err
		}
	}
	identity := keys.identity
	if identity == "" && keys.mode == "tmk" {
		if identity, err = service.exportTMKIdentity(dir, keys.ownerSeed); err != nil {
			return nil, err
		}
	}
	resourceID := scope.ControlplaneURL + "/" + scope.OrgID + "/" + scope.UserID + "/" + row.ID
	if noMonitor {
		defer service.progress(SandboxVerifying, row.Domain)()
		host, err := s.attestDirect(ctx, cp, target.Pin, verifier)
		if err != nil {
			return nil, err
		}
		s.owner = &sandboxOwner{instance: *binding.InstanceID, dial: s.dial, expires: s.expires}
		s.profile = ConnectionInfo{Name: row.Name, HostName: row.Domain, Port: row.SSHPort, HostKeyAlias: row.Domain,
			User: SandboxLoginUser, IdentityFile: identity, HostKey: host, ResourceID: resourceID}
		service.notify(SandboxDirectVerified, row.Name)
		return s, nil
	}
	s.owner = &sandboxOwner{request: monitor.request, instance: *binding.InstanceID, dial: s.dial}
	stop := service.progress(SandboxRelayVerifying, row.Name)
	verified, err := s.owner.attest(target.Pin, verifier)
	stop()
	if err != nil {
		return nil, fmt.Errorf("bunker attestation through Perimeter: %w", err)
	}
	host, err := connection.EndorsedHostKey(row.Domain, verified)
	if err != nil {
		return nil, err
	}
	s.expires = verified.FreshnessExpiresAt()
	service.notify(SandboxVerified, row.Name)
	address, port, _ := net.SplitHostPort(monitor.address)
	portNumber, _ := strconv.Atoi(port)
	s.profile = ConnectionInfo{Name: row.Name, HostName: routeName(host), Port: defaultSSHPort, HostKeyAlias: row.Domain,
		User: SandboxLoginUser, IdentityFile: identity, HostKey: host, ResourceID: resourceID,
		Jump: monitorJump(row.Name, address, portNumber, monitor.dir, monitor.hostKey, monitor.domain)}
	if keys.grant != nil || keys.member {
		// A bunker's SSH takes owner calls only from its owner, so a member's and an admin's go to its owner
		// channel, which knows a member by its key and an admin by its grant. The Perimeter relays that channel.
		bunker, err := connection.EndorsedSessionKey(row.Domain, verified)
		if err != nil {
			return nil, err
		}
		perimeter, err := verifier.MonitorSession(monitor.domain, monitor.pin)
		if err != nil {
			return nil, err
		}
		s.owner.open = func(ctx context.Context) (*ownerChannel, error) {
			return openOwnerChannel(ctx, "wss://"+monitor.domain+ownerSocketPath, keys.signer,
				ownerSession{perimeter, monitorOwnerProtocol, map[string]any{"open": "relay", "instance_id": s.owner.instance}},
				ownerSession{bunker, sandboxOwnerProtocol, map[string]any{"open": "rpc", "grant": keys.grant}})
		}
		s.profile.Jump.IdentityFile, s.profile.Jump.NoAgent = identity, keys.identity == ""
	}
	return s, nil
}

// attestDirect verifies the attestation Controlplane relays, which reaches a running bunker with or without a Perimeter.
func (s *Sandbox) attestDirect(ctx context.Context, cp *controlplane.Client, pin verify.Pin, verifier Verifier) (ssh.PublicKey, error) {
	nonce, err := document.RandomNonce()
	if err != nil {
		return nil, err
	}
	var doc json.RawMessage
	if _, err := cp.Do(ctx, http.MethodGet, controlplane.Pathf(sandboxAttestPath, s.box.ID), url.Values{"nonce": {hex.EncodeToString(nonce)}}, nil, nil, &doc); err != nil {
		return nil, err
	}
	verified, err := verifier.RelayEvidence(pin, doc, nonce)
	if err != nil {
		return nil, err
	}
	s.expires = verified.FreshnessExpiresAt()
	return connection.EndorsedHostKey(s.box.Domain, verified)
}

// MemberSandbox verifies a bunker whose owner added this user's SSH key. It trusts the bunker only if it
// measures the owner key that owner gave, and uses a Perimeter only as the hop to its SSH.
func (service *Service) MemberSandbox(ctx context.Context, scope Scope, cp *controlplane.Client, target, perimeter *Workload, owner string, verifier Verifier) (*Sandbox, error) {
	row := target.Container
	measured, err := measuredOwner(target.Environment[SandboxOwnerEnv])
	given, givenErr := measuredOwner(owner)
	if err != nil || givenErr != nil || !bytes.Equal(measured.Marshal(), given.Marshal()) {
		return nil, fmt.Errorf("bunker %s does not measure the owner key you were given", row.Name)
	}
	if _, err := SandboxBinding(scope, target); err != nil {
		return nil, err
	}
	// An owner's ID is checked when its credential directory is resolved; a member keeps none.
	if !resourceIDPattern.MatchString(row.ID) {
		return nil, errors.New("invalid resource UUID")
	}
	s := &Sandbox{service: service, box: row}
	stop := service.progress(SandboxVerifying, row.Domain)
	host, err := s.attestDirect(ctx, cp, target.Pin, verifier)
	stop()
	if err != nil {
		return nil, err
	}
	service.notify(SandboxVerified, row.Name)
	s.profile = ConnectionInfo{Name: row.Name, HostName: row.Domain, Port: row.SSHPort, HostKeyAlias: row.Domain, User: SandboxLoginUser,
		IdentityFile: service.IdentityFile, HostKey: host, ResourceID: scope.ControlplaneURL + "/" + scope.OrgID + "/" + scope.UserID + "/" + row.ID}
	if perimeter == nil {
		return s, nil
	}
	if err := requireRunningConnection("Perimeter", perimeter.Container); err != nil {
		return nil, err
	}
	hop, err := verifier.MonitorHost(perimeter.Domain, perimeter.Pin)
	if err != nil {
		return nil, err
	}
	s.profile.HostName, s.profile.Port = routeName(host), defaultSSHPort
	s.profile.Jump = &ConnectionInfo{Name: row.Name + MonitorJumpSuffix, HostName: perimeter.Domain, Port: perimeter.SSHPort, User: MonitorSSHUser,
		IdentityFile: service.IdentityFile, HostKey: hop, HostKeyAlias: perimeter.Domain}
	return s, nil
}

// RelinkSandbox keeps the shared Monitor open and returns only public connection
// information after releasing the sandbox's in-memory keys.
func (service *Service) RelinkSandbox(ctx context.Context, scope Scope, cp *controlplane.Client, m *Monitor, monitorID, id string, target *Workload, verifier Verifier) (*ConnectionInfo, error) {
	row := &target.Container
	if row.ID != id || row.ClerkUserID != scope.UserID || row.Status != "running" || !SandboxNetworkMatches(*row) || row.NetworkPolicy.Egress[0].ContainerID != monitorID {
		return nil, errors.New("its inventory changed while re-linking")
	}
	if err := m.ValidateSandboxCustody(row.Name, row.OwnerKeyMode); err != nil {
		return nil, err
	}
	binding, err := SandboxBinding(scope, target)
	if err != nil {
		return nil, err
	}
	dir, err := resourceDirectory(service.ConfigPath, scope, row.ID, row.Name)
	if err != nil {
		return nil, err
	}
	keys, err := service.resolveResourceKeys(ctx, cp, scope, *row, target.Environment[SandboxOwnerEnv], "sandbox", binding, dir, false)
	if err != nil {
		return nil, err
	}
	if !m.authorizes(monitorIdentity(keys.monitorIdentitySeed)) {
		keys.close()
		return nil, nil
	}
	s, err := service.openSandbox(ctx, scope, cp, target, binding, m, keys, dir, verifier)
	if err != nil {
		return nil, err
	}
	defer keys.close()
	status, err := s.status(ctx)
	if err != nil {
		return nil, err
	}
	if status.MonitorIdentity == nil || *status.MonitorIdentity != monitorIdentity(keys.monitorIdentitySeed) {
		return nil, fmt.Errorf("its saved Perimeter identity is not active; run `tinfoil bunker start %s`", row.Name)
	}
	if host := authorizedKeyLine(m.hostKey); status.MonitorHostKey == nil || *status.MonitorHostKey != host {
		service.notify(SandboxRelinking, row.Name)
		if err := s.enrollSandbox(ctx, status.Volume, host); err != nil {
			return nil, err
		}
	}
	return &s.profile, nil
}

func (s *Sandbox) close() {
	if s.owner != nil && s.owner.channel != nil {
		s.owner.channel.conn.CloseNow()
	}
	if s.keys != nil {
		s.keys.close()
	}
	if s.monitor != nil {
		s.monitor.close()
	}
}

// monitorJump is the hop through the Monitor. It must present the device key:
// the Monitor gives its owner key (by default one of the user's ~/.ssh keys)
// an owner-only session that cannot open routes to sandboxes, and that key is
// usually in ssh-agent. The device key is an unencrypted file, so the hop needs
// no agent.
func monitorJump(sandbox, host string, port int, dir string, hostKey ssh.PublicKey, domain string) *ConnectionInfo {
	return &ConnectionInfo{Name: sandbox + MonitorJumpSuffix, HostName: host, Port: port, User: MonitorSSHUser, IdentityFile: filepath.Join(dir, MonitorDeviceKeyName), HostKey: hostKey, HostKeyAlias: domain, NoAgent: true}
}

type sandboxStatus struct {
	Protocol        string  `json:"protocol"`
	InstanceID      string  `json:"instance_id"`
	Volume          string  `json:"volume"`
	MonitorIdentity *string `json:"monitor_identity"`
	MonitorHostKey  *string `json:"monitor_host_key"`
}

func (s *Sandbox) Enroll(ctx context.Context) error {
	// A member only logs in; its owner enrolls and unlocks the bunker.
	if s.keys == nil || s.keys.member {
		return nil
	}
	if !time.Now().Before(s.expires) {
		return errors.New("bunker attestation expired; verify it again before unlocking")
	}
	if s.noMonitor {
		return s.unlockDirect(ctx)
	}
	name := s.box.Name
	status, err := s.status(ctx)
	if err != nil {
		return err
	}
	agent := ""
	if s.keys.monitorIdentitySeed != nil {
		agent = monitorIdentity(s.keys.monitorIdentitySeed)
	}
	host := authorizedKeyLine(s.monitor.hostKey)
	switch {
	case status.MonitorIdentity != nil && *status.MonitorIdentity != agent:
		return fmt.Errorf("bunker %s holds a different Perimeter identity than its saved keys", name)
	case status.MonitorIdentity == nil && (agent == "" || !s.monitor.authorizes(agent)):
		if s.keys.storageKey == nil {
			if err := s.keys.generateUMKKeys("sandbox", s.ownerKey, s.binding); err != nil {
				return err
			}
			agent = monitorIdentity(s.keys.monitorIdentitySeed)
		}
		s.service.notify(SandboxRegistering, name)
		if err := s.monitor.enrollAgent(ctx, name, agent); err != nil {
			return err
		}
		return s.enrollSandbox(ctx, status.Volume, host)
	case !s.monitor.authorizes(agent):
		return fmt.Errorf("Perimeter no longer authorizes bunker %s; restore its identity in the Perimeter UI, then retry", name)
	case status.MonitorIdentity == nil || status.Volume != "unlocked":
		return s.enrollSandbox(ctx, status.Volume, host)
	case status.MonitorHostKey == nil || *status.MonitorHostKey != host:
		s.service.notify(SandboxRelinking, name)
		return s.enrollSandbox(ctx, status.Volume, host)
	}
	return nil
}

// Members adds or removes one SSH key, unless change is empty, and lists the keys that may log in besides the owner's.
// An add through a Perimeter this user owns also endorses the bunker to its members and records it on the key's
// identity there, which recorded reports.
func (s *Sandbox) Members(ctx context.Context, change, key string) (keys []string, recorded bool, err error) {
	path, input, name := sandboxMembersPath, any(nil), ""
	if change != "" {
		member := map[string]string{"key": key}
		if change == "add" && s.keys.monitorIdentitySeed != nil {
			if name, member["endorsement"], err = s.monitor.endorse(monitorIdentity(s.keys.monitorIdentitySeed), s.ownerKey); err != nil {
				return nil, false, err
			}
		}
		path, input = sandboxMembersPath+"/"+change, member
	}
	if err = s.owner.call(ctx, path, input, &keys); err != nil || name == "" {
		return keys, false, err
	}
	recorded, err = s.monitor.recordMember(ctx, key, name, s.box.ID)
	return keys, recorded, err
}

func (s *Sandbox) status(ctx context.Context) (sandboxStatus, error) {
	var status sandboxStatus
	if err := s.owner.call(ctx, sandboxStatusPath, nil, &status); err != nil {
		return status, err
	}
	if status.Protocol != sandboxOwnerProtocol || status.InstanceID != s.owner.instance {
		return status, errors.New("bunker owner status names another protocol or instance")
	}
	return status, nil
}

func (s *Sandbox) enrollSandbox(ctx context.Context, volume, host string) error {
	if volume != "unlocked" {
		s.service.notify(SandboxUnlocking, s.box.Name)
	}
	input := struct {
		MonitorIdentitySeed b64u   `json:"monitor_identity_seed"`
		MonitorHostKey      string `json:"monitor_host_key"`
		DiskKey             b64u   `json:"disk_key"`
		AllowInitialize     bool   `json:"allow_initialize"`
	}{s.keys.monitorIdentitySeed, host, s.keys.storageKey, s.keys.grant == nil}
	var status sandboxStatus
	if err := s.owner.call(ctx, sandboxEnrollPath, input, &status); err != nil {
		return fmt.Errorf("%w; rerun `tinfoil bunker start %s` to reconcile", err, s.box.Name)
	}
	if status.Volume != "unlocked" {
		return fmt.Errorf("bunker %s workspace is still %s; rerun `tinfoil bunker start %s`", s.box.Name, status.Volume, s.box.Name)
	}
	s.service.notify(SandboxPrepared, s.box.Name)
	return nil
}

func monitorIdentity(seed []byte) string {
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	public, _ := ssh.NewPublicKey(private.Public())
	return authorizedKeyLine(public)
}

func authorizedKeyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

type sandboxOwner struct {
	request  func(method, path string, input, out any) error
	instance string
	dial     func(context.Context) (*ssh.Client, error)
	expires  time.Time
	// open reaches the bunker's owner channel for an admin, whose calls share the one channel.
	open    func(context.Context) (*ownerChannel, error)
	channel *ownerChannel
}

type relayReply struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

func (o *sandboxOwner) attest(pin verify.Pin, verifier Verifier) (connection.Evidence, error) {
	nonce, err := document.RandomNonce()
	if err != nil {
		return nil, err
	}
	input := struct {
		InstanceID string `json:"instance_id"`
		Nonce      string `json:"nonce"`
	}{o.instance, hex.EncodeToString(nonce)}
	var reply relayReply
	if err := o.request(http.MethodPost, "/sandboxes/relay", input, &reply); err != nil {
		return nil, err
	}
	if reply.Status != http.StatusOK {
		return nil, fmt.Errorf("bunker attestation returned HTTP %d", reply.Status)
	}
	doc, err := keybundle.DecodeBase64URL(reply.Body, -1)
	if err != nil {
		return nil, err
	}
	verified, err := verifier.RelayEvidence(pin, doc, nonce)
	if err != nil {
		return nil, err
	}
	o.expires = verified.FreshnessExpiresAt()
	return verified, nil
}

// The inner SSH connection owns and closes its Monitor device connection.
type sandboxRouteConn struct {
	net.Conn
	client *ssh.Client
}

func (c *sandboxRouteConn) Close() error {
	return errors.Join(c.Conn.Close(), c.client.Close())
}

func (m *Monitor) dialSandbox(ctx context.Context, host ssh.PublicKey) (net.Conn, error) {
	device, err := loadSigner(filepath.Join(m.dir, MonitorDeviceKeyName))
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{Timeout: ConnectTimeout}).DialContext(ctx, "tcp", m.address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	client, err := Connect(conn, m.domain, m.hostKey, device, MonitorSSHUser)
	if err != nil {
		return nil, err
	}
	route, err := client.DialContext(ctx, "tcp", net.JoinHostPort(routeName(host), strconv.Itoa(defaultSSHPort)))
	if err != nil {
		client.Close()
		return nil, err
	}
	return &sandboxRouteConn{Conn: route, client: client}, nil
}

func (s *Sandbox) dial(ctx context.Context) (*ssh.Client, error) {
	if !time.Now().Before(s.expires) {
		return nil, errors.New("bunker attestation expired; verify it again before unlocking")
	}
	var conn net.Conn
	var err error
	if s.monitor != nil {
		conn, err = s.monitor.dialSandbox(ctx, s.profile.HostKey)
	} else {
		address := net.JoinHostPort(s.profile.HostName, strconv.Itoa(s.profile.Port))
		conn, err = (&net.Dialer{Timeout: ConnectTimeout}).DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	return Connect(conn, s.box.Domain, s.profile.HostKey, s.keys.signer, SandboxLoginUser)
}

func (o *sandboxOwner) call(ctx context.Context, path string, input, out any) error {
	ctx, cancel := context.WithDeadline(ctx, o.expires)
	defer cancel()
	if o.open != nil {
		if o.channel == nil {
			var err error
			if o.channel, err = o.open(ctx); err != nil {
				return err
			}
		}
		return o.channel.call(ctx, path, input, out)
	}
	err := o.forward(ctx, path, input, out)
	if !errors.As(err, new(*ssh.OpenChannelError)) {
		return err
	}
	command := sandboxOwnerRequest + path
	var body []byte
	if input != nil {
		if body, err = json.Marshal(input); err != nil {
			return err
		}
		defer clear(body)
		command += " --data-binary @-"
	}
	reply, err := SendCommand(ctx, o.dial, command, body)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(reply), out)
}

// forward makes one owner call through SSH's forwarding of the owner socket: GET without input, POST with it.
func (o *sandboxOwner) forward(ctx context.Context, path string, input, out any) error {
	method, body := http.MethodGet, []byte(nil)
	if input != nil {
		var err error
		if body, err = json.Marshal(input); err != nil {
			return err
		}
		defer clear(body)
		method = http.MethodPost
	}
	client, err := o.dial(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	conn, err := client.Dial("unix", sandboxOwnerSocket)
	if err != nil {
		return err
	}
	request, err := http.NewRequest(method, "http://sandbox"+path, bytes.NewReader(body))
	if err == nil {
		err = request.Write(conn)
	}
	var response *http.Response
	if err == nil {
		response, err = http.ReadResponse(bufio.NewReader(conn), request)
	}
	if err != nil {
		return fmt.Errorf("owner call has an unknown outcome: %w", err)
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(response.Body, maxCommandOutputBytes))
	if err == nil && response.StatusCode != http.StatusOK {
		err = fmt.Errorf("owner call returned HTTP %d: %s", response.StatusCode, bytes.TrimSpace(reply))
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(reply, out)
}

func routeName(key ssh.PublicKey) string {
	digest := sha256.Sum256(key.Marshal())
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])) + sandboxRouteSuffix
}

func (s *Sandbox) unlockDirect(ctx context.Context) error {
	ctx, cancel := context.WithDeadline(ctx, s.expires)
	defer cancel()
	var status sandboxStatus
	err := s.owner.forward(ctx, sandboxStatusPath, nil, &status)
	volume, unlock := status.Volume, func() error {
		input := struct {
			DiskKey         b64u `json:"disk_key"`
			AllowInitialize bool `json:"allow_initialize"`
		}{s.keys.storageKey, true}
		return s.owner.forward(ctx, sandboxUnlockPath, input, &status)
	}
	if errors.As(err, new(*ssh.OpenChannelError)) {
		// Released bunkers refuse the owner socket's forwarding and unlock through workspace-unlock.
		volume, err = SendCommand(ctx, s.dial, "/usr/local/bin/workspace-unlock --status", nil)
		unlock = func() error {
			_, err := SendCommand(ctx, s.dial, "/usr/local/bin/workspace-unlock --initialize", s.keys.storageKey)
			return err
		}
	}
	if err != nil {
		return fmt.Errorf("workspace status: %w", err)
	}
	switch volume {
	case "unlocked":
		return nil
	case "locked":
	default:
		return fmt.Errorf("unexpected workspace status %q", volume)
	}
	if s.keys.storageKey == nil {
		if err := s.keys.generateUMKKeys("sandbox", s.ownerKey, s.binding); err != nil {
			return err
		}
	}
	s.service.notify(SandboxUnlocking, s.box.Name)
	if err := unlock(); err != nil {
		return fmt.Errorf("unlock workspace: %w; retry with `tinfoil bunker start %s`", err, s.box.Name)
	}
	return nil
}

func (s *Sandbox) Close()                     { s.close() }
func (s *Sandbox) Connection() ConnectionInfo { return s.profile }
