package owner

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/tinfoilsh/tinfoil-cli/internal/controlplane"
	"github.com/tinfoilsh/tinfoil-cli/internal/keybundle"
	"github.com/tinfoilsh/tinfoil-cli/internal/statefile"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	maxKeyStateConflicts = 8
)

var errStaleDEK = errors.New("the synced key no longer matches your key bundle; run `tinfoil login --sync`")

type NoLocalKeys string

func (e NoLocalKeys) Error() string { return string(e) }

func keyStateConflict(err error, code string) bool {
	var conflict *controlplane.Error
	return errors.As(err, &conflict) && conflict.Status == 409 && conflict.Message == code
}

type mkSession struct {
	cp      *controlplane.Client
	dek     []byte
	context mkContext
}

func (s *Service) newMKSession(cp *controlplane.Client, scope Scope) (*mkSession, error) {
	if s.BundleKey == nil {
		return nil, NoLocalKeys("this machine doesn't have your synced keys; run `tinfoil login --sync`")
	}
	context, dek, err := s.BundleKey(scope.UserID)
	if err != nil {
		return nil, err
	}
	return &mkSession{cp, dek, context}, nil
}

func (s *Service) PrepareResourceKeys(ctx context.Context, cp *controlplane.Client, scope Scope, kind string) (string, error) {
	mk, err := s.newMKSession(cp, scope)
	if err != nil {
		return "", fmt.Errorf("%w, or create it with your own key using `tinfoil %s create --owner-public-key FILE`", err, map[string]string{"monitor": "perimeter", "sandbox": "bunker"}[kind])
	}
	key := newResourceKey(kind)
	defer clear(key.OwnerSeed)
	defer clear(key.StorageKey)
	defer clear(key.MonitorIdentitySeed)
	if _, err := mk.update(ctx, func(p *mkPayload) error { return addKey(p, key) }); err != nil {
		return "", err
	}
	return key.OwnerPublicKey, nil
}

func randomB64U(size int) string {
	b := make([]byte, size)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func loadSSHKey(path string) (string, error) {
	signer, err := loadSigner(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

func loadSigner(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

func (s *mkSession) load(ctx context.Context) (*controlplane.KeyState, *mkPayload, error) {
	state, err := s.cp.KeyState(ctx)
	if err != nil {
		return nil, nil, err
	}
	if state.DEKID == nil || *state.DEKID != s.context.DEKID {
		return nil, nil, errStaleDEK
	}
	payload, err := keybundle.Open(*state.EncryptedMK, s.dek, s.context)
	return state, payload, err
}

func (s *mkSession) update(ctx context.Context, change func(*mkPayload) error) (*mkPayload, error) {
	for range maxKeyStateConflicts {
		state, payload, err := s.load(ctx)
		if err != nil {
			return nil, err
		}
		before, err := keybundle.Marshal(payload)
		if err != nil {
			return nil, err
		}
		err = change(payload)
		after, encodeErr := keybundle.Marshal(payload)
		unchanged := bytes.Equal(before, after)
		clear(before)
		clear(after)
		if err != nil || encodeErr != nil || unchanged {
			return payload, errors.Join(err, encodeErr)
		}
		sealed, err := keybundle.Seal(payload, s.dek, s.context)
		if err != nil {
			return nil, err
		}
		_, err = s.cp.Do(ctx, "PUT", controlplane.KeyStatePath, nil, nil, controlplane.KeyStateWrite{ExpectedRevision: state.Revision, DEKID: s.context.DEKID, EncryptedMK: sealed, Recovery: state.Recovery}, nil)
		var definite *controlplane.Error
		if err == nil {
			return payload, nil
		}
		if !keyStateConflict(err, "stale_revision") && errors.As(err, &definite) && definite.Status < 500 {
			return nil, err
		}
	}
	return nil, errors.New("your key bundle kept changing; retry")
}

func findKey(p *mkPayload, match func(*mkResource) bool) *mkResource {
	for i := range p.Resources {
		if match(&p.Resources[i]) {
			return &p.Resources[i]
		}
	}
	return nil
}

func addKey(p *mkPayload, r mkResource) error {
	i, found := slices.BinarySearchFunc(p.Resources, r.KeyID, func(e mkResource, id string) int { return strings.Compare(e.KeyID, id) })
	if !found {
		if len(p.Resources) >= keybundle.MaxResources {
			return errors.New("your key bundle is full; delete unused resources first")
		}
		p.Resources = slices.Insert(p.Resources, i, r)
		return nil
	}
	e := p.Resources[i]
	if e.Kind != r.Kind || e.AttemptID != r.AttemptID || e.OwnerPublicKey != r.OwnerPublicKey || !bytes.Equal(e.OwnerSeed, r.OwnerSeed) ||
		!bytes.Equal(e.StorageKey, r.StorageKey) || !bytes.Equal(e.MonitorIdentitySeed, r.MonitorIdentitySeed) {
		return fmt.Errorf("key %s already holds different key material", r.KeyID)
	}
	return nil
}

func newResourceKey(kind string) mkResource {
	random := func() b64u {
		key := make(b64u, 32)
		rand.Read(key)
		return key
	}
	owner, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	defer keybundle.WipeOwnerKey(owner)
	seed, err := owner.Bytes()
	if err != nil {
		panic(err)
	}
	r := mkResource{KeyID: randomB64U(16), Kind: kind, AttemptID: randomB64U(16), OwnerSeed: seed, StorageKey: random()}
	r.OwnerPublicKey = keybundle.PublicKeyString(r.OwnerSeed)
	if kind == "sandbox" {
		r.MonitorIdentitySeed = random()
	} else {
		r.MinGeneration = new(uint64)
	}
	return r
}

type resourceKeys struct {
	service             *Service
	mode                string
	signer              ssh.Signer
	identity            string
	ownerPrivate        crypto.Signer
	ownerSeed           []byte
	storageKey          []byte
	monitorIdentitySeed []byte
	minGeneration       uint64
	closeSigner         func()
	mk                  *mkSession
	keyID               string
	umkPath             string
	member              bool
	// grant is a bunker owner's signature for this key, which makes it an admin of that bunker.
	grant []byte
}

func (k *resourceKeys) close() {
	keybundle.WipeOwnerKey(k.ownerPrivate)
	clear(k.ownerSeed)
	clear(k.storageKey)
	clear(k.monitorIdentitySeed)
	if k.closeSigner != nil {
		k.closeSigner()
	}
}

func (s *Service) resolveResourceKeys(ctx context.Context, cp *controlplane.Client, scope Scope, row controlplane.Container, owner, kind string, binding mkBinding, dir string, bind bool) (*resourceKeys, error) {
	if _, err := measuredOwner(owner); err != nil {
		return nil, err
	}
	mode, err := s.custody(ctx, cp, scope, row, owner)
	if err != nil {
		return nil, err
	}
	keys := &resourceKeys{service: s, mode: mode}
	label := map[string]string{"monitor": "Perimeter", "sandbox": "bunker"}[kind]
	switch mode {
	case "tmk":
		mk, err := s.newMKSession(cp, scope)
		if err != nil {
			return nil, err
		}
		var saved mkResource
		_, err = mk.update(ctx, func(p *mkPayload) error {
			r := findKey(p, func(r *mkResource) bool { return r.OwnerPublicKey == owner })
			if r == nil || r.Kind != kind {
				return NoLocalKeys(fmt.Sprintf("your synced keys have no key for %s %s; it was created by another user or its keys were lost", label, row.Name))
			}
			if r.Binding == nil && !bind {
				return NoLocalKeys(row.Name + " was never opened")
			}
			if r.Binding == nil {
				r.Binding = &binding
			} else if !reflect.DeepEqual(*r.Binding, binding) {
				return fmt.Errorf("%s no longer matches the account, resource, volume or storage its keys are bound to", row.Name)
			}
			saved = *r
			return nil
		})
		if err != nil {
			return nil, err
		}
		keys.mk, keys.keyID = mk, saved.KeyID
		keys.ownerSeed, keys.storageKey, keys.monitorIdentitySeed = bytes.Clone(saved.OwnerSeed), bytes.Clone(saved.StorageKey), bytes.Clone(saved.MonitorIdentitySeed)
		if saved.MinGeneration != nil {
			keys.minGeneration = *saved.MinGeneration
		}
		private, err := keybundle.OwnerKey(keys.ownerSeed)
		if err != nil {
			return nil, err
		}
		keys.ownerPrivate = private
		keys.signer, err = ssh.NewSignerFromKey(private)
		return keys, err
	case "umk":
		var err error
		if keys.umkPath, err = umkPath(s.ConfigPath, scope, row.ID); err != nil {
			return nil, err
		}
		var record umkRecord
		switch err := statefile.ReadJSON(keys.umkPath, &record); {
		case errors.Is(err, os.ErrNotExist) && !bind:
			return nil, NoLocalKeys(fmt.Sprintf("%s %s has no storage keys on this machine (expected %s)", label, row.Name, keys.umkPath))
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, err
		default:
			if err := record.use(keys, kind, owner, binding, bind); err != nil {
				return nil, fmt.Errorf("%s: %w", keys.umkPath, err)
			}
		}
		if err := statefile.PrepareDirectory(dir); err != nil {
			return nil, err
		}
		keys.signer, keys.identity, keys.closeSigner, err = s.userSigner(label+" "+row.Name, owner, dir)
		if err != nil {
			keys.close()
			return nil, err
		}
		return keys, nil
	}
	return nil, fmt.Errorf("%s has no supported owner key custody; recreate it", row.Name)
}

// A member's key is one it joined the Perimeter with on the web; its unlock key opens only an admin's slot.
func (s *Service) memberKeys(ctx context.Context, cp *controlplane.Client, scope Scope, id, owner, dir string) (*resourceKeys, error) {
	mk, err := s.newMKSession(cp, scope)
	if err != nil {
		return nil, err
	}
	_, p, err := mk.load(ctx)
	if err != nil {
		return nil, err
	}
	r := findKey(p, func(r *mkResource) bool {
		return r.Kind == "monitor" && r.Binding != nil && r.Binding.Account == scope.Account() && r.Binding.ContainerID == id && r.Binding.Owner != nil && *r.Binding.Owner == owner
	})
	if r == nil {
		return nil, NoLocalKeys("you have not joined this Perimeter")
	}
	keys := &resourceKeys{service: s, mode: "tmk", member: true, ownerSeed: bytes.Clone(r.OwnerSeed), storageKey: bytes.Clone(r.StorageKey)}
	if keys.ownerPrivate, err = keybundle.OwnerKey(keys.ownerSeed); err != nil {
		return nil, err
	}
	if keys.signer, err = ssh.NewSignerFromKey(keys.ownerPrivate); err != nil || s.IdentityFile == "" {
		return keys, err
	}
	// --identity logs in with an SSH key of the member's own; the saved key still names the owner they joined.
	path := strings.TrimSuffix(s.IdentityFile, ".pub") + ".pub"
	if home, err := s.Home(); err == nil && strings.HasPrefix(path, "~/") {
		path = filepath.Join(home, path[2:])
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return keys, fmt.Errorf("--identity needs its public key beside it: %w", err)
	}
	public, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return keys, fmt.Errorf("%s: %w", path, err)
	}
	if keys.signer, keys.identity, keys.closeSigner, err = s.userSigner("--identity", authorizedKeyLine(public), dir); err != nil {
		// A missing key must not read as NoLocalKeys, which sends the caller on to open the Perimeter as its owner.
		err = errors.New(err.Error())
	}
	return keys, err
}

// Controlplane records no custody for a bunker deployed from its own config, so its measured owner key decides.
func (s *Service) custody(ctx context.Context, cp *controlplane.Client, scope Scope, row controlplane.Container, owner string) (string, error) {
	if row.OwnerKeyMode != "" {
		return row.OwnerKeyMode, nil
	}
	mk, err := s.newMKSession(cp, scope)
	if errors.As(err, new(NoLocalKeys)) {
		return "umk", nil
	}
	if err != nil {
		return "", err
	}
	_, p, err := mk.load(ctx)
	if err != nil {
		return "", err
	}
	if findKey(p, func(r *mkResource) bool { return r.OwnerPublicKey == owner }) == nil {
		return "umk", nil
	}
	return "tmk", nil
}

type umkRecord struct {
	Version             int        `json:"version"`
	Kind                string     `json:"kind"`
	Owner               string     `json:"owner_public_key"`
	StorageKey          b64u       `json:"storage_key"`
	MonitorIdentitySeed b64u       `json:"monitor_identity_seed"`
	Binding             *mkBinding `json:"binding"`
}

func newUMKRecord(kind, owner string) *umkRecord {
	r := newResourceKey(kind)
	clear(r.OwnerSeed)
	return &umkRecord{Version: 1, Kind: kind, Owner: owner, StorageKey: r.StorageKey, MonitorIdentitySeed: r.MonitorIdentitySeed}
}

func (s *Service) saveUMKRecord(path string, record *umkRecord) (*umkRecord, error) {
	err := statefile.WriteJSON(path, record, true)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	var saved umkRecord
	if err := statefile.ReadJSON(path, &saved); err != nil {
		return nil, err
	}
	if saved.Owner != record.Owner || saved.Kind != record.Kind {
		return nil, fmt.Errorf("%s holds keys of another resource", path)
	}
	if err == nil && s.Backup != nil {
		s.Backup(path)
	}
	return &saved, nil
}

func (r *umkRecord) use(keys *resourceKeys, kind, owner string, binding mkBinding, bind bool) error {
	if r.Version != 1 || r.Kind != kind || r.Owner != owner || len(r.StorageKey) != 32 || (kind == "sandbox") != (len(r.MonitorIdentitySeed) == 32) {
		return errors.New("the local storage keys belong to another resource or are damaged; restore the original file")
	}
	if r.Binding != nil && !reflect.DeepEqual(*r.Binding, binding) {
		return errors.New("the resource no longer matches the account, resource, volume or storage its keys are bound to")
	}
	if r.Binding == nil && !bind {
		return NoLocalKeys("it was never opened")
	}
	if r.Binding == nil {
		r.Binding = &binding
		if err := statefile.WriteJSON(keys.umkPath, r, false); err != nil {
			return err
		}
	}
	keys.storageKey, keys.monitorIdentitySeed = bytes.Clone(r.StorageKey), bytes.Clone(r.MonitorIdentitySeed)
	return nil
}

func (k *resourceKeys) generateUMKKeys(kind, owner string, binding mkBinding) error {
	record := newUMKRecord(kind, owner)
	record.Binding = &binding
	saved, err := k.service.saveUMKRecord(k.umkPath, record)
	clear(record.StorageKey)
	clear(record.MonitorIdentitySeed)
	if err != nil {
		return err
	}
	return saved.use(k, kind, owner, binding, true)
}

func (s *Service) exportTMKIdentity(dir string, seed []byte) (string, error) {
	path := filepath.Join(dir, TMKOwnerKeyName)
	return path, s.activeGrant(func() error {
		if err := statefile.PrepareDirectory(dir); err != nil {
			return err
		}
		_, err := ensureSSHIdentity(path, seed)
		return err
	})
}

func RemoveExportedKeys(configPath, agentSocket string) error {
	resources := filepath.Join(filepath.Dir(configPath), "resources")
	exported, err := filepath.Glob(filepath.Join(resources, "*", "*", TMKOwnerKeyName))
	if err != nil {
		return err
	}
	profiles, _ := filepath.Glob(filepath.Join(resources, "*", "*", ProfileFile))
	for _, path := range profiles {
		var profile Profile
		if statefile.ReadJSON(path, &profile) == nil && profile.Custody == "tmk" {
			exported = append(exported, filepath.Join(filepath.Dir(path), MonitorDeviceKeyName))
		}
	}
	var keys agent.ExtendedAgent
	var loaded []*agent.Key
	if socket := agentSocket; socket != "" {
		if conn, dialErr := net.Dial("unix", socket); dialErr == nil {
			defer conn.Close()
			keys = agent.NewClient(conn)
			loaded, _ = keys.List()
		}
	}
	for _, path := range exported {
		if signer, loadErr := loadSigner(path); loadErr == nil {
			public := signer.PublicKey()
			if slices.ContainsFunc(loaded, func(key *agent.Key) bool { return bytes.Equal(key.Marshal(), public.Marshal()) }) {
				err = errors.Join(err, keys.Remove(public))
			}
		}
		if removeErr := os.Remove(path); !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		}
	}
	return err
}

func ensureSSHKey(path string) (string, error) {
	signer, err := ensureSSHIdentity(path, nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

// A supplied seed must match the saved identity; otherwise concurrent creators
// adopt the winner without overwriting it. Encryption keys are never involved.
func ensureSSHIdentity(path string, seed []byte) (ssh.Signer, error) {
	ownerSeed := seed
	saved, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if seed == nil {
			seed = make([]byte, ed25519.SeedSize)
			rand.Read(seed)
			defer clear(seed)
		}
		private, keyErr := keybundle.OwnerKey(seed)
		if keyErr != nil {
			return nil, keyErr
		}
		defer keybundle.WipeOwnerKey(private)
		block, marshalErr := ssh.MarshalPrivateKey(private, "")
		if marshalErr != nil {
			return nil, marshalErr
		}
		encoded := pem.EncodeToMemory(block)
		defer clear(encoded)
		if err := statefile.Write(path, encoded, true); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		saved, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	defer clear(saved)
	signer, err := ssh.ParsePrivateKey(saved)
	if err != nil {
		return nil, err
	}
	if ownerSeed != nil {
		private, err := keybundle.OwnerKey(ownerSeed)
		if err != nil {
			return nil, err
		}
		defer keybundle.WipeOwnerKey(private)
		key, _ := ssh.NewPublicKey(private.Public())
		if !bytes.Equal(signer.PublicKey().Marshal(), key.Marshal()) {
			return nil, errors.New("saved SSH identity does not match the measured owner key")
		}
	}
	return signer, nil
}

func measuredOwner(value string) (ssh.PublicKey, error) {
	if encoded, legacy := strings.CutPrefix(value, "ed25519:"); legacy {
		raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("workload requires a measured Ed25519 owner public key")
		}
		return ssh.NewPublicKey(ed25519.PublicKey(raw))
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(value))
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("workload requires one measured SSH owner public key without options")
	}
	return key, nil
}

// DefaultIdentities are the key files in ~/.ssh that OpenSSH tries when none is given, Ed25519 first.
var DefaultIdentities = []string{"id_ed25519", "id_ecdsa", "id_ecdsa_sk", "id_ed25519_sk", "id_rsa"}

// A public identity file selects an ssh-agent key without copying its private key.
func (s *Service) userSigner(name, owner, dir string) (ssh.Signer, string, func(), error) {
	close := func() {}
	public, err := measuredOwner(owner)
	if err != nil {
		return nil, "", close, err
	}
	home, err := s.Home()
	if err != nil {
		return nil, "", close, err
	}
	paths := []string{s.IdentityFile}
	for _, name := range DefaultIdentities {
		paths = append(paths, filepath.Join(home, ".ssh", name))
	}
	var skipped []string
	for i, path := range paths {
		if path == "" {
			continue
		}
		if strings.HasPrefix(path, "~/") {
			path = filepath.Join(home, path[2:])
		}
		path, err = filepath.Abs(path)
		if err != nil {
			continue
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			if i == 0 || !errors.Is(readErr, os.ErrNotExist) {
				skipped = append(skipped, readErr.Error())
			}
			continue
		}
		signer, parseErr := ssh.ParsePrivateKey(raw)
		var encrypted *ssh.PassphraseMissingError
		if errors.As(parseErr, &encrypted) && encrypted.PublicKey != nil && bytes.Equal(encrypted.PublicKey.Marshal(), public.Marshal()) {
			if s.Passphrase == nil {
				clear(raw)
				skipped = append(skipped, path+" needs a passphrase, and there is no terminal to ask for it")
				continue
			}
			password, passwordErr := s.Passphrase(path)
			if passwordErr != nil {
				clear(raw)
				clear(password)
				return nil, "", close, passwordErr
			}
			signer, parseErr = ssh.ParsePrivateKeyWithPassphrase(raw, password)
			clear(password)
			if parseErr != nil {
				clear(raw)
				skipped = append(skipped, "the passphrase for "+path+" was rejected")
				continue
			}
		}
		clear(raw)
		if parseErr == nil && bytes.Equal(signer.PublicKey().Marshal(), public.Marshal()) {
			return signer, path, close, nil
		}
		if parseErr == nil || encrypted != nil {
			skipped = append(skipped, path+" holds a different key")
		} else {
			skipped = append(skipped, path+" is not a private key")
		}
	}
	agentState := "no ssh-agent is running"
	if socket := s.AgentSocket; socket != "" {
		agentState = "ssh-agent is unreachable"
		conn, dialErr := net.Dial("unix", socket)
		if dialErr == nil {
			signers, signersErr := agent.NewClient(conn).Signers()
			if signersErr == nil {
				agentState = "ssh-agent doesn't hold it"
			}
			for _, signer := range signers {
				if bytes.Equal(signer.PublicKey().Marshal(), public.Marshal()) {
					path := filepath.Join(dir, "owner.pub")
					if err := statefile.Replace(path, ssh.MarshalAuthorizedKey(public)); err != nil {
						conn.Close()
						return nil, "", close, err
					}
					return signer, path, func() { conn.Close() }, nil
				}
			}
			conn.Close()
		}
	}
	return nil, "", close, NoLocalKeys(fmt.Sprintf("%s is owned by SSH key %s, which this machine doesn't have (%s); pass --identity PATH or ssh-add the key",
		name, ssh.FingerprintSHA256(public), strings.Join(append(skipped, agentState), "; ")))
}
