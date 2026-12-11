package owner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"

	"github.com/tinfoilsh/tinfoil-cli/internal/keybundle"
	"golang.org/x/crypto/ssh"
)

const (
	bunkerEndorsement = "tinfoil-bunker-endorsement-v1"
	bunkerGrantInfo   = "tinfoil-bunker-grant-v1"
)

// The console records the bunkers a member or trusted device was added to in these tables of the Perimeter's data.
var memberTables = []string{invitedTable, "devices"}

// An identity here joined by invite link with a key from its synced keys; a trusted device brings an SSH key.
const invitedTable = "members"

// bunkerGrant is what the console records for an admin of a bunker: the Perimeter owner's endorsement of
// the bunker, the bunker owner's signature for the admin's key, and the bunker's keys sealed to that key.
type bunkerGrant struct {
	ID          string `json:"id"`
	Endorsement string `json:"endorsement"`
	Unlock      []byte `json:"unlock"`
	Keys        string `json:"keys"`
}

// membership finds the record of the bunker this member's key was added to, and the name the Perimeter
// knows the bunker by. An admin's record is a grant; a plain member's is only the bunker's ID.
func (m *Monitor) membership(id string) (string, *bunkerGrant) {
	if m == nil || !m.keys.member {
		return "", nil
	}
	own := authorizedKeyLine(m.keys.signer.PublicKey())
	for member, identity := range m.view.Config.Identities {
		if identity.Key != own {
			continue
		}
		for _, table := range memberTables {
			var members, bunkers map[string]json.RawMessage
			json.Unmarshal(m.view.Config.Data[table], &members)
			json.Unmarshal(members[member], &bunkers)
			for name, record := range bunkers {
				var plain string
				var grant bunkerGrant
				if json.Unmarshal(record, &plain) == nil && plain == id {
					return name, nil
				}
				if json.Unmarshal(record, &grant) == nil && grant.ID == id {
					return name, &grant
				}
			}
		}
	}
	return "", nil
}

// adminKeys trusts a bunker by the Perimeter owner's endorsement of its measured owner key, then opens
// the keys that bunker's owner sealed to this admin for this instance.
func (m *Monitor) adminKeys(name string, grant *bunkerGrant, owner, instance string) (*resourceKeys, error) {
	if !endorsed(grant.Endorsement, name, owner, m.owner) {
		return nil, fmt.Errorf("bunker %s was not shared with you by the Perimeter's owner", name)
	}
	private, ok := m.keys.ownerPrivate.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("only a key made in the console can unlock bunkers")
	}
	exchange, err := private.ECDH()
	if err != nil {
		return nil, err
	}
	recipient, err := hpke.NewDHKEMPrivateKey(exchange)
	if err != nil {
		return nil, err
	}
	sealed, err := keybundle.DecodeBase64URL(grant.Keys, -1)
	if err != nil {
		return nil, err
	}
	info := strings.Join([]string{bunkerGrantInfo, instance, authorizedKeyLine(m.keys.signer.PublicKey())}, "\x00")
	plain, err := hpke.Open(recipient, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(info), sealed)
	if err != nil {
		return nil, fmt.Errorf("bunker %s's keys were not sealed to your key for this instance: %w", name, err)
	}
	defer clear(plain)
	var keys struct {
		MonitorIdentitySeed b64u `json:"monitor_identity_seed"`
		DiskKey             b64u `json:"disk_key"`
	}
	if err := json.Unmarshal(plain, &keys); err != nil {
		return nil, err
	}
	if len(keys.MonitorIdentitySeed) != ed25519.SeedSize {
		return nil, fmt.Errorf("bunker %s's sealed keys hold no Perimeter identity", name)
	}
	return &resourceKeys{service: m.service, mode: "tmk", signer: m.keys.signer, ownerSeed: bytes.Clone(m.keys.ownerSeed),
		monitorIdentitySeed: keys.MonitorIdentitySeed, storageKey: keys.DiskKey, grant: grant.Unlock}, nil
}

// endorse signs, as the Perimeter's owner, that the bunker holding agent measures owner, and names that bunker.
// Both are empty when the Perimeter does not know the bunker or this user's key cannot sign as its owner.
func (m *Monitor) endorse(agent, owner string) (name, endorsement string, err error) {
	if m == nil || agent == "" {
		return "", "", nil
	}
	if name = m.identityOf(agent); name == "" {
		return "", "", nil
	}
	signature, err := m.keys.signer.Sign(rand.Reader, []byte(strings.Join([]string{bunkerEndorsement, name, owner}, "\x00")))
	if err != nil {
		return "", "", err
	}
	raw := signature.Blob
	if public, ok := m.keys.signer.PublicKey().(ssh.CryptoPublicKey); ok {
		if curve, ok := public.CryptoPublicKey().(*ecdsa.PublicKey); ok {
			// SSH carries an ECDSA signature as two integers; the endorsement is their fixed-width halves.
			var point struct{ R, S *big.Int }
			if err := ssh.Unmarshal(raw, &point); err != nil {
				return "", "", err
			}
			half := (curve.Params().BitSize + 7) / 8
			raw = append(point.R.FillBytes(make([]byte, half)), point.S.FillBytes(make([]byte, half))...)
		}
	}
	if endorsement = base64.RawURLEncoding.EncodeToString(raw); !endorsed(endorsement, name, owner, m.owner) {
		return "", "", nil
	}
	return name, endorsement, nil
}

// recordMember notes on the Perimeter that the identity holding key was added to the bunker it knows by
// name, which is how that member finds the bunker. It reports whether that identity joined by invite.
func (m *Monitor) recordMember(ctx context.Context, key, name, id string) (bool, error) {
	member := m.identityOf(key)
	for _, table := range memberTables {
		var members map[string]json.RawMessage
		json.Unmarshal(m.view.Config.Data[table], &members)
		record, ok := members[member]
		if !ok {
			continue
		}
		bunkers := map[string]json.RawMessage{}
		json.Unmarshal(record, &bunkers)
		plain, _ := json.Marshal(id)
		var grant struct {
			ID string `json:"id"`
		}
		if bytes.Equal(bunkers[name], plain) || json.Unmarshal(bunkers[name], &grant) == nil && grant.ID == id {
			return table == invitedTable, nil
		}
		bunkers[name] = plain
		var view monitorView
		change := map[string]any{"path": []string{"data", table, member}, "value": bunkers}
		if err := m.request(http.MethodPost, "/policy/edits", map[string]any{"changes": []any{change}}, &view); err != nil {
			return false, err
		}
		m.view = view
		m.checkpoint(ctx)
		return table == invitedTable, nil
	}
	return false, nil
}

// endorsed reports whether the Perimeter's owner signed that the bunker it knows by name measures owner.
func endorsed(signature, name, owner, perimeterOwner string) bool {
	key, _ := measuredOwner(perimeterOwner)
	verifier, ok := key.(ssh.CryptoPublicKey)
	raw, err := keybundle.DecodeBase64URL(signature, -1)
	if !ok || err != nil {
		return false
	}
	message := []byte(strings.Join([]string{bunkerEndorsement, name, owner}, "\x00"))
	switch public := verifier.CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(public, message, raw)
	case *ecdsa.PublicKey:
		digest, half := sha512.Sum384(message), len(raw)/2
		return half == (public.Params().BitSize+7)/8 && len(raw) == 2*half &&
			ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(raw[:half]), new(big.Int).SetBytes(raw[half:]))
	}
	return false
}
