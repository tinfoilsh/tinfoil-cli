package connection

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go"
	configendorsement "github.com/tinfoilsh/tinfoil-go/endorsement/config"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	"golang.org/x/crypto/ssh"
)

func TestConfigSnapshotSurvivesCallerAndFileChanges(t *testing.T) {
	data := []byte(`{"cvm-version": "0.15.5@sha256:` + strings.Repeat("a", sha256.Size*2) + `"}` + "\n")
	original := bytes.Clone(data)
	digest := sha256.Sum256(data)
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(path, data, 0600))
	config, err := ReadConfig(path)
	require.NoError(t, err)
	input, err := NewConfig(data)
	require.NoError(t, err)
	data[0] = '!'
	returned := config.Bytes()
	returned[0] = '!'
	require.NoError(t, os.WriteFile(path, []byte("different config"), 0600))
	for _, snapshot := range []*Config{config, input} {
		require.NoError(t, snapshot.CheckDigest(hex.EncodeToString(digest[:])))
		require.ErrorContains(t, snapshot.CheckDigest(strings.Repeat("b", sha256.Size*2)), "does not match")
		trust, _, err := (Verification{Config: snapshot}).Client()
		require.NoError(t, err)
		require.Equal(t, tinfoil.EmbeddedConfig{Bytes: original}, trust)
	}
}

func TestVerificationRejectsMissingOrConflictingExpectations(t *testing.T) {
	config, err := NewConfig([]byte(`{"cvm-version": "0.15.5@sha256:` + strings.Repeat("a", sha256.Size*2) + `"}`))
	require.NoError(t, err)
	for _, input := range []Verification{
		{},
		{Config: config, Pin: verify.Pin{Repo: "acme/app"}},
		{Config: config, Pin: verify.Pin{Project: "acme/app"}},
		{Config: config, PublicRegistry: true},
		{Config: &Config{}},
		{Pin: verify.Pin{Repo: "acme/app"}, RTMR3: "invalid"},
		{Pin: verify.Pin{Project: "acme/app"}, RegistryIDs: []string{"invalid"}},
	} {
		_, err := input.Verifier()
		require.Error(t, err)
	}
	yaml, err := NewConfig([]byte("cvm-version: 0.15.1-rc.1@sha256:" + strings.Repeat("a", sha256.Size*2)))
	require.NoError(t, err)
	_, _, err = (Verification{Config: yaml}).Client()
	require.ErrorContains(t, err, "must be a JSON config")
	_, err = NewConfig(nil)
	require.ErrorContains(t, err, "config must contain")
	_, err = NewConfig(make([]byte, configendorsement.MaxConfigSize+1))
	require.ErrorContains(t, err, "config must contain")
	_, err = NewClient(t.Context(), "", Verification{Pin: verify.Pin{Repo: "acme/app"}})
	require.ErrorContains(t, err, "--enclave is required")
}

func TestVerificationKeepsRegistryTrustExplicit(t *testing.T) {
	registryID := configendorsement.RegistryIDPrefix + strings.Repeat("a", 32)
	nonce := make([]byte, document.NonceSize)
	doc, err := document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV2}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("quote"), nil
	})
	require.NoError(t, err)
	for _, public := range []bool{false, true} {
		verifier, err := (Verification{Pin: verify.Pin{Project: "acme/app"}, RegistryIDs: []string{registryID}, PublicRegistry: public}).Verifier()
		require.NoError(t, err)
		_, err = verifier.VerifyV3(doc, nonce, verify.Pin{Project: "acme/app"})
		require.Error(t, err)
		if public {
			require.NotContains(t, err.Error(), "configured trust requires")
		} else {
			require.ErrorContains(t, err, "configured trust requires")
		}
	}
}

type testEvidence struct {
	keys []document.CryptoMaterialItem
}

func (v testEvidence) FreshnessExpiresAt() time.Time { return time.Time{} }
func (v testEvidence) CryptoMaterialData(id, format string) (string, bool) {
	return verify.CryptoMaterialData(v.keys, id, format)
}

func TestEndorsedHostKeyRequiresTheDeclaredSPKI(t *testing.T) {
	public := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public()
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	item := document.CryptoMaterialItem{ID: attestedHostKeyID, Format: document.KeySPKIV1Format, Data: hex.EncodeToString(der)}
	key, err := EndorsedHostKey("enclave.test", testEvidence{keys: []document.CryptoMaterialItem{item}})
	require.NoError(t, err)
	want, err := ssh.NewPublicKey(public)
	require.NoError(t, err)
	require.Equal(t, want.Marshal(), key.Marshal())
	for _, change := range []func(*document.CryptoMaterialItem){
		func(item *document.CryptoMaterialItem) { item.ID = "other-key" },
		func(item *document.CryptoMaterialItem) { item.Format = "other-format" },
		func(item *document.CryptoMaterialItem) { item.Data = "not hex" },
		func(item *document.CryptoMaterialItem) { item.Data = hex.EncodeToString([]byte("not SPKI")) },
	} {
		invalid := item
		change(&invalid)
		_, err := EndorsedHostKey("enclave.test", testEvidence{keys: []document.CryptoMaterialItem{invalid}})
		require.Error(t, err)
	}
}

func TestVerificationSelectsTheClientTrust(t *testing.T) {
	registryID := configendorsement.RegistryIDPrefix + strings.Repeat("a", 32)
	trusted := []string{verify.PublicRegistryID, registryID}
	for _, test := range []struct {
		name  string
		input Verification
		want  tinfoil.Trust
	}{
		{name: "repo", input: Verification{Pin: verify.Pin{Repo: "acme/app"}}, want: tinfoil.RepoPin{Repo: "acme/app"}},
		{name: "project", input: Verification{Pin: verify.Pin{Project: "acme/app"}}, want: tinfoil.ProjectPin{Project: "acme/app"}},
		{name: "repo and project", input: Verification{Pin: verify.Pin{Repo: "acme/app", Project: "acme/registry-app"}}, want: tinfoil.EitherPin{Repo: "acme/app", Project: "acme/registry-app"}},
		{name: "private registry", input: Verification{Pin: verify.Pin{Project: "acme/app"}, RegistryIDs: []string{registryID}}, want: tinfoil.ProjectPin{Project: "acme/app", RegistryIDs: trusted}},
		{name: "private registry with repo", input: Verification{Pin: verify.Pin{Repo: "acme/app", Project: "acme/registry-app"}, RegistryIDs: []string{registryID}}, want: tinfoil.ProjectPin{Project: "acme/registry-app", RegistryIDs: trusted}},
		{name: "public registry only", input: Verification{Pin: verify.Pin{Project: "acme/app"}, RegistryIDs: []string{registryID}, PublicRegistry: true}, want: tinfoil.ProjectPin{Project: "acme/app"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			trust, _, err := test.input.Client()
			require.NoError(t, err)
			require.Equal(t, test.want, trust)
		})
	}
	trust, options, err := (Verification{Pin: verify.Pin{Repo: "acme/app"}, RTMR3: strings.Repeat("a", 96)}).Client()
	require.NoError(t, err)
	require.Equal(t, tinfoil.RepoPin{Repo: "acme/app"}, trust)
	require.NotNil(t, options.Policy.PinnedRegisters)
}
