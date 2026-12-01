package cli

import (
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/tinfoilsh/tinfoil-cli/internal/connection"
	"github.com/tinfoilsh/tinfoil-go"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/measurement"
)

func newAttestationCommand(rootOpts *rootOptions) *cobra.Command {
	attestationCmd := &cobra.Command{
		Use:     "attestation",
		Aliases: []string{"att"},
		Short:   "Verify enclave attestations",
	}
	attestationCmd.AddCommand(newAttestationVerifyCommand(&attestationVerifyOptions{}, rootOpts))
	return attestationCmd
}

func tlsConnection(enclaveHost string) (*tls.ConnectionState, error) {
	conn, err := tls.Dial("tcp", enclaveHost, &tls.Config{})
	if err != nil {
		return nil, fmt.Errorf("dialing enclave: %v", err)
	}
	cs := conn.ConnectionState()
	return &cs, nil
}

func verificationInput(rootOpts *rootOptions, pin verify.Pin, sealedTo string) (connection.Verification, error) {
	input := connection.Verification{Pin: pin, RTMR3: sealedTo, PublicRegistry: rootOpts.publicRegistry}
	if rootOpts.localConfigFile != "" {
		if rootOpts.publicRegistry {
			return input, fmt.Errorf("--public-registry and --config cannot be used together")
		}
		if pin != (verify.Pin{}) {
			return input, fmt.Errorf("--config cannot be used with --repo or --project")
		}
		data, err := readLocalConfig(rootOpts)
		if err != nil {
			return input, err
		}
		input.Config, err = connection.NewConfig(data)
		if err != nil {
			return input, err
		}
	} else if pin == (verify.Pin{}) {
		return input, fmt.Errorf("v3 verification requires an expected workload; pass --repo owner/name[@tag][@sha256:digest], --project org/project[@revision][@sha256:digest] or --config FILE")
	} else if pin.Project != "" {
		var err error
		input.RegistryIDs, err = registryIDs(rootOpts, pin.Project)
		if err != nil {
			return input, err
		}
	}
	return input, nil
}

func newVerifiedClient(rootOpts *rootOptions, host string, pin verify.Pin, sealedTo string) (*tinfoil.EnclaveHTTPClient, error) {
	if host == "" {
		return nil, fmt.Errorf("--enclave is required")
	}
	input, err := verificationInput(rootOpts, pin, sealedTo)
	if err != nil {
		return nil, err
	}
	return connection.NewClient(context.Background(), host, input)
}

// routerName is the GitHub repository and config registry project of
// Tinfoil's router, which Tinfoil owns in both namespaces.
const routerName = "tinfoilsh/confidential-model-router"

// routerPin is what a router that the SDK discovers is verified against.
var routerPin = verify.Pin{Repo: routerName, Project: routerName}

// pinText names the pinned repository and project for display.
func pinText(pin verify.Pin) string {
	if pin.Repo == "" || pin.Project == "" || pin.Repo == pin.Project {
		return cmp.Or(pin.Repo, pin.Project)
	}
	return "repository " + pin.Repo + " or project " + pin.Project
}

type auditRecord struct {
	Timestamp string `json:"timestamp"`

	Enclave string `json:"enclave"`
	Repo    string `json:"repo,omitempty"`
	Project string `json:"project,omitempty"`
	Digest  string `json:"digest,omitempty"`

	Measurements struct {
		Sigstore auditMeasurement `json:"sigstore,omitempty"` // Measurement from sigstore bundle
		Enclave  auditMeasurement `json:"enclave,omitempty"`  // Measurement from enclave attestation over HTTP
	} `json:"measurements"`

	Keys struct {
		Enclave    string `json:"enclave,omitempty"`    // Public key from enclave attestation over HTTP
		Connection string `json:"connection,omitempty"` // Public key from connection
	} `json:"keys"`

	CryptoMaterial     []document.CryptoMaterialItem `json:"crypto_material"`
	FreshnessExpiresAt time.Time                     `json:"freshness_expires_at"`

	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type auditMeasurement struct {
	Type      string   `json:"type"`
	Registers []string `json:"registers"`
}

func measurementRecord(expected measurement.Expected) auditMeasurement {
	const (
		snpType = "https://tinfoil.sh/predicate/sev-snp-guest/v2"
		tdxType = "https://tinfoil.sh/predicate/tdx-guest/v2"
	)
	var result auditMeasurement
	var registers []*measurement.Register
	switch value := expected.(type) {
	case measurement.ExpectedSEVSNP:
		result.Type, registers = snpType, []*measurement.Register{value.Launch}
	case measurement.ExpectedTDX:
		result.Type, registers = tdxType, []*measurement.Register{value.MRTD, value.RTMR0, value.RTMR1, value.RTMR2, value.RTMR3}
	}
	for _, register := range registers {
		value := ""
		if register != nil {
			value = register.String()
		}
		result.Registers = append(result.Registers, value)
	}
	return result
}

// verificationError returns an error when the audit record reports a
// verification failure, so callers can exit non-zero.
func (r *auditRecord) verificationError() error {
	if r.Status == "ok" {
		return nil
	}
	return fmt.Errorf("verification failed: %s", r.Error)
}

func verifyAttestation(rootOpts *rootOptions, l *log.Logger) (*auditRecord, error) {
	host, pin := rootOpts.enclaveHost, rootOpts.pin()
	if host == "" && rootOpts.localConfigFile != "" {
		return nil, fmt.Errorf("--enclave is required with --config")
	}
	if host == "" {
		router, err := tinfoil.NewRouterHTTPClient(context.Background(), nil)
		if err != nil {
			return nil, fmt.Errorf("getting router: %w", err)
		}
		host = router.Enclave()
		if pin == (verify.Pin{}) {
			pin = routerPin
		}
		l.Printf("Using auto selected router: %s", host)
	}
	secure, err := newVerifiedClient(rootOpts, host, pin, "")
	if err != nil {
		return nil, err
	}
	report, err := secure.EnsureVerified(context.Background())
	if err != nil {
		return nil, fmt.Errorf("verifying attestation: %w", err)
	}
	verified := report.VerifiedFacts

	record := &auditRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339), Enclave: host, Repo: pin.Repo, Project: pin.Project, Digest: verified.CodeDigest(),
		CryptoMaterial: verified.CryptoMaterial(), FreshnessExpiresAt: verified.FreshnessExpiresAt(),
	}
	record.Measurements.Sigstore = measurementRecord(verified.CodeMeasurement())
	record.Measurements.Enclave = measurementRecord(verified.EnclaveMeasurement().Expected())
	var ok bool
	record.Keys.Enclave, ok = verified.TLSPublicKeyFP()
	if !ok {
		return nil, fmt.Errorf("attestation has no TLS public key fingerprint")
	}

	// Get remote pubkey fingerprint
	cs, err := tlsConnection(host + ":443")
	if err != nil {
		return nil, fmt.Errorf("fetching remote public key fingerprint: %w", err)
	}
	if len(cs.PeerCertificates) == 0 {
		return nil, fmt.Errorf("fetching remote public key fingerprint: no peer certificates")
	}
	record.Keys.Connection, err = verify.CertPubkeyFP(cs.PeerCertificates[0])
	if err != nil {
		return nil, fmt.Errorf("fetching remote public key fingerprint: %w", err)
	}

	if record.Keys.Connection != record.Keys.Enclave {
		record.Status, record.Error = "fail", "remote public key does not match the endorsed TLS key"
	} else {
		record.Status = "ok"
		l.Printf("Verified %s at %s; TLS key %s", pinText(pin), verified.CodeDigest(), record.Keys.Enclave)
	}
	return record, nil
}
