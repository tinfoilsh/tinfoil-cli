package connection

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/tinfoilsh/tinfoil-go"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/measurement"
)

type Verification struct {
	Pin            verify.Pin
	Config         *Config
	RegistryIDs    []string
	PublicRegistry bool
	RTMR3          string
}

// Client returns the trust and options that an enclave client verifies the
// workload under.
func (v Verification) Client() (tinfoil.Trust, *tinfoil.EnclaveOptions, error) {
	trust, _, policy, err := v.inputs()
	if err != nil {
		return nil, nil, err
	}
	return trust, &tinfoil.EnclaveOptions{Policy: policy}, nil
}

// Verifier returns a verifier for documents that the CLI fetches itself,
// which it verifies against Pin.
func (v Verification) Verifier() (*verify.Verifier, error) {
	_, config, policy, err := v.inputs()
	if err != nil {
		return nil, err
	}
	return verify.NewVerifier(config, policy)
}

// inputs returns the trust that a client takes, the same config trust in the
// verifier's terms, and the policy that both apply.
func (v Verification) inputs() (tinfoil.Trust, verify.ConfigTrust, verify.Policy, error) {
	var policy verify.Policy
	if v.RTMR3 != "" {
		pins, err := measurement.ParseExpectedTDX("", "", "", "", v.RTMR3)
		if err != nil {
			return nil, nil, policy, err
		}
		policy.PinnedRegisters = pins
	}
	if v.Config != nil {
		if v.PublicRegistry {
			return nil, nil, policy, fmt.Errorf("--public-registry and --config cannot be used together")
		}
		if v.Pin != (verify.Pin{}) {
			return nil, nil, policy, fmt.Errorf("--config cannot be used with --repo or --project")
		}
		// The SDK reads only JSON configs, which enclaves run from cvm-version
		// 0.15.5-rc.1 on. Checking here reports an earlier YAML config before
		// any network I/O instead of as a failed attestation.
		if !json.Valid(v.Config.data) {
			return nil, nil, policy, fmt.Errorf("--config must be a JSON config: configs for cvm-version 0.15.5-rc.1 and later are JSON, and earlier YAML configs can no longer be verified with --config")
		}
		return tinfoil.EmbeddedConfig{Bytes: v.Config.Bytes()}, verify.EmbeddedConfig{Bytes: v.Config.Bytes()}, policy, nil
	}
	if v.Pin == (verify.Pin{}) {
		return nil, nil, policy, fmt.Errorf("v3 verification requires an expected workload; pass --repo owner/name[@tag][@sha256:digest], --project org/project[@revision][@sha256:digest] or --config FILE")
	}
	var registries []string
	if !v.PublicRegistry && len(v.RegistryIDs) != 0 {
		// The private registries are trusted alongside the public one.
		registries = append([]string{verify.PublicRegistryID}, v.RegistryIDs...)
	}
	var config verify.ConfigTrust
	if registries != nil {
		config = verify.Registries{IDs: registries}
	}
	switch {
	case registries != nil && v.Pin.Project != "":
		// Registry trust accepts only v3 collateral, which Project
		// describes, so a Repo set alongside it never applies.
		return tinfoil.ProjectPin{Project: v.Pin.Project, RegistryIDs: registries}, config, policy, nil
	case v.Pin.Repo != "" && v.Pin.Project != "":
		return tinfoil.EitherPin{Repo: v.Pin.Repo, Project: v.Pin.Project}, nil, policy, nil
	case v.Pin.Repo != "":
		return tinfoil.RepoPin{Repo: v.Pin.Repo}, nil, policy, nil
	default:
		return tinfoil.ProjectPin{Project: v.Pin.Project}, nil, policy, nil
	}
}

func NewClient(ctx context.Context, host string, verification Verification) (*tinfoil.EnclaveHTTPClient, error) {
	if host == "" {
		return nil, fmt.Errorf("--enclave is required")
	}
	trust, opts, err := verification.Client()
	if err != nil {
		return nil, err
	}
	return tinfoil.NewEnclaveHTTPClient(ctx, host, trust, opts)
}
