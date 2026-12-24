package connection

import (
	"context"
	"fmt"
	"time"

	"github.com/tinfoilsh/bunker-verifier"
	"golang.org/x/crypto/ssh"
)

// attestedHostKeyID is the attested-keys declaration a workload serves as its sshd HostKey.
const attestedHostKeyID = "host-ssh"

// attestedSessionKeyID is the attested-keys declaration a workload opens owner sessions with.
const attestedSessionKeyID = "owner-session"

// AttestedHostKey verifies host against source and returns the endorsed
// host-ssh key, so a failed verification never falls back to unverified acceptance.
func AttestedHostKey(ctx context.Context, host string, verification Verification) (ssh.PublicKey, error) {
	verified, err := attest(ctx, host, verification)
	if err != nil {
		return nil, err
	}
	return EndorsedHostKey(host, verified)
}

// AttestedSessionKey verifies host against source and returns its endorsed owner-session key.
func AttestedSessionKey(ctx context.Context, host string, verification Verification) ([]byte, error) {
	verified, err := attest(ctx, host, verification)
	if err != nil {
		return nil, err
	}
	return EndorsedSessionKey(host, verified)
}

func attest(ctx context.Context, host string, verification Verification) (Evidence, error) {
	secure, err := NewClient(ctx, host, verification)
	if err != nil {
		return nil, err
	}
	verified, err := secure.EnsureVerified(ctx)
	if err != nil {
		return nil, fmt.Errorf("verifying %s: %w", host, err)
	}
	return verified.VerifiedFacts, nil
}

type Evidence interface {
	CryptoMaterialData(string, string) (string, bool)
	FreshnessExpiresAt() time.Time
}

func EndorsedHostKey(host string, verified Evidence) (ssh.PublicKey, error) {
	return bunkerverifier.EndorsedHostKey(host, verified)
}

func EndorsedSessionKey(host string, verified Evidence) ([]byte, error) {
	return bunkerverifier.EndorsedSessionKey(host, verified)
}
