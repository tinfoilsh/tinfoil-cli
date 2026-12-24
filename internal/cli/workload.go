package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/tinfoilsh/bunker-verifier"
	"github.com/tinfoilsh/tinfoil-cli/internal/connection"
	"github.com/tinfoilsh/tinfoil-cli/internal/selfupdate"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

// Keep the checked configuration and its measured bindings together through
// attestation and credential delivery. Never rebuild the source after approval.
type workloadTarget struct {
	containerView
	source verify.Pin
	env    map[string]string
	// config pins a bunker deployed from a config file, which has no registry name.
	config *connection.Config
}

// The controlplane supplies the config; tinfoil-go verifies its endorsement and
// measured digest before a connection can carry owner credentials.
func resolveWorkload(streams commandIO, rootOpts *rootOptions, trustOpts *trustOptions, row containerView, repository string, assertion verify.Pin) (*workloadTarget, error) {
	if rootOpts.localConfigFile != "" {
		return nil, errors.New("managed workloads use their published configuration; pin it with --project instead of --config")
	}
	custom := repository == defaultSandboxRepo && row.Repo != repository && isSandboxRow(row)
	if row.Repo != repository && !custom || row.Debug || row.Config == "" {
		return nil, errors.New("unexpected workload configuration")
	}
	env, err := measuredEnvironment(row.Config)
	if err != nil {
		return nil, err
	}
	digest := storageHash([]byte(row.Config))
	local := custom && row.ConfigName == ""
	if !local && !strings.HasSuffix(row.ConfigName, "/"+digest) {
		return nil, errors.New("workload config reference does not match its digest")
	}
	target, err := parseConnectionDescriptor(connectionDescriptor{URL: "https://" + row.Domain, ConfigName: row.ConfigName, ConfigDigest: digest})
	if err != nil {
		return nil, err
	}
	if !trustOpts.trustDangerous {
		check := rootOpts.connections.verifyRelease
		if check == nil {
			check = verifyRelease
		}
		if err := check(streams, row, custom); err != nil {
			return nil, fmt.Errorf("verifying %s as release %s of %s: %w; --dangerous skips this check", row.Name, row.CurrentTag, repository, err)
		}
	}
	source := target.source
	if local {
		// The config was checked against the release, so the gate decides on its repository.
		source = verify.Pin{Repo: defaultSandboxRepo}
	}
	if err := trustConnectionSource(streams, trustOpts, source, assertion); err != nil {
		return nil, err
	}
	workload := &workloadTarget{containerView: row, source: target.source, env: env}
	if local {
		workload.config, err = connection.NewConfig([]byte(row.Config))
	}
	return workload, err
}

// A bunker deployed from its own config has no repo, so its measured owner key marks it.
func isSandboxRow(row containerView) bool {
	env, err := measuredEnvironment(row.Config)
	return row.Repo == defaultSandboxRepo || err == nil && env[sandboxOwnerEnv] != ""
}

// verifyRelease checks that row runs its release's config and images. A bunker
// deployed from its own config is checked against the latest sandbox release
// instead, and its owner approves its config if Tinfoil did not build its image.
func verifyRelease(streams commandIO, row containerView, custom bool) error {
	ctx := context.Background()
	repo, tag := row.Repo, row.CurrentTag
	if custom {
		latest, err := selfupdate.LatestReleaseTag(ctx, defaultSandboxRepo)
		if err != nil {
			return err
		}
		repo, tag = defaultSandboxRepo, latest
	}

	github := selfupdate.ReleaseSource()
	releases := bunkerverifier.NewReleases(github, github)
	deployment := bunkerverifier.Deployment{Repo: repo, Tag: tag, Config: row.Config}
	if custom {
		return releases.VerifyCustom(ctx, deployment, func(digest string) error {
			return approveConfig(streams, row.Name, digest)
		})
	}
	return releases.Verify(ctx, deployment)
}

func missingContainer(err error) bool {
	var missing *cpError
	return errors.As(err, &missing) && missing.Status == http.StatusNotFound
}

func measuredEnvironment(raw string) (map[string]string, error) {
	return bunkerverifier.MeasuredEnvironment(raw)
}
