package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/tinfoilsh/tinfoil-cli/internal/connection"
	"github.com/tinfoilsh/tinfoil-cli/internal/selfupdate"
	tinfoilconfig "github.com/tinfoilsh/tinfoil-config"
	"github.com/tinfoilsh/tinfoil-config/yamlconfig"
	configendorsement "github.com/tinfoilsh/tinfoil-go/endorsement/config"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"go.yaml.in/yaml/v3"
)

const (
	releaseTemplateName     = "tinfoil-config.yml"
	releaseTemplateWorkflow = "tinfoil-release-publish.yml"
	releaseImageWorkflow    = "tinfoil-release.yml"
	releaseImageRef         = "refs/heads/main"
	releaseImageRegistry    = "ghcr.io/"
	releaseDirectSettings   = `{"cvm-network": {"inbound-ports": [22]}}`
	releaseCertProxyTLS     = `{"shim": {"tls-mode": "cert-proxy"}}`
	templateEnvPath         = "containers.env."
	templateVolumeSizePath  = "volumes.size"
)

// CVM builds a bunker deployed from its own config may pin, each mapped to the
// release template's CVM it stands in for.
var customCVMBuilds = map[string]string{
	"0.15.5-rc.3+gpu@sha256:430c9e9bdcb9e9a8d5559127c4e23b2b9f0c9569f8bba9b61a9ae6dc141e0d35": "0.15.5-rc.3@sha256:2aec25a363b4eedc87d0d813d4cdf63885d2efbe13cbef87499afe2ab4d09454",
}

// Sizes a bunker deployed from its own config chooses; its host bounds them.
var customResources = []string{"cpus", "memory", "gpus"}

var customGPUContainer = map[string]any{"runtime": "nvidia", "gpus": "all"}

var pinnedImage = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$`)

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
		unbuilt, err := check(repository, row)
		if err != nil {
			return nil, fmt.Errorf("verifying %s as release %s of %s: %w; --dangerous skips this check", row.Name, row.CurrentTag, repository, err)
		}
		if unbuilt != "" {
			if err := approveImage(streams, unbuilt); err != nil {
				return nil, err
			}
		}
	}
	if local {
		// Such a bunker has no source to gate on; its image approval above is the trust decision.
		if assertion != (verify.Pin{}) {
			return nil, errors.New("bunkers deployed from a config file take no --repo or --project")
		}
		if trustOpts.trustDangerous {
			fmt.Fprintf(streams.err, "%s accepting controlplane-chosen config for %s without checking its release or image\n", errText("DANGEROUS:"), row.Name)
		}
	} else if err := trustConnectionSource(streams, trustOpts, target.source, assertion); err != nil {
		return nil, err
	}
	workload := &workloadTarget{containerView: row, source: target.source, env: env}
	if custom {
		// Controlplane records custody only for bunkers it renders; others use synced keys.
		workload.OwnerKeyMode = "tmk"
	}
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

// verifyRelease returns the image an owner must approve, if the bunker runs one Tinfoil did not build.
func verifyRelease(repo string, row containerView) (string, error) {
	ctx := context.Background()
	tag, custom := row.CurrentTag, row.Repo != repo
	if custom {
		latest, err := selfupdate.LatestReleaseTag(ctx, repo)
		if err != nil {
			return "", err
		}
		tag = latest
	}
	template, err := selfupdate.ReleaseAsset(ctx, repo, tag, releaseTemplateName, releaseTemplateWorkflow, configendorsement.MaxConfigSize)
	if err != nil {
		return "", err
	}
	var release struct{ Containers []struct{ Image string } }
	if err := errors.Join(renderedRelease(template, row, custom), yaml.Unmarshal([]byte(row.Config), &release)); err != nil {
		return "", err
	}
	var unbuilt string
	// A tag can be cut from any commit, so the image must also be built from main.
	for _, container := range release.Containers {
		hexDigest, built := strings.CutPrefix(container.Image, releaseImageRegistry+repo+"@sha256:")
		if !built && custom && pinnedImage.MatchString(container.Image) {
			unbuilt = container.Image
			continue
		}
		digest, err := hex.DecodeString(hexDigest)
		if err != nil || len(digest) != sha256.Size {
			return "", fmt.Errorf("unexpected image %s", container.Image)
		}
		if err := selfupdate.VerifyProvenance(ctx, repo, releaseImageWorkflow, releaseImageRef, [sha256.Size]byte(digest)); err != nil {
			return "", fmt.Errorf("image %s: %w", container.Image, err)
		}
	}
	return unbuilt, nil
}

// renderedRelease reports an error unless row's config is the release template
// with only its parameters bound.
func renderedRelease(template []byte, row containerView, custom bool) error {
	env, err := measuredEnvironment(row.Config)
	if err == nil && isJSONConfig([]byte(row.Config)) {
		return renderedJSONRelease(template, row, env, custom)
	}
	var want, got, direct, certProxy yaml.Node
	if err := errors.Join(err, yaml.Unmarshal(template, &want), yaml.Unmarshal([]byte(row.Config), &got), yaml.Unmarshal([]byte(releaseDirectSettings), &direct), yaml.Unmarshal([]byte(releaseCertProxyTLS), &certProxy)); err != nil {
		return err
	}
	if (row.Repo == defaultSandboxRepo || custom) && env["NO_MONITOR"] == "1" && len(want.Content) == 1 {
		overlay(want.Content[0], direct.Content[0])
		// Bunkers created before the owner relay still carry cert-proxy.
		if !rendered(&want, &got, "") {
			overlay(want.Content[0], certProxy.Content[0])
		}
	}
	if !rendered(&want, &got, "") {
		return errors.New("its config differs from the release template")
	}
	return nil
}

// renderedJSONRelease is renderedRelease for a row whose config is JSON. The
// release template is YAML, so its translation is what the config must match.
func renderedJSONRelease(template []byte, row containerView, env map[string]string, custom bool) error {
	translated, err := yamlconfig.ToJSON(template, tinfoilconfig.Options{})
	if err != nil {
		return fmt.Errorf("translating the release template: %w", err)
	}
	var want, got, direct, certProxy map[string]any
	if err := errors.Join(json.Unmarshal(translated, &want), readJSONConfig(row.Config, &got), json.Unmarshal([]byte(releaseDirectSettings), &direct), json.Unmarshal([]byte(releaseCertProxyTLS), &certProxy)); err != nil {
		return err
	}
	if custom {
		if build, ok := got["cvm-version"].(string); ok && want["cvm-version"] == customCVMBuilds[build] {
			want["cvm-version"] = build
		}
		for _, name := range customResources {
			if size, ok := got[name].(float64); ok && size >= 1 {
				want[name] = size
			}
		}
		wanted, _ := want["containers"].([]any)
		running, _ := got["containers"].([]any)
		if len(wanted) == 1 && len(running) == 1 {
			container, _ := wanted[0].(map[string]any)
			deployed, _ := running[0].(map[string]any)
			// verifyRelease checks the image itself.
			container["image"] = deployed["image"]
			if want["gpus"] != nil {
				overlayJSON(container, customGPUContainer)
			}
		}
	}
	if (row.Repo == defaultSandboxRepo || custom) && env["NO_MONITOR"] == "1" {
		overlayJSON(want, direct)
		// Bunkers created before the owner relay still carry cert-proxy.
		if !renderedJSON(want, got, "") {
			overlayJSON(want, certProxy)
		}
	}
	if !renderedJSON(want, got, "") {
		if custom {
			return errors.New("its config differs from the latest release template beyond its resources, image and CVM")
		}
		return errors.New("its config differs from the release template")
	}
	return nil
}

// readJSONConfig decodes a JSON config, which must be in its one byte form so
// that no other reader takes its bytes differently.
func readJSONConfig(raw string, out any) error {
	if err := tinfoilconfig.CheckJSONForm([]byte(raw)); err != nil {
		return fmt.Errorf("reading config: %w", err)
	}
	return json.Unmarshal([]byte(raw), out)
}

// rendered reports whether got is the template want with only its parameters bound.
func rendered(want, got *yaml.Node, path string) bool {
	if want.Kind != got.Kind || want.Tag != got.Tag || len(want.Content) != len(got.Content) {
		return false
	}
	parameter := want.Value == "" && strings.HasPrefix(path, templateEnvPath) || path == templateVolumeSizePath
	if want.Value != got.Value && !parameter {
		return false
	}
	for i, child := range want.Content {
		at := path
		if want.Kind == yaml.MappingNode && i%2 == 1 {
			at = strings.TrimPrefix(path+"."+want.Content[i-1].Value, ".")
		}
		if !rendered(child, got.Content[i], at) {
			return false
		}
	}
	return true
}

// renderedJSON is rendered for the values of two JSON configs. Members are
// matched by name, and a parameter is bound to a string.
func renderedJSON(want, got any, path string) bool {
	switch want := want.(type) {
	case map[string]any:
		got, ok := got.(map[string]any)
		if !ok || len(want) != len(got) {
			return false
		}
		for name, value := range want {
			member, ok := got[name]
			if !ok || !renderedJSON(value, member, strings.TrimPrefix(path+"."+name, ".")) {
				return false
			}
		}
		return true
	case []any:
		got, ok := got.([]any)
		if !ok || len(want) != len(got) {
			return false
		}
		for i, item := range want {
			if !renderedJSON(item, got[i], path) {
				return false
			}
		}
		return true
	case string:
		got, ok := got.(string)
		parameter := want == "" && strings.HasPrefix(path, templateEnvPath) || path == templateVolumeSizePath
		return ok && (want == got || parameter)
	}
	return want == got
}

func overlay(node, patch *yaml.Node) {
	if node.Kind != yaml.MappingNode || patch.Kind != yaml.MappingNode {
		*node = *patch
		return
	}
	for i := 0; i < len(patch.Content); i += 2 {
		j := 0
		for j < len(node.Content) && node.Content[j].Value != patch.Content[i].Value {
			j += 2
		}
		if j < len(node.Content) {
			overlay(node.Content[j+1], patch.Content[i+1])
		} else {
			node.Content = append(node.Content, patch.Content[i:i+2]...)
		}
	}
}

// overlayJSON is overlay for the values of JSON configs.
func overlayJSON(node, patch map[string]any) {
	for name, value := range patch {
		existing, mapping := node[name].(map[string]any)
		members, merge := value.(map[string]any)
		if mapping && merge {
			overlayJSON(existing, members)
		} else {
			node[name] = value
		}
	}
}

func missingContainer(err error) bool {
	var missing *cpError
	return errors.As(err, &missing) && missing.Status == http.StatusNotFound
}

func measuredEnvironment(raw string) (map[string]string, error) {
	if isJSONConfig([]byte(raw)) {
		return measuredJSONEnvironment(raw)
	}
	var config struct{ Containers []struct{ Env []yaml.Node } }
	if err := yaml.Unmarshal([]byte(raw), &config); err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, container := range config.Containers {
		for _, entry := range container.Env {
			if entry.Kind == yaml.ScalarNode {
				continue
			}
			if entry.Kind != yaml.MappingNode || len(entry.Content) != 2 || entry.Content[1].Tag != "!!str" {
				return nil, errors.New("workload requires explicit measured environment mappings")
			}
			name, value := entry.Content[0].Value, entry.Content[1].Value
			if _, seen := values[name]; seen {
				return nil, fmt.Errorf("workload environment %s is ambiguous", name)
			}
			values[name] = value
		}
	}
	return values, nil
}

// measuredJSONEnvironment is measuredEnvironment for a JSON config, whose
// literal values are the text a container receives.
func measuredJSONEnvironment(raw string) (map[string]string, error) {
	var config struct {
		Containers []struct {
			Env []jsontext.Value `json:"env"`
		} `json:"containers"`
	}
	if err := readJSONConfig(raw, &config); err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, container := range config.Containers {
		for _, entry := range container.Env {
			if entry.Kind() == jsontext.KindString {
				continue
			}
			var mapping map[string]string
			if json.Unmarshal(entry, &mapping) != nil || len(mapping) != 1 {
				return nil, errors.New("workload requires explicit measured environment mappings")
			}
			for name, value := range mapping {
				if _, seen := values[name]; seen {
					return nil, fmt.Errorf("workload environment %s is ambiguous", name)
				}
				values[name] = value
			}
		}
	}
	return values, nil
}
