package cli

import (
	"encoding/json"
	"fmt"
	"net/url"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/tinfoilsh/tinfoil-cli/internal/connection"
	configendorsement "github.com/tinfoilsh/tinfoil-go/endorsement/config"
)

const (
	releasesPath             = "/api/config-registry/v2/revisions"
	releaseVisibilityPublic  = "public"
	releaseVisibilityPrivate = "private"
	releaseTablePadding      = 2
	releaseNoExpiry          = "-"
)

type registryRelease struct {
	Name           string     `json:"name"`
	Digest         string     `json:"digest"`
	Private        bool       `json:"private"`
	AutoRenew      bool       `json:"auto_renew"`
	Approved       bool       `json:"approved"`
	EndorsementRef string     `json:"endorsement_ref"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

func (r registryRelease) visibility() string {
	if r.Private {
		return releaseVisibilityPrivate
	}
	return releaseVisibilityPublic
}

func (r registryRelease) state(now time.Time) string {
	switch {
	case !r.Approved:
		return "withdrawn"
	case r.EndorsementRef == "":
		return "pending"
	case r.ExpiresAt != nil && !r.ExpiresAt.After(now):
		return "expired"
	}
	return "endorsed"
}

func (r registryRelease) expiry() string {
	if r.ExpiresAt == nil {
		return releaseNoExpiry
	}
	return r.ExpiresAt.UTC().Format(time.RFC3339)
}

func newReleaseCommand(newClient authenticatedClientFactory, outputOpts *outputOptions) *cobra.Command {
	releaseCmd := &cobra.Command{
		Use:     "release",
		Aliases: []string{"releases"},
		Short:   "Publish and list registry releases",
	}
	releaseCmd.PersistentFlags().StringVarP(&outputOpts.outputFormat, "output", "o", "table", "Output format: table or json")
	releaseCmd.AddCommand(newReleasePublishCommand(newClient, outputOpts, &releasePublishOptions{}), newReleaseListCommand(newClient, outputOpts))
	return releaseCmd
}

func newReleasePublishCommand(newClient authenticatedClientFactory, outputOpts *outputOptions, releasePublishOpts *releasePublishOptions) *cobra.Command {
	releasePublishCmd := &cobra.Command{
		Use:     "publish [file]",
		Short:   "Publish a config file as a new release of a registry project",
		Example: `  tinfoil release publish tinfoil-config.yml --project org/project --version v1.2.3`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := "/" + releasePublishOpts.publishProject + "/" + releasePublishOpts.publishVersion
			if _, _, err := configendorsement.ParseName(name); err != nil {
				return err
			}
			config, err := connection.ReadConfig(args[0])
			if err != nil {
				return err
			}
			data := config.Bytes()
			// The registry stores the JSON config, so that is what gets sent and checked.
			translated, stored, err := jsonConfig(data)
			if err != nil {
				return fmt.Errorf("invalid config %s: %w", args[0], err)
			}
			if stored {
				data = translated
			}
			body := map[string]any{"name": name, "config": data}
			if releasePublishOpts.publishPublic {
				body["visibility"] = releaseVisibilityPublic
			}
			if releasePublishOpts.publishNoAutoRenew {
				body["auto_renew"] = false
			}

			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			var raw json.RawMessage
			if _, err := client.do("POST", releasesPath, nil, body, &raw); err != nil {
				return err
			}
			var release registryRelease
			if err := json.Unmarshal(raw, &release); err != nil {
				return fmt.Errorf("decoding release: %w", err)
			}
			if sent := storageHash(data); stored && release.Digest != sent {
				return fmt.Errorf("the registry stored sha256:%s, not the config sent, sha256:%s", release.Digest, sent)
			}
			if outputOpts.outputFormat == "json" {
				return printJSON(commandStreams(cmd), raw)
			}
			out := commandStreams(cmd).out
			fmt.Fprintf(out, "Published %s\n", release.Name)
			fmt.Fprintf(out, "Digest:     sha256:%s\n", release.Digest)
			fmt.Fprintf(out, "Visibility: %s\n", release.visibility())
			fmt.Fprintf(out, "Check its endorsement with: tinfoil release list %s\n", releasePublishOpts.publishProject)
			return nil
		},
	}
	releasePublishCmd.Flags().StringVar(&releasePublishOpts.publishProject, "project", "", "Registry project (org/project)")
	releasePublishCmd.Flags().StringVar(&releasePublishOpts.publishVersion, "version", "", "Name of the release, such as v1.2.3")
	releasePublishCmd.Flags().BoolVar(&releasePublishOpts.publishPublic, "public", false, "Let anyone read the config and its endorsements (default: private)")
	releasePublishCmd.Flags().BoolVar(&releasePublishOpts.publishNoAutoRenew, "no-auto-renew", false, "Do not renew the endorsement before it expires")
	_ = releasePublishCmd.MarkFlagRequired("project")
	_ = releasePublishCmd.MarkFlagRequired("version")
	return releasePublishCmd
}

func newReleaseListCommand(newClient authenticatedClientFactory, outputOpts *outputOptions) *cobra.Command {
	return &cobra.Command{
		Use:     "list [org[/project]]",
		Aliases: []string{"ls"},
		Short:   "List registry releases of your account, or under org[/project]",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			var prefixes []string
			if len(args) == 1 {
				prefixes = []string{"/" + args[0]}
			} else {
				var account registryAccount
				if _, err := client.do("GET", registryEnrollmentPath, nil, nil, &account); err != nil {
					return err
				}
				prefixes = account.Namespaces
			}
			releases := []json.RawMessage{}
			for _, prefix := range prefixes {
				query := url.Values{"prefix": []string{prefix}}
				for {
					var page struct {
						Revisions []json.RawMessage `json:"revisions"`
						NextAfter string            `json:"next_after"`
					}
					if _, err := client.do("GET", releasesPath, query, nil, &page); err != nil {
						return err
					}
					releases = append(releases, page.Revisions...)
					if page.NextAfter == "" {
						break
					}
					query.Set("after", page.NextAfter)
				}
			}
			return renderReleases(commandStreams(cmd), outputOpts, releases)
		},
	}
}

func renderReleases(streams commandIO, outputOpts *outputOptions, releases []json.RawMessage) error {
	if outputOpts.outputFormat == "json" {
		return printJSON(streams, releases)
	}
	if len(releases) == 0 {
		fmt.Fprintln(streams.out, "No releases.")
		return nil
	}
	table := tabwriter.NewWriter(streams.out, 0, 0, releaseTablePadding, ' ', 0)
	fmt.Fprintln(table, "RELEASE\tSTATE\tVISIBILITY\tRENEWAL\tEXPIRES\tDIGEST")
	now := time.Now()
	for _, raw := range releases {
		var release registryRelease
		if err := json.Unmarshal(raw, &release); err != nil {
			return fmt.Errorf("decoding release: %w", err)
		}
		renewal := "off"
		if release.AutoRenew {
			renewal = "auto"
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\tsha256:%s\n", release.Name, release.state(now), release.visibility(), renewal, release.expiry(), release.Digest)
	}
	return table.Flush()
}
