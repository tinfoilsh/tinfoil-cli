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
	configRevisionsPath     = "/api/config-registry/v2/revisions"
	configVisibilityPublic  = "public"
	configVisibilityPrivate = "private"
	configTablePadding      = 2
	configNoExpiry          = "-"
)

type configRevision struct {
	Name           string     `json:"name"`
	Digest         string     `json:"digest"`
	Private        bool       `json:"private"`
	AutoRenew      bool       `json:"auto_renew"`
	Approved       bool       `json:"approved"`
	EndorsementRef string     `json:"endorsement_ref"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

func (r configRevision) visibility() string {
	if r.Private {
		return configVisibilityPrivate
	}
	return configVisibilityPublic
}

func (r configRevision) state(now time.Time) string {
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

func (r configRevision) expiry() string {
	if r.ExpiresAt == nil {
		return configNoExpiry
	}
	return r.ExpiresAt.UTC().Format(time.RFC3339)
}

func newConfigCommand(newClient authenticatedClientFactory, outputOpts *outputOptions) *cobra.Command {
	configCmd := &cobra.Command{
		Use:     "config",
		Aliases: []string{"configs"},
		Short:   "Publish and list config registry revisions",
	}
	configCmd.PersistentFlags().StringVarP(&outputOpts.outputFormat, "output", "o", "table", "Output format: table or json")
	configCmd.AddCommand(newConfigPublishCommand(newClient, outputOpts, &configPublishOptions{}), newConfigListCommand(newClient, outputOpts))
	return configCmd
}

func newConfigPublishCommand(newClient authenticatedClientFactory, outputOpts *outputOptions, configPublishOpts *configPublishOptions) *cobra.Command {
	configPublishCmd := &cobra.Command{
		Use:     "publish [file]",
		Short:   "Publish a config file as a new registry revision",
		Example: `  tinfoil config publish tinfoil-config.yml --project org/project --revision v1.2.3`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := "/" + configPublishOpts.publishProject + "/" + configPublishOpts.publishRevision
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
			if configPublishOpts.publishPublic {
				body["visibility"] = configVisibilityPublic
			}
			if configPublishOpts.publishNoAutoRenew {
				body["auto_renew"] = false
			}

			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			var raw json.RawMessage
			if _, err := client.do("POST", configRevisionsPath, nil, body, &raw); err != nil {
				return err
			}
			var revision configRevision
			if err := json.Unmarshal(raw, &revision); err != nil {
				return fmt.Errorf("decoding revision: %w", err)
			}
			if sent := storageHash(data); stored && revision.Digest != sent {
				return fmt.Errorf("the registry stored sha256:%s, not the config sent, sha256:%s", revision.Digest, sent)
			}
			if outputOpts.outputFormat == "json" {
				return printJSON(commandStreams(cmd), raw)
			}
			out := commandStreams(cmd).out
			fmt.Fprintf(out, "Published %s\n", revision.Name)
			fmt.Fprintf(out, "Digest:     sha256:%s\n", revision.Digest)
			fmt.Fprintf(out, "Visibility: %s\n", revision.visibility())
			fmt.Fprintf(out, "Check its endorsement with: tinfoil config list %s\n", configPublishOpts.publishProject)
			return nil
		},
	}
	configPublishCmd.Flags().StringVar(&configPublishOpts.publishProject, "project", "", "Registry project (org/project)")
	configPublishCmd.Flags().StringVar(&configPublishOpts.publishRevision, "revision", "", "Registry version to publish, such as v1.2.3")
	configPublishCmd.Flags().BoolVar(&configPublishOpts.publishPublic, "public", false, "Let anyone read the config and its endorsements (default: private)")
	configPublishCmd.Flags().BoolVar(&configPublishOpts.publishNoAutoRenew, "no-auto-renew", false, "Do not renew the endorsement before it expires")
	_ = configPublishCmd.MarkFlagRequired("project")
	_ = configPublishCmd.MarkFlagRequired("revision")
	return configPublishCmd
}

func newConfigListCommand(newClient authenticatedClientFactory, outputOpts *outputOptions) *cobra.Command {
	return &cobra.Command{
		Use:     "list [org[/project]]",
		Aliases: []string{"ls"},
		Short:   "List registry revisions of your account, or under org[/project]",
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
			revisions := []json.RawMessage{}
			for _, prefix := range prefixes {
				query := url.Values{"prefix": []string{prefix}}
				for {
					var page struct {
						Revisions []json.RawMessage `json:"revisions"`
						NextAfter string            `json:"next_after"`
					}
					if _, err := client.do("GET", configRevisionsPath, query, nil, &page); err != nil {
						return err
					}
					revisions = append(revisions, page.Revisions...)
					if page.NextAfter == "" {
						break
					}
					query.Set("after", page.NextAfter)
				}
			}
			return renderConfigRevisions(commandStreams(cmd), outputOpts, revisions)
		},
	}
}

func renderConfigRevisions(streams commandIO, outputOpts *outputOptions, revisions []json.RawMessage) error {
	if outputOpts.outputFormat == "json" {
		return printJSON(streams, revisions)
	}
	if len(revisions) == 0 {
		fmt.Fprintln(streams.out, "No revisions.")
		return nil
	}
	table := tabwriter.NewWriter(streams.out, 0, 0, configTablePadding, ' ', 0)
	fmt.Fprintln(table, "NAME\tSTATE\tVISIBILITY\tRENEWAL\tEXPIRES\tDIGEST")
	now := time.Now()
	for _, raw := range revisions {
		var revision configRevision
		if err := json.Unmarshal(raw, &revision); err != nil {
			return fmt.Errorf("decoding revision: %w", err)
		}
		renewal := "off"
		if revision.AutoRenew {
			renewal = "auto"
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\tsha256:%s\n", revision.Name, revision.state(now), revision.visibility(), renewal, revision.expiry(), revision.Digest)
	}
	return table.Flush()
}
