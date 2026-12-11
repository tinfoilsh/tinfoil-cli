package cli

import (
	"encoding/json"
	"fmt"
	"net/url"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

const (
	configRevisionsPath     = "/api/config-registry/v2/revisions"
	configVisibilityPublic  = "public"
	configVisibilityPrivate = "private"
	configTablePadding      = 2
)

type configRevision struct {
	Name           string `json:"name"`
	Digest         string `json:"digest"`
	Private        bool   `json:"private"`
	AutoRenew      bool   `json:"auto_renew"`
	Approved       bool   `json:"approved"`
	EndorsementRef string `json:"endorsement_ref"`
}

func (r configRevision) visibility() string {
	if r.Private {
		return configVisibilityPrivate
	}
	return configVisibilityPublic
}

func (r configRevision) state() string {
	switch {
	case !r.Approved:
		return "withdrawn"
	case r.EndorsementRef == "":
		return "pending"
	}
	return "endorsed"
}

func newConfigCommand(newClient authenticatedClientFactory, outputOpts *outputOptions) *cobra.Command {
	configCmd := &cobra.Command{
		Use:     "config",
		Aliases: []string{"configs"},
		Short:   "List config registry revisions",
	}
	configCmd.PersistentFlags().StringVarP(&outputOpts.outputFormat, "output", "o", "table", "Output format: table or json")
	configCmd.AddCommand(newConfigListCommand(newClient, outputOpts))
	return configCmd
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
	fmt.Fprintln(table, "NAME\tSTATE\tVISIBILITY\tRENEWAL\tDIGEST")
	for _, raw := range revisions {
		var revision configRevision
		if err := json.Unmarshal(raw, &revision); err != nil {
			return fmt.Errorf("decoding revision: %w", err)
		}
		renewal := "off"
		if revision.AutoRenew {
			renewal = "auto"
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\tsha256:%s\n", revision.Name, revision.state(), revision.visibility(), renewal, revision.Digest)
	}
	return table.Flush()
}
