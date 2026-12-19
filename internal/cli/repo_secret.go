package cli

import (
	"fmt"
	"net/url"

	"github.com/spf13/cobra"
)

func newRepoSecretCommand(newClient authenticatedClientFactory, outputOpts *outputOptions, repoSecretOpts *repoSecretOptions) *cobra.Command {
	repoSecretCmd := &cobra.Command{
		Use:     "secret",
		Aliases: []string{"secrets"},
		Short:   "Manage the secrets of a GitHub repository or a registry project",
	}
	repoSecretCmd.PersistentFlags().StringVar(&repoSecretOpts.secretSource, "source", containerSourceGitHub, "Config source: github (owner/repo) or registry (org/project)")
	repoSecretCmd.AddCommand(
		newRepoSecretListCommand(newClient, outputOpts, repoSecretOpts),
		newRepoSecretGetCommand(newClient, outputOpts, repoSecretOpts),
		newRepoSecretCreateCommand(newClient, repoSecretOpts, &secretValueOptions{}),
		newRepoSecretSetCommand(newClient, repoSecretOpts, &secretValueOptions{}),
		newRepoSecretDeleteCommand(newClient, repoSecretOpts),
	)
	return repoSecretCmd
}

// repoSecretCommand is repositoryCommand with the query that tells the
// controlplane how to read the owner/repo argument: source=registry makes it
// the registry project org/project, and no query a GitHub repository.
func repoSecretCommand(streams commandIO, newClient authenticatedClientFactory, repoSecretOpts *repoSecretOptions, value string) (repositoryRef, url.Values, *cpClient, error) {
	var query url.Values
	switch repoSecretOpts.secretSource {
	case containerSourceGitHub:
	case containerSourceRegistry:
		query = url.Values{"source": {containerSourceRegistry}}
	default:
		return repositoryRef{}, nil, nil, fmt.Errorf("--source must be github or registry")
	}
	repository, client, err := repositoryCommand(streams, newClient, value)
	return repository, query, client, err
}

func newRepoSecretListCommand(newClient authenticatedClientFactory, outputOpts *outputOptions, repoSecretOpts *repoSecretOptions) *cobra.Command {
	repoSecretListCmd := &cobra.Command{
		Use:     "list [owner/repo|org/project]",
		Aliases: []string{"ls"},
		Short:   "List secrets for a repository or a registry project",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repository, query, client, err := repoSecretCommand(commandStreams(cmd), newClient, repoSecretOpts, args[0])
			if err != nil {
				return err
			}
			list, err := listSecrets(client, repository.secretsAPIPath(), query)
			if err != nil {
				return err
			}
			return printSecretList(commandStreams(cmd), outputOpts, list)
		},
	}

	return repoSecretListCmd
}

func newRepoSecretGetCommand(newClient authenticatedClientFactory, outputOpts *outputOptions, repoSecretOpts *repoSecretOptions) *cobra.Command {
	repoSecretGetCmd := &cobra.Command{
		Use:   "get [owner/repo|org/project] [name]",
		Short: "Show repository or registry project secret metadata",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			repository, query, client, err := repoSecretCommand(commandStreams(cmd), newClient, repoSecretOpts, args[0])
			if err != nil {
				return err
			}
			secret, err := getSecret(client, repository.secretAPIPath(args[1]), query)
			if err != nil {
				return err
			}
			return printSecret(commandStreams(cmd), outputOpts, secret)
		},
	}

	return repoSecretGetCmd
}

func newRepoSecretCreateCommand(newClient authenticatedClientFactory, repoSecretOpts *repoSecretOptions, secretValueOpts *secretValueOptions) *cobra.Command {
	repoSecretCreateCmd := &cobra.Command{
		Use:   "create [owner/repo|org/project] [name]",
		Short: "Create a repository or registry project secret",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			repository, query, client, err := repoSecretCommand(commandStreams(cmd), newClient, repoSecretOpts, args[0])
			if err != nil {
				return err
			}
			value, err := readSecretValue(secretValueOpts, cmd)
			if err != nil {
				return err
			}
			secret, err := createSecret(client, repository.secretsAPIPath(), query, args[1], value)
			if err != nil {
				return err
			}
			fmt.Fprintf(commandStreams(cmd).out, "Created repository secret %s\n", secret.Name)
			return nil
		},
	}
	repoSecretCreateCmd.Flags().StringVar(&secretValueOpts.secretValue, "value", "", "Secret value (visible in ps; prefer --value-file or stdin)")
	repoSecretCreateCmd.Flags().StringVar(&secretValueOpts.secretValueFile, "value-file", "", "Read the secret value from this file (use - for stdin)")
	return repoSecretCreateCmd
}

func newRepoSecretSetCommand(newClient authenticatedClientFactory, repoSecretOpts *repoSecretOptions, secretValueOpts *secretValueOptions) *cobra.Command {
	repoSecretSetCmd := &cobra.Command{
		Use:   "set [owner/repo|org/project] [name]",
		Short: "Update a repository or registry project secret",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			repository, query, client, err := repoSecretCommand(commandStreams(cmd), newClient, repoSecretOpts, args[0])
			if err != nil {
				return err
			}
			value, err := readSecretValue(secretValueOpts, cmd)
			if err != nil {
				return err
			}
			secret, err := setSecret(client, repository.secretAPIPath(args[1]), query, value)
			if err != nil {
				return err
			}
			fmt.Fprintf(commandStreams(cmd).out, "Updated repository secret %s (matching containers will be marked stale)\n", secret.Name)
			return nil
		},
	}
	repoSecretSetCmd.Flags().StringVar(&secretValueOpts.secretValue, "value", "", "Secret value (visible in ps; prefer --value-file or stdin)")
	repoSecretSetCmd.Flags().StringVar(&secretValueOpts.secretValueFile, "value-file", "", "Read the secret value from this file (use - for stdin)")
	return repoSecretSetCmd
}

func newRepoSecretDeleteCommand(newClient authenticatedClientFactory, repoSecretOpts *repoSecretOptions) *cobra.Command {
	repoSecretDeleteCmd := &cobra.Command{
		Use:     "delete [owner/repo|org/project] [name]",
		Aliases: []string{"rm", "remove"},
		Short:   "Delete a repository or registry project secret",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			repository, query, client, err := repoSecretCommand(commandStreams(cmd), newClient, repoSecretOpts, args[0])
			if err != nil {
				return err
			}
			if err := deleteSecret(client, repository.secretAPIPath(args[1]), query); err != nil {
				return err
			}
			fmt.Fprintf(commandStreams(cmd).out, "Deleted repository secret %s\n", args[1])
			return nil
		},
	}

	return repoSecretDeleteCmd
}

func (r repositoryRef) secretsAPIPath() string {
	return pathf("/api/repositories/%s/%s/secrets", r.owner, r.name)
}

func (r repositoryRef) secretAPIPath(name string) string {
	return pathf("/api/repositories/%s/%s/secrets/%s", r.owner, r.name, name)
}
