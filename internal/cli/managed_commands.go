package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"github.com/tinfoilsh/tinfoil-cli/internal/controlplane"
	"github.com/tinfoilsh/tinfoil-cli/internal/owner"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const managedKindAnnotation = "managed-kind"

func addManagedCommands(pollingOpts *pollingOptions, newClient authenticatedClientFactory, newScope scopeClientFactory, identityOpts *identityOptions, outputOpts *outputOptions, rootOpts *rootOptions, group *cobra.Command) {
	if group.Name() == "perimeter" {
		start := newManagedContainerCmd(pollingOpts, newClient, outputOpts, rootOpts, "perimeter", "start")
		start.Short = "Start a stopped or failed Perimeter"
		group.AddCommand(start, newMonitorStopCmd(newScope, outputOpts), newMonitorDeleteCmd(newScope), newMonitorAutoStopCmd(newScope, outputOpts))
	}
	group.PersistentFlags().StringVarP(&outputOpts.outputFormat, "output", "o", "table", "Output format: table or json")
	group.PersistentFlags().StringVar(&identityOpts.attestSSHIdentity, "identity", "", "Owner SSH identity file")
	update := newManagedContainerCmd(pollingOpts, newClient, outputOpts, rootOpts, group.Name(), "update")
	update.Long = "Review and apply a release update, switching traffic automatically. The shared update plan and downtime confirmation still apply, including with --no-wait."
	metrics := newManagedContainerCmd(pollingOpts, newClient, outputOpts, rootOpts, group.Name(), "metrics")
	group.AddCommand(update, metrics, newManagedCreateCmd(pollingOpts, newScope, identityOpts, outputOpts, &waitOptions{}, group.Name()))
}

func newManagedContainerCmd(pollingOpts *pollingOptions, newClient authenticatedClientFactory, outputOpts *outputOptions, rootOpts *rootOptions, kind, name string) *cobra.Command {
	cmd := &cobra.Command{
		Use: name + " [id|name]", Args: cobra.ExactArgs(1),
		Annotations: map[string]string{managedKindAnnotation: kind},
	}
	wait := &waitOptions{}
	switch name {
	case "start":
		opts := &containerDeployOptions{}
		cmd.Short = "Deploy a stopped or failed " + kind
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			return runContainerDeploy(pollingOpts, newClient, opts, outputOpts, wait, cmd, args)
		}
	case "update":
		opts := &containerUpdateOptions{}
		cmd.Short = "Update a running " + kind + " to a new tag or configuration"
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			return runContainerUpdate(pollingOpts, newClient, opts, outputOpts, rootOpts, wait, cmd, args)
		}
		cmd.Flags().StringVar(&opts.updateTag, "tag", "", "Release tag to update to")
		cmd.Flags().BoolVar(&opts.updateYes, "yes", false, "Approve the update plan without prompting")
	case "metrics":
		opts := &containerMetricsOptions{}
		cmd.Short = "Show " + kind + " resource metrics"
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			return runContainerMetrics(newClient, opts, cmd, args)
		}
		cmd.Flags().StringVar(&opts.metricsTime, "time", "24h", "Time window (e.g. 1h, 24h, 7d)")
	}
	if name != "metrics" {
		cmd.Flags().BoolVar(&wait.noWait, "no-wait", false, "Return once the request is accepted")
	}
	return cmd
}

func checkManagedKind(kind string, row containerView) error {
	if kind != "" && (row.Repo != managedRepo(kind) && (kind != "bunker" || !isSandboxRow(row)) || row.Debug) {
		return fmt.Errorf("%s is not a production %s", row.Name, kind)
	}
	return nil
}

// Controlplane stops and deletes a Monitor only together with the sandboxes
// that route through it, since they lose their network without it.
func refuseStandaloneMonitor(row containerView, verb string) error {
	if checkManagedKind("perimeter", row) != nil {
		return nil
	}
	return fmt.Errorf("%s is a Perimeter; %s it together with its bunkers with `tinfoil perimeter %s %s`", row.Name, verb, verb, row.Name)
}

// resolveOwnMonitor returns a Monitor the caller created and the sandboxes
// that route through it. Only a Monitor's creator can stop or delete it.
func resolveOwnMonitor(scope accountScope, client *cpClient, identifier string) (*containerView, []containerView, error) {
	monitor, err := managedRow(client, "perimeter", identifier)
	if err != nil {
		return nil, nil, err
	}
	if monitor.ClerkUserID != scope.UserID {
		return nil, nil, fmt.Errorf("Perimeter %s was created by another user; only its creator can stop or delete it", monitor.Name)
	}
	var rows []containerView
	if _, err := client.do("GET", "/api/containers", nil, nil, &rows); err != nil {
		return nil, nil, err
	}
	sandboxes := slices.DeleteFunc(rows, func(row containerView) bool {
		return !isSandboxRow(row) || row.ClerkUserID != monitor.ClerkUserID || !routesThrough(row, monitor.ID)
	})
	return monitor, sandboxes, nil
}

func routesThrough(row containerView, monitorID string) bool {
	return row.NetworkPolicy != nil && slices.ContainsFunc(row.NetworkPolicy.Egress, func(peer containerPeer) bool {
		return strings.EqualFold(peer.ContainerID, monitorID)
	})
}

func containerNames(rows []containerView) string {
	names := make([]string, len(rows))
	for i, row := range rows {
		names[i] = row.Name
	}
	return strings.Join(names, ", ")
}

func newMonitorAutoStopCmd(newScope scopeClientFactory, outputOpts *outputOptions) *cobra.Command {
	const on, off = "on", "off"
	return &cobra.Command{
		Use:   "auto-stop <id|name> [on|off]",
		Short: "Show or change whether an empty Perimeter stops automatically",
		Long:  "Auto-stop is on by default. Turn it off to keep a Perimeter running without bunkers. Compute charges continue while it runs. This setting persists across restarts.",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 2 && args[1] != on && args[1] != off {
				return errors.New("choose on or off for auto-stop")
			}
			scope, client, err := newScope(commandStreams(cmd))
			if err != nil {
				return err
			}
			monitor, err := managedRow(client, "perimeter", args[0])
			if err != nil {
				return err
			}
			setting := monitor.AutoStop
			if setting == nil || setting.Enabled == nil || setting.AfterHours <= 0 {
				return errors.New("auto-stop is unavailable for this Perimeter")
			}
			if len(args) == 2 {
				if monitor.ClerkUserID != scope.UserID {
					return errors.New("only the Perimeter creator can change auto-stop")
				}
				enabled := args[1] == on
				var saved controlplane.PerimeterAutoStop
				if _, err := client.do("PUT", pathf("/api/monitors/%s/auto-stop", monitor.ID), nil, map[string]bool{"enabled": enabled}, &saved); err != nil {
					return err
				}
				if saved.Enabled == nil || *saved.Enabled != enabled || saved.AfterHours <= 0 {
					return errors.New("could not confirm the auto-stop setting; check Perimeter status")
				}
				setting = &saved
			}
			if outputOpts.outputFormat == "json" {
				return printJSON(commandStreams(cmd), setting)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s auto-stop: %s\n", monitor.Name, autoStopLabel(setting))
			return nil
		},
	}
}

func autoStopLabel(setting *controlplane.PerimeterAutoStop) string {
	if !*setting.Enabled {
		return "off (compute charges continue while running)"
	}
	if setting.StopsAt != "" {
		return "on (scheduled for " + setting.StopsAt + ")"
	}
	return fmt.Sprintf("on (after %d hours without bunkers)", setting.AfterHours)
}

func newMonitorStopCmd(newScope scopeClientFactory, outputOpts *outputOptions) *cobra.Command {
	return &cobra.Command{
		Use: "stop [id|name]", Short: "Stop a Perimeter together with its bunkers", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scope, client, err := newScope(commandStreams(cmd))
			if err != nil {
				return err
			}
			monitor, sandboxes, err := resolveOwnMonitor(scope, client, args[0])
			if err != nil {
				return err
			}
			if len(sandboxes) == 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "Stopping Perimeter %s.\n", monitor.Name)
			} else {
				fmt.Fprintf(cmd.ErrOrStderr(), "Stopping Perimeter %s and its bunkers %s. Their workspaces are kept and still billed for storage.\n", monitor.Name, containerNames(sandboxes))
			}
			if _, err := client.do("POST", pathf("/api/monitors/%s/stop", monitor.ID), nil, nil, nil); err != nil {
				return err
			}
			stopped, err := resolveContainerDetail(client, monitor.ID)
			if err != nil {
				return err
			}
			restart := fmt.Sprintf("Run \"tinfoil perimeter start %s\" to bring it back", monitor.Name)
			if len(sandboxes) > 0 {
				restart += ", then \"tinfoil bunker start NAME\" for each bunker"
			}
			fmt.Fprintln(cmd.ErrOrStderr(), restart+".")
			return renderContainer(commandStreams(cmd), outputOpts, *stopped)
		},
	}
}

func newMonitorDeleteCmd(newScope scopeClientFactory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use: "delete [id|name]", Aliases: []string{"rm", "remove"}, Short: "Delete a Perimeter together with its bunkers and their workspaces", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scope, client, err := newScope(commandStreams(cmd))
			if err != nil {
				return err
			}
			monitor, sandboxes, err := resolveOwnMonitor(scope, client, args[0])
			if err != nil {
				return err
			}
			deleted := "Perimeter " + monitor.Name
			if len(sandboxes) > 0 {
				deleted += " and its bunkers " + containerNames(sandboxes)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Deleting %s.\n", deleted)
			if len(sandboxes) == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "This permanently deletes the Perimeter and all of its data.")
			} else {
				fmt.Fprintln(cmd.ErrOrStderr(), "This permanently deletes them, with the bunkers' workspaces and all of their data.")
			}
			if err := confirmYes(commandStreams(cmd), yes, cmd.CommandPath()); err != nil {
				return err
			}
			if _, err := client.do("DELETE", pathf("/api/monitors/%s", monitor.ID), nil, nil, nil); err != nil {
				return err
			}
			var forgetErr error
			for _, sandbox := range sandboxes {
				forgetErr = errors.Join(forgetErr, forgetSandbox(commandStreams(cmd), newScope, sandbox.Name, sandbox.ID))
			}
			if forgetErr != nil {
				return fmt.Errorf("deleted %s, but %w", deleted, forgetErr)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Deleted %s. Saved encryption credentials are kept.\n", deleted)
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "Skip interactive confirmation")
	return cmd
}

func newManagedCreateCmd(pollingOpts *pollingOptions, newScope scopeClientFactory, identityOpts *identityOptions, outputOpts *outputOptions, waitOpts *waitOptions, kind string) *cobra.Command {
	var tag, publicKey, monitor, workspace, host string
	var workspaceSize, cpus, memoryGB, gpus int
	var noPerimeter bool
	cmd := &cobra.Command{
		Use: "create NAME", Short: "Create a confidential " + kind + " and follow its deployment", Args: cobra.ExactArgs(1),
		Long: `Needs "tinfoil login --sync" unless --owner-public-key or --identity is set;
with those, storage keys are created on first open and kept only on that machine.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(tag) == "" {
				return errors.New("choose --tag from `tinfoil repo build info " + managedRepo(kind) + "`")
			}
			sizeChosen := cmd.Flags().Changed("workspace-size")
			if sizeChosen && workspace != "" {
				return errors.New("--workspace-size cannot be combined with --workspace; a reused workspace keeps its size")
			}
			scope, client, err := newScope(commandStreams(cmd))
			if err != nil {
				return err
			}
			variables := map[string]string{}
			body := map[string]any{"name": strings.TrimSpace(args[0]), "repo": managedRepo(kind), "tag": strings.TrimSpace(tag), "variables": variables}
			userKeys := publicKey != "" || identityOpts.attestSSHIdentity != ""
			if kind == "bunker" {
				if noPerimeter {
					variables["NO_MONITOR"] = "1"
				} else {
					selected, err := selectCreationMonitor(client, monitor, scope.UserID)
					if err != nil {
						return err
					}
					if selected.OwnerKeyMode == "umk" && !userKeys {
						return fmt.Errorf("Perimeter %s uses your own keys, so its bunkers must too; pass --owner-public-key FILE", selected.Name)
					}
					body["network_policy"] = sandboxNetworkPolicy(selected.ID)
					fmt.Fprintf(cmd.ErrOrStderr(), "Perimeter: %s (%s). Service access requires it to be running and unlocked.\n", selected.Name, statusLabel(selected.Status))
				}
				variables[sandboxInstanceEnv] = uuid.NewString()
				if workspace != "" {
					volume, err := lookupSandboxWorkspace(client, workspace)
					if err != nil {
						return err
					}
					if volume.ContainerID != "" {
						return fmt.Errorf("volume %s is already attached to %s; stop and detach it before reuse", workspace, volumeContainerLabel(*volume))
					}
					body["volumes"] = map[string]string{sandboxWorkspaceSlot: volume.ID}
				}
				if sizeChosen {
					body["workspace_size_gb"] = workspaceSize
				}
				if host != "" {
					body["host_name"] = host
				}
				if cmd.Flags().Changed("cpus") {
					body["cpus"] = cpus
				}
				if cmd.Flags().Changed("memory") {
					body["memory_mb"] = memoryGB * mbPerGB
				}
				if cmd.Flags().Changed("gpus") {
					body["gpus"] = gpus
				}
			} else {
				body["object_storage"] = map[string]any{}
			}
			mode, owner, err := prepareResourceKeys(commandStreams(cmd), identityOpts, cmd.Context(), client, scope, kind, userKeys, publicKey)
			if err != nil {
				return err
			}
			body["owner_key_mode"] = mode
			variables[map[string]string{"perimeter": monitorOwnerEnv, "bunker": sandboxOwnerEnv}[kind]] = owner
			fmt.Fprintln(cmd.ErrOrStderr(), "Creating and publishing configuration. Storage remains billable until deleted.")
			var created containerView
			if _, err := client.do("POST", "/api/containers", nil, body, &created); err != nil {
				return fmt.Errorf("%w; inspect `tinfoil %s status` before retrying creation", err, kind)
			}
			// Provisioning and storage attachment belong to Controlplane. Follow
			// the returned deployment exactly like an ordinary container.
			return createFollowupError(created, "", followAndRender(pollingOpts, commandStreams(cmd), outputOpts, waitOpts, client, created, nil))
		},
	}
	cmd.Flags().StringVar(&tag, "tag", "", "Published release tag [required]")
	cmd.Flags().StringVar(&publicKey, "owner-public-key", "", "Use your own SSH public key file instead of synced keys")
	cmd.Flags().BoolVar(&waitOpts.noWait, "no-wait", false, "Return after creation without following boot progress")
	if kind == "bunker" {
		cmd.Flags().StringVar(&monitor, "perimeter", "", "Perimeter name or ID (required when more than one exists)")
		cmd.Flags().BoolVar(&noPerimeter, "no-perimeter", false, "Create without a Perimeter; its traffic is not tunneled and Perimeter services are unavailable")
		cmd.MarkFlagsMutuallyExclusive("perimeter", "no-perimeter")
		cmd.Flags().StringVar(&workspace, "workspace", "", "Reuse an unattached workspace volume by name or ID")
		cmd.Flags().StringVar(&host, "host", "", "Run on this host, such as the one holding a volume to attach later")
		cmd.Flags().IntVar(&workspaceSize, "workspace-size", 0, fmt.Sprintf("New workspace volume size in GB (default %d)", defaultWorkspaceSizeGB))
		cmd.Flags().IntVar(&cpus, "cpus", 0, "vCPUs, from the sizes Tinfoil allows your organization (default: the release's)")
		cmd.Flags().IntVar(&memoryGB, "memory", 0, "Memory in GB, from the sizes Tinfoil allows your organization (default: the release's)")
		cmd.Flags().IntVar(&gpus, "gpus", 0, "GPUs, from the counts Tinfoil allows your organization (default: the release's)")
	}
	return cmd
}

// Pairing a sandbox needs the Monitor creator's local credentials, so
// Controlplane only attaches sandboxes to Monitors with the same creator.
func selectCreationMonitor(client *cpClient, identifier, userID string) (*containerView, error) {
	if identifier == "" {
		var rows []containerView
		if _, err := client.do("GET", "/api/containers", nil, nil, &rows); err != nil {
			return nil, err
		}
		rows = slices.DeleteFunc(rows, func(row containerView) bool {
			return checkManagedKind("perimeter", row) != nil || row.ClerkUserID != userID
		})
		switch len(rows) {
		case 0:
			return nil, errors.New("you have no Perimeters in this account; create one with `tinfoil perimeter create NAME`, since bunkers cannot use Perimeters created by other users")
		case 1:
			identifier = rows[0].ID
		default:
			return nil, fmt.Errorf("choose one of your Perimeters with --perimeter: %s", containerNames(rows))
		}
	}
	row, err := managedRow(client, "perimeter", identifier)
	if err == nil && !looksLikeUUID(row.ID) {
		err = errors.New("invalid Perimeter UUID")
	}
	if err == nil && row.ClerkUserID != userID {
		err = fmt.Errorf("Perimeter %s was created by another user, and bunkers can only use Perimeters you created; choose one of yours or create one with `tinfoil perimeter create NAME`", row.Name)
	}
	return row, err
}

func prepareResourceKeys(streams commandIO, identityOpts *identityOptions, ctx context.Context, client *cpClient, scope accountScope, kind string, userKeys bool, publicKey string) (string, string, error) {
	if !userKeys {
		service, err := ownerService(streams, identityOpts, client)
		if err != nil {
			return "", "", fmt.Errorf("%w, or create it with your own key using `tinfoil %s create --owner-public-key FILE`", err, kind)
		}
		public, err := service.PrepareResourceKeys(ctx, client.transport(), owner.Scope(scope), map[string]string{"perimeter": "monitor", "bunker": "sandbox"}[kind])
		if err != nil {
			return "", "", humanControlplaneError(err)
		}
		return "tmk", public, nil
	}
	key, err := creationOwnerKey(publicKey, identityOpts.attestSSHIdentity)
	if err != nil {
		return "", "", err
	}
	fmt.Fprintf(streams.err, "Owner key: %s %s\n", key.Type(), ssh.FingerprintSHA256(key))
	return "umk", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), nil
}

func creationOwnerKey(publicFile, identity string) (ssh.PublicKey, error) {
	if publicFile == "" && identity != "" {
		publicFile = strings.TrimSuffix(identity, ".pub") + ".pub"
	}
	if publicFile == "" {
		return defaultOwnerKey()
	}
	if strings.HasPrefix(publicFile, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		publicFile = filepath.Join(home, publicFile[2:])
	}
	raw, err := os.ReadFile(publicFile)
	if err != nil {
		return nil, fmt.Errorf("read owner public key: %w; select a public key with --owner-public-key FILE", err)
	}

	key, _, options, rest, err := ssh.ParseAuthorizedKey(raw)
	if err != nil || len(options) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("owner must be one SSH public key without authorized_keys options")
	}
	return key, nil
}

// defaultOwnerKey is the first key OpenSSH would offer: its agent's, then its key files'.
func defaultOwnerKey() (ssh.PublicKey, error) {
	agentSocket, keyFiles := sshIdentities()
	if conn, err := net.Dial("unix", agentSocket); err == nil {
		keys, _ := agent.NewClient(conn).List()
		conn.Close()
		for _, key := range keys {
			if public, err := ssh.ParsePublicKey(key.Blob); err == nil {
				if _, certificate := public.(*ssh.Certificate); !certificate {
					return public, nil
				}
			}
		}
	}
	for _, file := range keyFiles {
		if key, err := creationOwnerKey(file+".pub", ""); err == nil {
			return key, nil
		}
	}
	return nil, errors.New("found no SSH public key; select one with --owner-public-key FILE")
}

func managedRepo(kind string) string {
	return map[string]string{"perimeter": monitorRepo, "bunker": defaultSandboxRepo}[kind]
}

func managedRow(client *cpClient, kind, identifier string) (*containerView, error) {
	row, err := resolveContainerDetail(client, identifier)
	if err != nil {
		return nil, err
	}
	if err := checkManagedKind(kind, *row); err != nil {
		return nil, err
	}
	return row, nil
}

func newManagedStatusCmd(pollingOpts *pollingOptions, newClient authenticatedClientFactory, outputOpts *outputOptions, kind string) *cobra.Command {
	var watch bool
	cmd := &cobra.Command{
		Use: "status [id|name]", Aliases: []string{"get", "list", "ls"}, Short: "Show status, boot details and connection instructions", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient(commandStreams(cmd))
			if len(args) == 0 && errors.Is(err, errNotLoggedIn) {
				fmt.Fprintf(cmd.OutOrStdout(), "No %ss are stored on this machine. Run `tinfoil login` to list your account's %ss.\n", kind, kind)
				return nil
			}
			if err != nil {
				return err
			}
			if len(args) == 0 {
				if watch {
					return fmt.Errorf("choose a %s name or ID to watch", kind)
				}
				return listContainers(commandStreams(cmd), outputOpts, client, kind)
			}
			row, err := managedRow(client, kind, args[0])
			if err != nil {
				return err
			}
			if !watch {
				// JSON output carries no volume details, so it skips the volume list.
				var attached map[string]volumeView
				if outputOpts.outputFormat != "json" {
					if attached, err = loadContainerVolumes(client, *row); err != nil {
						return err
					}
				}
				return renderContainerDetail(commandStreams(cmd), outputOpts, *row, attached)
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			var previous *containerView
			_, err = pollContainer(pollingOpts, ctx, client, row.ID, *row, 0, func(current containerView) (bool, error) {
				if err := checkManagedKind(kind, current); err != nil {
					return false, err
				}
				if previous != nil && reflect.DeepEqual(*previous, current) {
					return false, nil
				}
				previous = &current
				return false, renderContainer(commandStreams(cmd), outputOpts, current)
			})
			if ctx.Err() == context.Canceled {
				return nil
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&watch, "watch", false, "Watch this VM's status and boot details until Ctrl-C")
	return cmd
}

func printBootStages(out io.Writer, stages []bootStage) {
	for _, stage := range stages {
		if len(stage.Stages) > 0 {
			printBootStages(out, stage.Stages)
			continue
		}
		fmt.Fprintf(out, "Boot:         %s: %s", stage.Name, stage.Status)
		if stage.Detail != "" {
			fmt.Fprintf(out, " — %s", stage.Detail)
		}
		fmt.Fprintln(out)
	}
}
