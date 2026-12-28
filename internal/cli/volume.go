package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/tinfoilsh/tinfoil-cli/internal/controlplane"
)

type volumeView struct {
	ID            string `json:"id"`
	OrgID         string `json:"clerk_org_id"`
	HostID        string `json:"host_id"`
	HostName      string `json:"host_name"`
	Name          string `json:"name"`
	Image         string `json:"image"`
	SizeBytes     int64  `json:"size_bytes"`
	ContainerID   string `json:"container_id,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
	Slot          string `json:"slot,omitempty"`
	CreatedAt     string `json:"created_at"`
	Sandbox       bool   `json:"sandbox"`
}

type volumeList struct {
	Volumes        []volumeView `json:"volumes"`
	AllocatedBytes int64        `json:"allocated_storage_bytes"`
	MaxBytes       int64        `json:"max_storage_bytes"`
	AvailableBytes int64        `json:"available_storage_bytes"`
}

type volumeSlot = controlplane.VolumeSlot

// volumeRequest is one --volume value: the volume and, optionally, the
// declared slot it fills.
type volumeRequest struct {
	identifier string
	slot       string
}

func newVolumeCommand(newClient authenticatedClientFactory, volumeStore storageStoreFactory, outputOpts *outputOptions) *cobra.Command {
	volumeCmd := &cobra.Command{
		Use:     "volume",
		Aliases: []string{"volumes"},
		Short:   "Manage persistent volumes for containers and bunkers",
	}
	volumeCmd.AddCommand(newVolumeAutoUnlockCommand(newClient, outputOpts, volumeStore))
	volumeCmd.PersistentFlags().StringVarP(&outputOpts.outputFormat, "output", "o", "table", "Output format: table or json")
	volumeCmd.AddCommand(newVolumeListCommand(newClient, outputOpts), newVolumeGetCommand(newClient, outputOpts), newVolumeCreateCommand(newClient, volumeStore, outputOpts, &volumeCreateOptions{}), newVolumeRenameCommand(newClient, &volumeRenameOptions{}), newVolumeAttachCommand(newClient, &volumeAttachOptions{}), newVolumeDetachCommand(newClient), newVolumeDeleteCommand(newClient, &volumeDeleteOptions{}))
	return volumeCmd
}

func newVolumeListCommand(newClient authenticatedClientFactory, outputOpts *outputOptions) *cobra.Command {
	volumeListCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List volumes in the current organization",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			var raw json.RawMessage
			if _, err := client.do("GET", "/api/volumes", nil, nil, &raw); err != nil {
				return err
			}
			if outputOpts.outputFormat == "json" {
				commandStreams(cmd).out.Write(prettyJSON(raw))
				fmt.Fprintln(commandStreams(cmd).out)
				return nil
			}
			var list volumeList
			if err := json.Unmarshal(raw, &list); err != nil {
				return fmt.Errorf("decoding volumes: %w", err)
			}
			return renderVolumes(commandStreams(cmd), list)
		},
	}

	return volumeListCmd
}

func newVolumeGetCommand(newClient authenticatedClientFactory, outputOpts *outputOptions) *cobra.Command {
	volumeGetCmd := &cobra.Command{
		Use:   "get [id|name]",
		Short: "Show a single volume",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			v, err := lookupVolume(client, args[0])
			if err != nil {
				return err
			}
			return renderVolume(commandStreams(cmd), outputOpts, *v)
		},
	}

	return volumeGetCmd
}

func newVolumeCreateCommand(newClient authenticatedClientFactory, volumeStore storageStoreFactory, outputOpts *outputOptions, volumeCreateOpts *volumeCreateOptions) *cobra.Command {
	volumeCreateCmd := &cobra.Command{
		Use:   "create [name]",
		Short: "Create an empty volume on a host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			autoUnlock, _ := cmd.Flags().GetBool("auto-unlock")
			if autoUnlock && volumeCreateOpts.volumeCreateSandbox {
				return errors.New("--auto-unlock does not apply to bunker volumes, which are unlocked with their owner's credentials")
			}
			if autoUnlock {
				return runAutoUnlockVolumeCreate(newClient, outputOpts, volumeCreateOpts, cmd, args[0], volumeStore)
			}
			for _, flag := range []string{"project", "mount", "tag", "domain", "config-file", "config-out", "policy-file", "policy-out"} {
				if cmd.Flags().Changed(flag) {
					return fmt.Errorf("--%s requires --auto-unlock", flag)
				}
			}
			size, err := parseSize(volumeCreateOpts.volumeCreateSize)
			if err != nil {
				return fmt.Errorf("--size: %w", err)
			}
			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			body := map[string]any{"name": args[0], "size_bytes": size}
			var host *hostInfo
			// Controlplane places a sandbox volume on a sandbox host unless one
			// is chosen.
			if !volumeCreateOpts.volumeCreateSandbox || volumeCreateOpts.volumeCreateHost != "" {
				hosts, err := listHosts(client)
				if err != nil {
					return err
				}
				host, err = pickVolumeHost(hosts, volumeCreateOpts.volumeCreateHost)
				if err != nil {
					return err
				}
				if volumeCreateOpts.volumeCreateHost == "" {
					fmt.Fprintf(commandStreams(cmd).err, "Using host %s (the only host available).\n", host.Name)
				}
				body["host_id"] = host.ID
			}
			if volumeCreateOpts.volumeCreateSandbox {
				body["sandbox"] = true
			}
			var created volumeView
			if _, err := client.do("POST", "/api/volumes", nil, body, &created); err != nil {
				return err
			}
			if host != nil {
				created.HostName = host.Name
			}
			return renderVolume(commandStreams(cmd), outputOpts, created)
		},
	}
	volumeCreateCmd.Flags().Bool("auto-unlock", false, "Prepare private AWS-backed automatic unlock for this new disk")
	addStorageArtifactFlags(volumeCreateCmd, false)
	volumeCreateCmd.Flags().StringVar(&volumeCreateOpts.volumeCreateSize, "size", "", "Volume size, e.g. 16GB or 2TB [required]")
	volumeCreateCmd.Flags().StringVar(&volumeCreateOpts.volumeCreateHost, "host", "", "Host to store the volume on (see 'tinfoil container hosts')")
	volumeCreateCmd.Flags().BoolVar(&volumeCreateOpts.volumeCreateSandbox, "bunker", false, "Create a bunker workspace volume; personal accounts only have bunker volumes")
	_ = volumeCreateCmd.MarkFlagRequired("size")
	return volumeCreateCmd
}

func newVolumeRenameCommand(newClient authenticatedClientFactory, volumeRenameOpts *volumeRenameOptions) *cobra.Command {
	volumeRenameCmd := &cobra.Command{
		Use:   "rename [id|name]",
		Short: "Rename a volume",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			v, err := lookupVolume(client, args[0])
			if err != nil {
				return err
			}
			body := map[string]any{"name": volumeRenameOpts.volumeRenameName}
			if _, err := client.do("PATCH", pathf("/api/volumes/%s", v.ID), nil, body, nil); err != nil {
				return err
			}
			fmt.Fprintf(commandStreams(cmd).out, "Renamed volume %s to %s\n", v.Name, volumeRenameOpts.volumeRenameName)
			return nil
		},
	}
	volumeRenameCmd.Flags().StringVar(&volumeRenameOpts.volumeRenameName, "name", "", "New volume name [required]")
	_ = volumeRenameCmd.MarkFlagRequired("name")
	return volumeRenameCmd
}

func newVolumeAttachCommand(newClient authenticatedClientFactory, volumeAttachOpts *volumeAttachOptions) *cobra.Command {
	volumeAttachCmd := &cobra.Command{
		Use:   "attach [volume] [container]",
		Short: "Attach a volume to a stopped container's declared mount",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			c, err := resolveContainerDetail(client, args[1])
			if err != nil {
				return err
			}
			list, err := listVolumes(client)
			if err != nil {
				return err
			}
			slot, err := declaredSlot(c, volumeAttachOpts.volumeAttachAs, "--as")
			if err != nil {
				return err
			}
			sandbox := c.Repo == defaultSandboxRepo
			v, err := resolveVolumeOfKind(list.Volumes, args[0], sandbox)
			// A bunker's other mounts, such as an older volume to copy from, take any volume.
			if err != nil && sandbox && slot != sandboxWorkspaceSlot {
				v, err = resolveVolume(list.Volumes, args[0])
			}
			if err != nil {
				return err
			}
			if err := attachVolume(client, c.ID, slot, v.ID); err != nil {
				return err
			}
			fmt.Fprintf(commandStreams(cmd).out, "Attached %s to %s as %q\n", v.Name, c.Name, slot)
			printVolumeUnlockGuidance(commandStreams(cmd).out, c.VolumeSlots)
			return nil
		},
	}
	volumeAttachCmd.Flags().StringVar(&volumeAttachOpts.volumeAttachAs, "as", "", "Mount name declared in tinfoil-config.yml (defaults to the only declared mount)")
	return volumeAttachCmd
}

func newVolumeDetachCommand(newClient authenticatedClientFactory) *cobra.Command {
	volumeDetachCmd := &cobra.Command{
		Use:   "detach [volume]",
		Short: "Detach a volume from its stopped container",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			v, err := lookupVolume(client, args[0])
			if err != nil {
				return err
			}
			if v.ContainerID == "" || v.Slot == "" {
				return fmt.Errorf("volume %s is not attached", v.Name)
			}
			if _, err := client.do("DELETE", pathf("/api/containers/%s/volumes/%s", v.ContainerID, v.Slot), nil, nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(commandStreams(cmd).out, "Detached %s from %s\n", v.Name, volumeContainerLabel(*v))
			return nil
		},
	}

	return volumeDetachCmd
}

func newVolumeDeleteCommand(newClient authenticatedClientFactory, volumeDeleteOpts *volumeDeleteOptions) *cobra.Command {
	volumeDeleteCmd := &cobra.Command{
		Use:     "delete [id|name]",
		Aliases: []string{"rm", "remove"},
		Short:   "Delete a detached volume and all of its data",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient(commandStreams(cmd))
			if err != nil {
				return err
			}
			v, err := lookupVolume(client, args[0])
			if err != nil {
				return err
			}
			if v.ContainerID != "" {
				return fmt.Errorf("volume %s is attached to %s; detach it first: tinfoil volume detach %s", v.Name, volumeContainerLabel(*v), v.ID)
			}
			fmt.Fprintf(commandStreams(cmd).err, "Deleting volume %s (%s on %s).\n", v.Name, formatSize(v.SizeBytes), v.HostName)
			fmt.Fprintln(commandStreams(cmd).err, "This permanently destroys the volume and its data.")
			if err := confirmYes(commandStreams(cmd), volumeDeleteOpts.volumeYes, "deleting a volume"); err != nil {
				return err
			}
			if _, err := client.do("DELETE", pathf("/api/volumes/%s", v.ID), nil, nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(commandStreams(cmd).out, "Deleted volume %s\n", v.Name)
			return nil
		},
	}
	volumeDeleteCmd.Flags().BoolVar(&volumeDeleteOpts.volumeYes, "yes", false, "Skip interactive confirmation")
	return volumeDeleteCmd
}

func listVolumes(client *cpClient) (volumeList, error) {
	var list volumeList
	if _, err := client.do("GET", "/api/volumes", nil, nil, &list); err != nil {
		return volumeList{}, err
	}
	return list, nil
}

func listHosts(client *cpClient) ([]hostInfo, error) {
	var hosts []hostInfo
	if _, err := client.do("GET", "/api/containers/hosts", nil, nil, &hosts); err != nil {
		return nil, err
	}
	return hosts, nil
}

func attachVolume(client *cpClient, containerID, slot, volumeID string) error {
	body := map[string]any{"volume_id": volumeID}
	_, err := client.do("PUT", pathf("/api/containers/%s/volumes/%s", containerID, slot), nil, body, nil)
	return err
}

// lookupVolume resolves an ID or name against the org's volume list; there is
// no single-volume endpoint.
func lookupVolume(client *cpClient, identifier string) (*volumeView, error) {
	list, err := listVolumes(client)
	if err != nil {
		return nil, err
	}
	return resolveVolume(list.Volumes, identifier)
}

// lookupSandboxWorkspace resolves only sandbox volumes, since sandboxes cannot
// use container volumes.
func lookupSandboxWorkspace(client *cpClient, identifier string) (*volumeView, error) {
	list, err := listVolumes(client)
	if err != nil {
		return nil, err
	}
	return resolveVolumeOfKind(list.Volumes, identifier, true)
}

// resolveVolumeOfKind resolves among sandbox or container volumes only. Each
// kind attaches only to its own workloads, so a name shared across kinds is
// not ambiguous.
func resolveVolumeOfKind(volumes []volumeView, identifier string, sandbox bool) (*volumeView, error) {
	ofKind := slices.DeleteFunc(slices.Clone(volumes), func(v volumeView) bool { return v.Sandbox != sandbox })
	volume, err := resolveVolume(ofKind, identifier)
	if err == nil {
		return volume, nil
	}
	other, otherErr := resolveVolume(volumes, identifier)
	switch {
	case otherErr != nil:
		return nil, err
	case sandbox:
		return nil, fmt.Errorf("volume %s is a container volume; bunkers can only use bunker volumes (see `tinfoil volume list`)", other.Name)
	default:
		return nil, fmt.Errorf("volume %s is a bunker volume; containers can only use container volumes (see `tinfoil volume list`)", other.Name)
	}
}

// resolveVolume accepts a volume ID or name. Names are not unique within an
// organization, so a shared name is an error that points at the IDs.
func resolveVolume(volumes []volumeView, identifier string) (*volumeView, error) {
	id := strings.TrimSpace(identifier)
	if id == "" {
		return nil, fmt.Errorf("volume identifier is empty")
	}
	if looksLikeUUID(id) {
		for i := range volumes {
			if strings.EqualFold(volumes[i].ID, id) {
				return &volumes[i], nil
			}
		}
	}
	matches := make([]*volumeView, 0, 1)
	for i := range volumes {
		if volumes[i].Name == id {
			matches = append(matches, &volumes[i])
		}
	}
	switch len(matches) {
	case 0:
		if looksLikeUUID(id) {
			return nil, fmt.Errorf("no volume with ID %s (see `tinfoil volume list`)", id)
		}
		return nil, fmt.Errorf("no volume named %q (use the volume ID or `tinfoil volume list`)", id)
	case 1:
		return matches[0], nil
	default:
		lines := make([]string, len(matches))
		for i, v := range matches {
			lines[i] = fmt.Sprintf("  %s  %s on %s", v.ID, formatSize(v.SizeBytes), v.HostName)
		}
		return nil, fmt.Errorf("multiple volumes named %q; use the volume ID:\n%s", id, strings.Join(lines, "\n"))
	}
}

// pickVolumeHost returns the named host, or the only host when no name was
// given.
func pickVolumeHost(hosts []hostInfo, name string) (*hostInfo, error) {
	if name == "" {
		switch len(hosts) {
		case 0:
			return nil, fmt.Errorf("no container hosts are available to this organization")
		case 1:
			return &hosts[0], nil
		}
		names := make([]string, len(hosts))
		for i, h := range hosts {
			names[i] = h.Name
		}
		return nil, fmt.Errorf("--host is required; available hosts: %s", strings.Join(names, ", "))
	}
	for i := range hosts {
		if hosts[i].Name == name {
			return &hosts[i], nil
		}
	}
	return nil, fmt.Errorf("no host named %q (see `tinfoil container hosts`)", name)
}

// parseVolumeRequests reads --volume values of the form
// <id|name>[:<declared name>]. Declared names never contain ':', so the
// split is on the last one.
func parseVolumeRequests(values []string) ([]volumeRequest, error) {
	requests := make([]volumeRequest, 0, len(values))
	for _, raw := range values {
		r := volumeRequest{identifier: strings.TrimSpace(raw)}
		if i := strings.LastIndex(raw, ":"); i >= 0 {
			r.identifier, r.slot = strings.TrimSpace(raw[:i]), strings.TrimSpace(raw[i+1:])
		}
		if r.identifier == "" {
			return nil, fmt.Errorf("invalid --volume %q: expected <id|name>[:<mount name>]", raw)
		}
		if len(values) > 1 && r.slot == "" {
			return nil, fmt.Errorf("--volume %q: use <id|name>:<mount name> when attaching several volumes", raw)
		}
		requests = append(requests, r)
	}
	return requests, nil
}

// resolveVolumeRequests resolves each request to an unattached volume.
func resolveVolumeRequests(all []volumeView, requests []volumeRequest, replacement *containerView) ([]volumeView, error) {
	volumes := make([]volumeView, len(requests))
	seen := map[string]bool{}
	for i, r := range requests {
		v, err := resolveVolumeOfKind(all, r.identifier, false)
		if err != nil {
			return nil, err
		}
		if v.ContainerID != "" {
			if replacement == nil || !strings.EqualFold(v.ContainerID, replacement.ID) {
				return nil, fmt.Errorf("volume %s is already attached to %s; only disks attached to the explicit --replace target may be reused", v.Name, volumeContainerLabel(*v))
			}
			if v.HostName != replacement.HostName || v.HostID != replacement.HostID {
				return nil, fmt.Errorf("volume %s does not match replacement target %s's host", v.Name, replacement.ID)
			}
		}
		if seen[v.ID] {
			return nil, fmt.Errorf("volume %s was selected more than once; each mount needs its own disk", v.Name)
		}
		seen[v.ID] = true
		volumes[i] = *v
	}
	return volumes, nil
}

// volumesHost is the host a --volume set implies: every volume must be on it
// and it must agree with --host when that was given.
func volumesHost(volumes []volumeView, flagHost string) (string, error) {
	host := volumes[0].HostName
	for _, v := range volumes[1:] {
		if v.HostName != host || v.HostID != volumes[0].HostID {
			return "", fmt.Errorf("volumes %s (%s) and %s (%s) are on different hosts", volumes[0].Name, host, v.Name, v.HostName)
		}
	}
	if flagHost != "" && flagHost != host {
		return "", fmt.Errorf("--host %s does not match volume %s on host %s", flagHost, volumes[0].Name, host)
	}
	return host, nil
}

// declaredSlot picks the declared volume that want names, or the only one
// when want is empty. how tells the user which flag form selects a slot.
func declaredSlot(c *containerView, want, how string) (string, error) {
	names := make([]string, len(c.VolumeSlots))
	for i, s := range c.VolumeSlots {
		names[i] = s.Name
	}
	if len(names) == 0 {
		return "", fmt.Errorf("container %s declares no mounts in tinfoil-config.yml", c.Name)
	}
	if want == "" {
		if len(names) == 1 {
			return names[0], nil
		}
		return "", fmt.Errorf("container %s declares several mounts (%s); pick one with %s", c.Name, strings.Join(names, ", "), how)
	}
	for _, n := range names {
		if n == want {
			return n, nil
		}
	}
	return "", fmt.Errorf("container %s does not declare mount %q (declared: %s)", c.Name, want, strings.Join(names, ", "))
}

func volumeAssignments(c *containerView, requests []volumeRequest) ([]string, error) {
	mounts := make([]string, len(requests))
	seen := map[string]bool{}
	for i, r := range requests {
		mount, err := declaredSlot(c, r.slot, "<volume>:<mount name>")
		if err != nil {
			return nil, err
		}
		if seen[mount] {
			return nil, fmt.Errorf("mount %q was given twice", mount)
		}
		seen[mount] = true
		mounts[i] = mount
	}
	return mounts, nil
}

// attachVolumes assigns each requested volume to its declared slot on c. It
// stops at the first failure, and the error carries the commands that finish
// the job by hand.
func attachVolumes(client *cpClient, c *containerView, requests []volumeRequest, volumes []volumeView) error {
	slots, err := volumeAssignments(c, requests)
	if err != nil {
		return err
	}
	for i := range requests {
		if err := attachVolume(client, c.ID, slots[i], volumes[i].ID); err != nil {
			return attachRecovery(c, requests[i:], volumes[i].Name, err)
		}
	}
	return nil
}

func attachRecovery(c *containerView, remaining []volumeRequest, volume string, cause error) error {
	var b strings.Builder
	fmt.Fprintf(&b, "could not attach %s: %s. Successful attachments were kept; check container %s's state before retrying:", volume, errMessage(cause), c.ID)
	for _, r := range remaining {
		as := ""
		if r.slot != "" {
			as = " --as " + shellQuote(r.slot)
		} else if len(c.VolumeSlots) > 1 {
			as = " --as <mount name>"
		}
		fmt.Fprintf(&b, "\n  tinfoil volume attach%s -- %s %s", as, shellQuote(r.identifier), shellQuote(c.ID))
	}
	fmt.Fprintf(&b, "\n  %s", deployRecoveryCommand(c))
	return errors.New(b.String())
}

func deployRecoveryCommand(c *containerView) string {
	command := "tinfoil container deploy " + c.ID
	if c.MarkLatestRelease != nil {
		command += fmt.Sprintf(" --mark-latest=%t", *c.MarkLatestRelease)
	}
	return command
}

// withAttachHint appends the attach command when the controlplane refused a
// deploy because a required volume is unattached.
func withAttachHint(err error, c *containerView) error {
	msg := errMessage(err)
	const prefix = "select a volume for required mount "
	if !strings.Contains(msg, prefix) {
		return err
	}
	as := ""
	if len(c.VolumeSlots) > 1 {
		if _, rest, ok := strings.Cut(msg, prefix+`"`); ok {
			if slot, _, ok := strings.Cut(rest, `"`); ok {
				as = " --as " + shellQuote(slot)
			}
		}
	}
	return fmt.Errorf("%w\nAttach one first: tinfoil volume attach <volume> %s%s", err, c.ID, as)
}

// loadContainerVolumes returns the volumes attached to c by declared slot,
// or nil when the config declares none.
func loadContainerVolumes(client *cpClient, c containerView) (map[string]volumeView, error) {
	if len(c.VolumeSlots) == 0 {
		return nil, nil
	}
	list, err := listVolumes(client)
	if err != nil {
		return nil, err
	}
	return containerVolumes(c, list.Volumes), nil
}

// containerVolumes maps c's slots to volumes using the container view's own
// assignments when present and the volume rows otherwise; lifecycle responses
// omit the map that the single-container view carries.
func containerVolumes(c containerView, volumes []volumeView) map[string]volumeView {
	attached := make(map[string]volumeView)
	for _, v := range volumes {
		if v.ContainerID == c.ID && v.Slot != "" {
			attached[v.Slot] = v
		}
		for slot, id := range c.Volumes {
			if id == v.ID {
				attached[slot] = v
			}
		}
	}
	return attached
}

// launchConfig names the config a create launches: a release of a GitHub
// repository or of a registry project, or the bytes of a local config.
type launchConfig struct {
	source   string
	repo     string
	revision string
	local    []byte
}

func (l launchConfig) String() string {
	if l.source == containerSourceLocal {
		return "the local config"
	}
	return l.repo + "@" + l.revision
}

// declaredVolumeSlots asks the controlplane to validate the config and
// returns the volume slots it declares.
func declaredVolumeSlots(client *cpClient, config launchConfig, instanceName, replaceID string) ([]volumeSlot, error) {
	var result struct {
		Valid  bool `json:"valid"`
		Errors []struct {
			Field   string `json:"field"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Config *struct {
			Volumes []volumeSlot `json:"volumes"`
		} `json:"config"`
	}
	body := map[string]any{"instance_name": instanceName}
	switch config.source {
	case containerSourceLocal:
		body["source"], body["config"] = config.source, config.local
	case containerSourceRegistry:
		body["source"], body["repo"], body["revision"] = config.source, config.repo, config.revision
	default:
		body["repo"], body["tag"] = config.repo, config.revision
	}
	if replaceID != "" {
		body["replace_container_id"] = replaceID
	}
	if _, err := client.do("POST", "/api/containers/validate", nil, body, &result); err != nil {
		var cp *cpError
		if errors.As(err, &cp) && cp.Status == http.StatusForbidden {
			return nil, fmt.Errorf("config validation denied; check the admin key's containers.validate permission for %s: %w", config, err)
		}
		return nil, fmt.Errorf("validate %s: %w", config, err)
	}
	if !result.Valid || len(result.Errors) > 0 {
		var message strings.Builder
		fmt.Fprintf(&message, "config validation failed for %s", config)
		for _, issue := range result.Errors {
			fmt.Fprintf(&message, "\n  %s", issue.Field)
			if issue.Code != "" {
				fmt.Fprintf(&message, " [%s]", issue.Code)
			}
			fmt.Fprintf(&message, ": %s", humanVolumeMessage(issue.Message))
		}
		return nil, errors.New(message.String())
	}
	if result.Config == nil {
		return nil, fmt.Errorf("config validation returned no configuration for %s", config)
	}
	return result.Config.Volumes, nil
}

// requiredVolumeSlots returns the declared slots the controlplane refuses to
// deploy without a disk: those with a key secret. Slots without one may stay
// empty.
func requiredVolumeSlots(slots []volumeSlot) []volumeSlot {
	var required []volumeSlot
	for _, s := range slots {
		if s.KeySecret != "" {
			required = append(required, s)
		}
	}
	return required
}

// errVolumesRequired explains that the config needs a disk per declared slot
// and lists the commands that create and attach one, so the user never ends
// up with a container that exists but cannot run.
func errVolumesRequired(name string, slots []volumeSlot, host string) error {
	if host == "" {
		host = "<HOST>"
	}
	names := make([]string, len(slots))
	for i, s := range slots {
		names[i] = fmt.Sprintf("%q", s.Name)
	}
	var b strings.Builder
	if len(names) == 1 {
		fmt.Fprintf(&b, "required mount %s has no disk; select an existing disk with --volume or create one:\n", names[0])
	} else {
		fmt.Fprintf(&b, "required mounts %s have no disks; select existing disks with --volume or create them:\n", strings.Join(names, ", "))
	}
	var volumeFlags []string
	for _, s := range slots {
		disk := name + "-" + s.Name
		fmt.Fprintf(&b, "  tinfoil volume create %s --size <SIZE> --host %s\n", disk, host)
		volumeFlags = append(volumeFlags, "--volume "+disk+":"+s.Name)
	}
	fmt.Fprintf(&b, "  tinfoil container create %s ... %s", name, strings.Join(volumeFlags, " "))
	fmt.Fprintln(&b)
	printVolumeUnlockGuidance(&b, slots)
	return fmt.Errorf("%s", b.String())
}

// errMessage is the controlplane's message when err came from it, else the
// error text.
func errMessage(err error) string {
	var cp *cpError
	if errors.As(err, &cp) && cp.Message != "" {
		return humanVolumeMessage(cp.Message)
	}
	return humanVolumeMessage(err.Error())
}

var volumeMessageTerms = strings.NewReplacer(
	"required slot ", "required mount ",
	"config slot", "config mount",
	"volume slot", "volume mount",
	"this slot", "this mount",
	"volume or slot", "volume or mount",
)

func humanVolumeMessage(message string) string {
	return volumeMessageTerms.Replace(message)
}

func volumeContainerLabel(v volumeView) string {
	if v.ContainerName != "" {
		return v.ContainerName
	}
	return v.ContainerID
}

var sizeUnits = map[string]int64{
	"":    1,
	"b":   1,
	"kib": 1 << 10,
	"mib": 1 << 20,
	"gib": 1 << 30,
	"tib": 1 << 40,
	"kb":  1e3,
	"mb":  1e6,
	"gb":  1e9,
	"tb":  1e12,
}

// parseSize reads a byte count with an optional unit: 16GB, 30 GB, 1.5TB,
// or plain bytes. Decimal units are powers of 1000; binary units such as GiB
// are still accepted as powers of 1024. The controlplane requires a positive
// multiple of 512.
func parseSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	i := strings.IndexFunc(s, func(r rune) bool { return !(r >= '0' && r <= '9' || r == '.') })
	numStr, unitStr := s, ""
	if i >= 0 {
		numStr, unitStr = s[:i], strings.ToLower(strings.TrimSpace(s[i:]))
	}
	num, ok := new(big.Rat).SetString(numStr)
	if numStr == "" || !ok {
		return 0, fmt.Errorf("invalid size %q: expected a number with an optional unit, e.g. 16GB", s)
	}
	unit, ok := sizeUnits[unitStr]
	if !ok {
		return 0, fmt.Errorf("invalid size %q: units are B, KB, MB, GB, TB (KiB, MiB, GiB, TiB are also accepted)", s)
	}
	num.Mul(num, new(big.Rat).SetInt64(unit))
	if !num.IsInt() || !num.Num().IsInt64() {
		return 0, fmt.Errorf("size %q is not a whole number of bytes", s)
	}
	n := num.Num().Int64()
	if n <= 0 {
		return 0, fmt.Errorf("size %q must be positive", s)
	}
	if n%512 != 0 {
		return 0, fmt.Errorf("size %q must be a multiple of 512 bytes", s)
	}
	return n, nil
}

// formatSize renders bytes in decimal units, with one decimal only when the
// value is not whole.
func formatSize(n int64) string {
	units := []struct {
		suffix string
		size   int64
	}{{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}}
	for _, u := range units {
		if n < u.size {
			continue
		}
		if n%u.size == 0 {
			return fmt.Sprintf("%d %s", n/u.size, u.suffix)
		}
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/float64(u.size)), ".0") + " " + u.suffix
	}
	return fmt.Sprintf("%d B", n)
}

func renderVolumes(streams commandIO, list volumeList) error {
	if len(list.Volumes) == 0 {
		fmt.Fprintln(streams.out, "No volumes.")
	} else {
		fmt.Fprintf(streams.out, "%-24s  %-9s  %-10s  %-16s  %-24s  %s\n", "NAME", "KIND", "SIZE", "HOST", "ATTACHED TO", "CREATED")
		for _, v := range list.Volumes {
			attached := "-"
			if v.ContainerID != "" {
				attached = volumeContainerLabel(v)
			}
			fmt.Fprintf(streams.out, "%-24s  %-9s  %-10s  %-16s  %-24s  %s\n",
				truncate(v.Name, 24), volumeKind(v), formatSize(v.SizeBytes), truncate(v.HostName, 16), truncate(attached, 24), v.CreatedAt,
			)
		}
	}
	fmt.Fprintln(streams.out)
	fmt.Fprintf(streams.out, "Storage: %s of %s used, %s available\n", formatSize(list.AllocatedBytes), formatSize(list.MaxBytes), formatSize(list.AvailableBytes))
	return nil
}

// volumeKind names whether the volume belongs to sandboxes or containers;
// each kind attaches only to its own workloads.
func volumeKind(v volumeView) string {
	if v.Sandbox {
		return "bunker"
	}
	return "container"
}

func renderVolume(streams commandIO, outputOpts *outputOptions, v volumeView) error {
	if outputOpts.outputFormat == "json" {
		return printJSON(streams, v)
	}
	fmt.Fprintf(streams.out, "Name:         %s\n", v.Name)
	fmt.Fprintf(streams.out, "ID:           %s\n", v.ID)
	fmt.Fprintf(streams.out, "Kind:         %s\n", volumeKind(v))
	fmt.Fprintf(streams.out, "Size:         %s\n", formatSize(v.SizeBytes))
	if v.HostName != "" {
		fmt.Fprintf(streams.out, "Host:         %s\n", v.HostName)
	}
	if v.ContainerID == "" {
		fmt.Fprintf(streams.out, "Attached to:  not attached\n")
	} else {
		fmt.Fprintf(streams.out, "Attached to:  %s (as %q)\n", volumeContainerLabel(v), v.Slot)
	}
	fmt.Fprintf(streams.out, "Created:      %s\n", v.CreatedAt)
	return nil
}
