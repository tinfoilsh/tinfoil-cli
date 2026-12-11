package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
)

func TestContainerDetailIncludesMarkLatestRelease(t *testing.T) {
	commandState := newCommandFixture()

	previousOutput := commandState.outputOpts.outputFormat
	t.Cleanup(func() { commandState.outputOpts.outputFormat = previousOutput })

	for _, tt := range []struct {
		name     string
		response string
		want     string
	}{
		{name: "true", response: `{"mark_latest_release":true}`, want: "true"},
		{name: "false", response: `{"mark_latest_release":false}`, want: "false"},
		{name: "omitted", response: `{}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var container containerView
			if err := json.Unmarshal([]byte(tt.response), &container); err != nil {
				t.Fatalf("decode container response: %v", err)
			}

			commandState.outputOpts.outputFormat = "table"
			output, err := captureTestStdout(func() error { return renderContainer(testStreams(), commandState.outputOpts, container) })
			if err != nil {
				t.Fatalf("render human output: %v", err)
			}
			markLatestLine := "Mark latest:  " + tt.want
			if tt.want != "" && !strings.Contains(string(output), markLatestLine) {
				t.Fatalf("human output does not contain %q:\n%s", markLatestLine, output)
			}
			if tt.want == "" && strings.Contains(string(output), "Mark latest:") {
				t.Fatalf("human output includes promotion value for omitted field:\n%s", output)
			}

			commandState.outputOpts.outputFormat = "json"
			output, err = captureTestStdout(func() error { return renderContainer(testStreams(), commandState.outputOpts, container) })
			if err != nil {
				t.Fatalf("render JSON output: %v", err)
			}
			var decoded map[string]json.RawMessage
			if err := json.Unmarshal(output, &decoded); err != nil {
				t.Fatalf("decode JSON output: %v", err)
			}
			value, ok := decoded["mark_latest_release"]
			if tt.want != "" && !ok {
				t.Fatalf("JSON output is missing mark_latest_release:\n%s", output)
			}
			if tt.want == "" && ok {
				t.Fatalf("JSON output includes promote_release for omitted field:\n%s", output)
			}
			if got, want := string(value), tt.want; got != want {
				t.Fatalf("promote_release JSON value = %s, want boolean %s", got, want)
			}
		})
	}
}

func TestContainerCommandsMarkLatestReleaseRequestBodies(t *testing.T) {
	commandState := newCommandFixture()

	const containerID = "61bd4a3e-5b48-4320-9215-0c7a7f974979"

	commands := []struct {
		name         string
		command      *cobra.Command
		path         string
		wantRequests int32
		wantBody     func(string) string
		setValue     func(string)
		run          func() error
	}{
		{
			name:         "create",
			command:      commandState.containerCreateCmd,
			path:         "/api/containers",
			wantRequests: 2,
			wantBody: func(promote string) string {
				return `{` + promote + `"name":"app","repo":"acme/app","tag":"v1.2.3"}`
			},
			setValue: func(value string) { commandState.containerCreateOpts.createMarkLatestRelease = value },
			run: func() error {
				return commandState.containerCreateCmd.RunE(commandState.containerCreateCmd, []string{"app"})
			},
		},
		{
			name:         "deploy",
			command:      commandState.containerDeployCmd,
			path:         "/api/containers/" + containerID + "/deploy",
			wantRequests: 2,
			wantBody: func(promote string) string {
				return `{` + strings.TrimSuffix(promote, ",") + `}`
			},
			setValue: func(value string) { commandState.containerDeployOpts.deployMarkLatestRelease = value },
			run: func() error {
				return commandState.containerDeployCmd.RunE(commandState.containerDeployCmd, []string{containerID})
			},
		},
		{
			name:         "update",
			command:      commandState.containerUpdateCmd,
			path:         "/api/containers/" + containerID + "/update",
			wantRequests: 4,
			wantBody: func(promote string) string {
				return `{` + strings.TrimSuffix(promote, ",") + `}`
			},
			setValue: func(value string) { commandState.containerUpdateOpts.updateMarkLatestRelease = value },
			run: func() error {
				return commandState.containerUpdateCmd.RunE(commandState.containerUpdateCmd, []string{containerID})
			},
		},
	}
	// wantMarkLatest is the JSON fragment expected in the body, including its
	// trailing comma, or empty when the field must be omitted entirely.
	values := []struct {
		name           string
		value          string
		changed        bool
		wantMarkLatest string
		wantErr        string
		localFailure   bool
	}{
		{name: "omitted"},
		{name: "true", value: "true", changed: true, wantMarkLatest: `"mark_latest_release":true,`},
		{name: "false", value: "false", changed: true, wantMarkLatest: `"mark_latest_release":false,`},
		{name: "relaxed", value: "no", changed: true, wantMarkLatest: `"mark_latest_release":false,`},
		{
			name:         "invalid",
			value:        "maybe",
			changed:      true,
			wantErr:      `--mark-latest: expected true/false, got "maybe"`,
			localFailure: true,
		},
	}

	for _, command := range commands {
		for _, value := range values {
			t.Run(command.name+"/"+value.name, func(t *testing.T) {
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					switch {
					case r.Method == http.MethodPost && r.URL.Path == "/api/containers/validate":
						_, _ = io.WriteString(w, `{"valid":true,"config":{}}`)
					case r.Method == http.MethodGet && r.URL.Path == "/api/containers/"+containerID:
						_, _ = io.WriteString(w, `{"id":"`+containerID+`","name":"app"}`)
					case r.Method == http.MethodPost && r.URL.Path == "/api/containers/"+containerID+"/update/plan":
						writeTestUpdatePlan(t, w, r, containerID, "", updateStrategyBlueGreen)
					case r.Method == http.MethodPost && r.URL.Path == command.path:
						body, err := io.ReadAll(r.Body)
						if err != nil {
							t.Errorf("read body: %v", err)
							return
						}
						if got, want := string(body), command.wantBody(value.wantMarkLatest); got != want {
							t.Errorf("body = %s, want %s", got, want)
						}
						_, _ = io.WriteString(w, `{}`)
					default:
						t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					}
				}))
				defer server.Close()

				configureContainerPromotionTest(commandState, t, server.URL)
				commandState.containerUpdateOpts.updateYes = true
				command.setValue(value.value)
				command.command.Flags().Lookup("mark-latest").Changed = value.changed

				_, err := captureTestStdout(command.run)
				if value.wantErr == "" {
					if err != nil {
						t.Fatalf("run command: %v", err)
					}
				} else if err == nil || err.Error() != value.wantErr {
					t.Fatalf("error = %v, want %q", err, value.wantErr)
				}

				wantRequests := command.wantRequests
				if value.localFailure {
					wantRequests = 0
				}
				if got := requests.Load(); got != wantRequests {
					t.Fatalf("requests = %d, want %d", got, wantRequests)
				}
			})
		}
	}
}

func TestMarkLatestFalseWarnsWhenEndorsementIsSkipped(t *testing.T) {
	const (
		running      = `{"id":"` + testContainerID + `","name":"app","repo":"acme/app","status":"running","current_tag":"v1"}`
		stopped      = `{"id":"` + testContainerID + `","name":"app","repo":"acme/app","status":"stopped","current_tag":"v1"}`
		neverStarted = `{"id":"` + testContainerID + `","name":"app","repo":"acme/app","status":"created","current_tag":"v2"}`
		debugStopped = `{"id":"` + testContainerID + `","name":"app","repo":"acme/app","status":"stopped","current_tag":"v1","debug":true}`
		registry     = `{"id":"` + testContainerID + `","name":"app","config_name":"acme/app","status":"stopped","current_tag":"v1"}`
		instance     = "Warning: with --mark-latest=false, Tinfoil won't publish or renew a fresh endorsement for v2. Clients won't be able to verify the instance once any existing endorsement expires, or right away if there is none.\n"
		instances    = "Warning: with --mark-latest=false, Tinfoil won't publish or renew a fresh endorsement for v2. Clients won't be able to verify instances that move to it once any existing endorsement expires, or right away if there is none.\n"
	)
	createArgs := []string{"container", "create", "app", "--repo", "acme/app", "--tag", "v2", "--no-wait", "-o", "table"}
	deployArgs := []string{"container", "deploy", testContainerID, "--no-wait", "-o", "table"}
	updateArgs := []string{"container", "update", testContainerID, "--no-wait", "-o", "table"}
	projectArgs := []string{"project", "update", "acme/app", "--tag", "v2", "-o", "table"}

	for _, tt := range []struct {
		name      string
		container string
		args      []string
		want      string
	}{
		{name: "create opting out", args: append(createArgs, "--mark-latest=false"), want: instance},
		{name: "create opting out with a relaxed value", args: append(createArgs, "--mark-latest=no"), want: instance},
		{name: "create by default", args: createArgs},
		{name: "create marking latest", args: append(createArgs, "--mark-latest=true")},
		{name: "create in debug mode", args: append(createArgs, "--mark-latest=false", "--debug")},
		{name: "create opting out with JSON output", args: append(createArgs, "--mark-latest=false", "-o", "json"), want: instance},
		{name: "deploy of a new tag", container: stopped, args: append(deployArgs, "--tag", "v2", "--mark-latest=false"), want: instance},
		{name: "deploy of a new tag with JSON output", container: stopped, args: append(deployArgs, "--tag", "v2", "--mark-latest=false", "-o", "json"), want: instance},
		{name: "deploy of the saved tag", container: stopped, args: append(deployArgs, "--mark-latest=false")},
		{name: "deploy of the current tag", container: stopped, args: append(deployArgs, "--tag", "v1", "--mark-latest=false")},
		{name: "first deploy of the current tag", container: neverStarted, args: append(deployArgs, "--tag", "v2", "--mark-latest=false"), want: instance},
		{name: "first deploy of the saved tag", container: neverStarted, args: append(deployArgs, "--mark-latest=false"), want: instance},
		{name: "deploy marking latest", container: stopped, args: append(deployArgs, "--tag", "v2", "--mark-latest=true")},
		{name: "deploy by default", container: stopped, args: append(deployArgs, "--tag", "v2")},
		{name: "deploy switching to debug", container: stopped, args: append(deployArgs, "--tag", "v2", "--mark-latest=false", "--debug=true")},
		{name: "deploy of a saved debug container", container: debugStopped, args: append(deployArgs, "--tag", "v2", "--mark-latest=false")},
		{name: "deploy leaving debug", container: debugStopped, args: append(deployArgs, "--tag", "v2", "--mark-latest=false", "--debug=false"), want: instance},
		{name: "deploy of a registry config", container: registry, args: append(deployArgs, "--tag", "v2", "--mark-latest=false")},
		{name: "update to a new tag", container: running, args: append(updateArgs, "--tag", "v2", "--mark-latest=false"), want: instance},
		{name: "dry-run update to a new tag", container: running, args: append(updateArgs, "--tag", "v2", "--mark-latest=false", "--dry-run"), want: instance},
		{name: "update keeping the tag", container: running, args: append(updateArgs, "--variable", "MODE=on", "--mark-latest=false")},
		{name: "update to the current tag", container: running, args: append(updateArgs, "--tag", "v1", "--mark-latest=false")},
		{name: "update marking latest", container: running, args: append(updateArgs, "--tag", "v2", "--mark-latest=true")},
		{name: "update switching to debug", container: running, args: append(updateArgs, "--tag", "v2", "--mark-latest=false", "--debug=true")},
		{name: "project update opting out", args: append(projectArgs, "--mark-latest=false"), want: instances},
		{name: "project update by default", args: projectArgs},
		{name: "project update marking latest", args: append(projectArgs, "--mark-latest=true")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			commandState := newCommandFixture()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/containers/validate":
					io.WriteString(w, `{"valid":true,"config":{}}`)
				case r.Method == http.MethodGet && r.URL.Path == "/api/containers/projects":
					io.WriteString(w, `[{"id":"project-1","repo":"acme/app"}]`)
				case r.Method == http.MethodGet && r.URL.Path == "/api/containers/"+testContainerID:
					io.WriteString(w, tt.container)
				case r.URL.Path == "/api/containers/"+testContainerID+"/update/plan":
					writeTestUpdatePlan(t, w, r, testContainerID, "", updateStrategyBlueGreen)
				case r.URL.Path == "/api/containers/projects/project-1/update/plan":
					writeTestUpdatePlan(t, w, r, testContainerID, "project-1", updateStrategyBlueGreen)
				case r.URL.Path == "/api/containers/projects/project-1/update":
					io.WriteString(w, `{"results":[{"container_id":"`+testContainerID+`","name":"app","status":"updating"}]}`)
				case r.Method == http.MethodPost:
					io.WriteString(w, `{}`)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()
			configureContainerPromotionTest(commandState, t, server.URL)

			stderr, err := captureTestStderr(func() error {
				_, err := captureTestStdout(func() error { return executeLifecycleCLI(commandState, t, tt.args...) })
				return err
			})
			if err != nil {
				t.Fatalf("run command: %v", err)
			}
			if tt.want == "" && strings.Contains(string(stderr), "fresh endorsement") {
				t.Fatalf("unexpected endorsement warning:\n%s", stderr)
			}
			if tt.want != "" && strings.Count(string(stderr), tt.want) != 1 {
				t.Fatalf("stderr does not contain the warning %q once:\n%s", tt.want, stderr)
			}
		})
	}
}

func TestEndorsementWarningKeepsJSONPlanOutputParseable(t *testing.T) {
	for _, args := range [][]string{
		{"container", "update", testContainerID, "--tag", "v2", "--mark-latest=false", "--no-wait", "-o", "json"},
		{"project", "update", "acme/app", "--tag", "v2", "--mark-latest=false", "-o", "json"},
	} {
		t.Run(args[0], func(t *testing.T) {
			commandState := newCommandFixture()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/containers/projects":
					io.WriteString(w, `[{"id":"project-1","repo":"acme/app"}]`)
				case r.Method == http.MethodGet:
					io.WriteString(w, `{"id":"`+testContainerID+`","name":"app","repo":"acme/app","status":"running","current_tag":"v1"}`)
				case r.URL.Path == "/api/containers/projects/project-1/update/plan":
					writeTestUpdatePlan(t, w, r, testContainerID, "project-1", updateStrategyBlueGreen)
				case strings.HasSuffix(r.URL.Path, "/update/plan"):
					writeTestUpdatePlan(t, w, r, testContainerID, "", updateStrategyBlueGreen)
				case r.URL.Path == "/api/containers/projects/project-1/update":
					io.WriteString(w, `{"results":[{"container_id":"`+testContainerID+`","name":"app","status":"updating"}]}`)
				default:
					io.WriteString(w, `{}`)
				}
			}))
			defer server.Close()
			configureContainerPromotionTest(commandState, t, server.URL)

			stderr, err := captureTestStderr(func() error {
				_, err := captureTestStdout(func() error { return executeLifecycleCLI(commandState, t, args...) })
				return err
			})
			if err != nil {
				t.Fatalf("run command: %v", err)
			}
			if !json.Valid(stderr) || !strings.Contains(string(stderr), `"mark_latest_release":false`) {
				t.Fatalf("stderr is not the JSON plan alone:\n%s", stderr)
			}
		})
	}
}

func TestPromoteReleaseFlagsRequireValues(t *testing.T) {
	commandState := newCommandFixture()

	for _, command := range []*cobra.Command{
		commandState.containerCreateCmd,
		commandState.containerDeployCmd,
		commandState.containerUpdateCmd,
		commandState.projectUpdateCmd,
	} {
		t.Run(command.CommandPath(), func(t *testing.T) {
			if got := command.Flags().Lookup("mark-latest").NoOptDefVal; got != "" {
				t.Fatalf("NoOptDefVal = %q, want empty", got)
			}
		})
	}
}

func configureContainerPromotionTest(commandState *commandFixture, t *testing.T, serverURL string) {
	t.Helper()
	t.Setenv(envCPURL, serverURL)
	t.Setenv(envAdminKey, "admin_test")
	t.Setenv(envConfigPath, filepath.Join(t.TempDir(), "missing-config.json"))
	for command, names := range map[*cobra.Command][]string{
		commandState.containerCreateCmd: {"display-order", "mark-latest", "volume"},
		commandState.containerDeployCmd: {"tag", "variable", "secret", "ssh-key", "debug", "mark-latest", "custom-domain", "host", "volume", "no-wait"},
		commandState.containerUpdateCmd: {"tag", "variable", "secret", "ssh-key", "debug", "hold", "mark-latest", "custom-domain", "host", "yes", "dry-run", "no-wait"},
	} {
		for _, name := range names {
			flag := command.Flags().Lookup(name)
			previousChanged := flag.Changed
			flag.Changed = false
			t.Cleanup(func() {
				flag.Changed = previousChanged
			})
		}
	}

	previousOutput, previousNoWait := commandState.outputOpts.outputFormat, commandState.waitOpts.noWait
	previousCreateRepo, previousCreateTag := commandState.containerCreateOpts.createRepo, commandState.containerCreateOpts.createTag
	previousCreateSource, previousCreateRevision := commandState.containerCreateOpts.createSource, commandState.containerCreateOpts.createRevision
	previousLocalConfigFile, previousLocalConfigBytes := commandState.rootOpts.localConfigFile, commandState.rootOpts.localConfigBytes
	previousCreateMarkLatestRelease := commandState.containerCreateOpts.createMarkLatestRelease
	previousCreateDebug, previousCreateDisableCC := commandState.containerCreateOpts.createDebug, commandState.containerCreateOpts.createDisableCC
	previousCreateVariables, previousCreateSecrets, previousCreateSSHKeys := commandState.containerCreateOpts.createVariables, commandState.containerCreateOpts.createSecrets, commandState.containerCreateOpts.createSSHKeys
	previousCreateCustomDomain, previousCreateHost, previousCreateReplaceID := commandState.containerCreateOpts.createCustomDomain, commandState.containerCreateOpts.createHost, commandState.containerCreateOpts.createReplaceID
	previousCreateDisplayOrder, previousCreateVolumes := commandState.containerCreateOpts.createDisplayOrder, commandState.containerCreateOpts.createVolumes
	previousDeployTag, previousDeployDebug := commandState.containerDeployOpts.deployTag, commandState.containerDeployOpts.deployDebug
	previousDeployMarkLatestRelease := commandState.containerDeployOpts.deployMarkLatestRelease
	previousDeployVariables, previousDeploySecrets, previousDeploySSHKeys := commandState.containerDeployOpts.deployVariables, commandState.containerDeployOpts.deploySecrets, commandState.containerDeployOpts.deploySSHKeys
	previousDeployCustomDomain, previousDeployHost, previousDeployVolumes := commandState.containerDeployOpts.deployCustomDomain, commandState.containerDeployOpts.deployHost, commandState.containerDeployOpts.deployVolumes
	previousUpdateTag, previousUpdateDebug := commandState.containerUpdateOpts.updateTag, commandState.containerUpdateOpts.updateDebug
	previousUpdateHold, previousUpdateMarkLatestRelease := commandState.containerUpdateOpts.updateHold, commandState.containerUpdateOpts.updateMarkLatestRelease
	previousUpdateVariables, previousUpdateSecrets, previousUpdateSSHKeys := commandState.containerUpdateOpts.updateVariables, commandState.containerUpdateOpts.updateSecrets, commandState.containerUpdateOpts.updateSSHKeys
	previousUpdateCustomDomain, previousUpdateYes := commandState.containerUpdateOpts.updateCustomDomain, commandState.containerUpdateOpts.updateYes

	commandState.outputOpts.outputFormat, commandState.waitOpts.noWait = "json", true
	commandState.containerCreateOpts.createRepo, commandState.containerCreateOpts.createTag, commandState.containerCreateOpts.createMarkLatestRelease = "acme/app", "v1.2.3", ""
	commandState.containerCreateOpts.createSource, commandState.containerCreateOpts.createRevision = containerSourceGitHub, ""
	commandState.rootOpts.localConfigFile, commandState.rootOpts.localConfigBytes = "", nil
	commandState.containerCreateOpts.createDebug, commandState.containerCreateOpts.createDisableCC = false, false
	commandState.containerCreateOpts.createVariables, commandState.containerCreateOpts.createSecrets, commandState.containerCreateOpts.createSSHKeys = nil, nil, nil
	commandState.containerCreateOpts.createCustomDomain, commandState.containerCreateOpts.createHost, commandState.containerCreateOpts.createReplaceID = "", "", ""
	commandState.containerCreateOpts.createDisplayOrder, commandState.containerCreateOpts.createVolumes = 0, nil
	commandState.containerDeployOpts.deployTag, commandState.containerDeployOpts.deployDebug, commandState.containerDeployOpts.deployMarkLatestRelease = "", "", ""
	commandState.containerDeployOpts.deployVariables, commandState.containerDeployOpts.deploySecrets, commandState.containerDeployOpts.deploySSHKeys = nil, nil, nil
	commandState.containerDeployOpts.deployCustomDomain, commandState.containerDeployOpts.deployHost, commandState.containerDeployOpts.deployVolumes = "", "", nil
	commandState.containerUpdateOpts.updateTag, commandState.containerUpdateOpts.updateDebug, commandState.containerUpdateOpts.updateHold, commandState.containerUpdateOpts.updateMarkLatestRelease = "", "", "", ""
	commandState.containerUpdateOpts.updateVariables, commandState.containerUpdateOpts.updateSecrets, commandState.containerUpdateOpts.updateSSHKeys = nil, nil, nil
	commandState.containerUpdateOpts.updateCustomDomain, commandState.containerUpdateOpts.updateYes = "", false

	t.Cleanup(func() {
		commandState.outputOpts.outputFormat, commandState.waitOpts.noWait = previousOutput, previousNoWait
		commandState.containerCreateOpts.createRepo, commandState.containerCreateOpts.createTag = previousCreateRepo, previousCreateTag
		commandState.containerCreateOpts.createSource, commandState.containerCreateOpts.createRevision = previousCreateSource, previousCreateRevision
		commandState.rootOpts.localConfigFile, commandState.rootOpts.localConfigBytes = previousLocalConfigFile, previousLocalConfigBytes
		commandState.containerCreateOpts.createMarkLatestRelease = previousCreateMarkLatestRelease
		commandState.containerCreateOpts.createDebug, commandState.containerCreateOpts.createDisableCC = previousCreateDebug, previousCreateDisableCC
		commandState.containerCreateOpts.createVariables, commandState.containerCreateOpts.createSecrets, commandState.containerCreateOpts.createSSHKeys = previousCreateVariables, previousCreateSecrets, previousCreateSSHKeys
		commandState.containerCreateOpts.createCustomDomain, commandState.containerCreateOpts.createHost, commandState.containerCreateOpts.createReplaceID = previousCreateCustomDomain, previousCreateHost, previousCreateReplaceID
		commandState.containerCreateOpts.createDisplayOrder, commandState.containerCreateOpts.createVolumes = previousCreateDisplayOrder, previousCreateVolumes
		commandState.containerDeployOpts.deployTag, commandState.containerDeployOpts.deployDebug, commandState.containerDeployOpts.deployMarkLatestRelease = previousDeployTag, previousDeployDebug, previousDeployMarkLatestRelease
		commandState.containerDeployOpts.deployVariables, commandState.containerDeployOpts.deploySecrets, commandState.containerDeployOpts.deploySSHKeys = previousDeployVariables, previousDeploySecrets, previousDeploySSHKeys
		commandState.containerDeployOpts.deployCustomDomain, commandState.containerDeployOpts.deployHost, commandState.containerDeployOpts.deployVolumes = previousDeployCustomDomain, previousDeployHost, previousDeployVolumes
		commandState.containerUpdateOpts.updateTag, commandState.containerUpdateOpts.updateDebug = previousUpdateTag, previousUpdateDebug
		commandState.containerUpdateOpts.updateHold, commandState.containerUpdateOpts.updateMarkLatestRelease = previousUpdateHold, previousUpdateMarkLatestRelease
		commandState.containerUpdateOpts.updateVariables, commandState.containerUpdateOpts.updateSecrets, commandState.containerUpdateOpts.updateSSHKeys = previousUpdateVariables, previousUpdateSecrets, previousUpdateSSHKeys
		commandState.containerUpdateOpts.updateCustomDomain, commandState.containerUpdateOpts.updateYes = previousUpdateCustomDomain, previousUpdateYes
	})
}
