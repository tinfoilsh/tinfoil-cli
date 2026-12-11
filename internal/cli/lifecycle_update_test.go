package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
)

func TestCandidateHoldOverridesCurrentVersion(t *testing.T) {
	commandState := newCommandFixture()

	previous := commandState.outputOpts.outputFormat
	commandState.outputOpts.outputFormat = "table"
	t.Cleanup(func() { commandState.outputOpts.outputFormat = previous })
	for _, tt := range []struct {
		name, config string
		held, want   bool
	}{
		{"explicit hold", `{"hold":true}`, false, true},
		{"explicit false", `{"hold":false}`, true, false},
		{"absent override", `{}`, true, true},
		{"null config", `null`, true, true},
		{"absent hold", `{}`, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var c containerView
			if err := json.Unmarshal([]byte(`{"status":"running","update_tag":"v2","update_status":"ready","update_config":`+tt.config+`}`), &c); err != nil {
				t.Fatal(err)
			}
			c.Held = tt.held
			if c.CandidateHeld() != tt.want || isTerminal(c) != tt.want {
				t.Fatalf("candidate hold/terminal = %v/%v, want %v", c.CandidateHeld(), isTerminal(c), tt.want)
			}
			out, err := captureTestStdout(func() error { return renderContainer(testStreams(), commandState.outputOpts, c) })
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{string(out), progressLine(c)} {
				if strings.Contains(text, "held for review") != tt.want || strings.Contains(text, "switching traffic") == tt.want {
					t.Fatalf("incorrect candidate label: %s", text)
				}
			}
			if strings.Contains(string(out), "Held:") != tt.want {
				t.Fatalf("incorrect held detail: %s", out)
			}
		})
	}
}

func TestHoldFlagsSendOmittedTrueAndFalse(t *testing.T) {
	commandState := newCommandFixture()

	for _, command := range []*cobra.Command{commandState.containerUpdateCmd, commandState.projectUpdateCmd, commandState.projectSettingsCmd} {
		for _, value := range []string{"omitted", "bare", "true", "false"} {
			t.Run(command.CommandPath()+"/"+value, func(t *testing.T) {
				var body map[string]any
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/api/containers/projects":
						io.WriteString(w, `[{"id":"project-1","repo":"acme/app"}]`)
					case r.Method == http.MethodGet && r.URL.Path == "/api/containers":
						io.WriteString(w, `[]`)
					case r.Method == http.MethodGet:
						io.WriteString(w, `{"id":"`+testContainerID+`","status":"running"}`)
					case strings.HasSuffix(r.URL.Path, "/update/plan"):
						projectID := ""
						if command == commandState.projectUpdateCmd {
							projectID = "project-1"
						}
						writeTestUpdatePlan(t, w, r, testContainerID, projectID, updateStrategyBlueGreen)
					default:
						if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
							t.Error(err)
						}
						io.WriteString(w, `{}`)
					}
				}))
				defer server.Close()
				configureContainerPromotionTest(commandState, t, server.URL)
				configureProjectCommandTest(commandState, t, server.URL)
				commandState.containerUpdateOpts.updateYes, commandState.projectUpdateOpts.projectUpdateYes = true, true
				commandState.projectUpdateOpts.projectUpdateTag = "v2"
				flagName, wireName := "hold", "hold"
				identifier := testContainerID
				if command != commandState.containerUpdateCmd {
					identifier = "acme/app"
				}
				if command == commandState.projectSettingsCmd {
					flagName, wireName = "hold-by-default", "hold_by_default"
				}
				flag := command.Flags().Lookup(flagName)
				previousChanged := flag.Changed
				flag.Changed = false
				t.Cleanup(func() { flag.Changed = previousChanged })
				args := []string{identifier}
				if value == "bare" {
					args = append([]string{"--" + flagName}, args...)
				} else if value != "omitted" {
					args = append(args, "--"+flagName+"="+value)
				}
				if err := command.ParseFlags(args); err != nil {
					t.Fatal(err)
				}
				if err := command.Args(command, command.Flags().Args()); err != nil {
					t.Fatalf("flag consumed container argument: %v", err)
				}
				_, err := captureTestStdout(func() error { return command.RunE(command, command.Flags().Args()) })
				if command == commandState.projectSettingsCmd && value == "omitted" {
					if err == nil || body != nil {
						t.Fatalf("omitted settings: body=%v err=%v", body, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				got, exists := body[wireName]
				if exists != (value != "omitted") || (exists && got != (value != "false")) {
					t.Fatalf("body = %v for %s", body, value)
				}
			})
		}
	}
}

func TestUpdateTargetDowntimeConfirmation(t *testing.T) {
	commandState := newCommandFixture()

	for _, project := range []bool{false, true} {
		for _, tt := range []struct {
			name                string
			yes, currentReplace bool
			status              int
			response            string
			repeat              bool
			wantPosts           int
			wantErr             string
		}{
			{name: "blue/green plan requires explicit confirmation", status: 409, wantPosts: 0, wantErr: "requires interactive confirmation"},
			{name: "target 8GPU with yes", yes: true, status: 409, wantPosts: 2},
			{name: "mixed current replace and target 8GPU", yes: true, currentReplace: true, status: 409, wantPosts: 2},
			{name: "yes cannot loop", yes: true, status: 409, repeat: true, wantPosts: 2, wantErr: "target requires replacement"},
			{name: "unrelated conflict", yes: true, status: 409, response: `{"code":"INVALID_CONTAINER_STATE","error":"already updating"}`, wantPosts: 1, wantErr: "already updating"},
			{name: "unstructured conflict", yes: true, status: 409, response: `{"error":"confirm downtime"}`, wantPosts: 1, wantErr: "confirm downtime"},
			{name: "forbidden", yes: true, status: 403, wantPosts: 1, wantErr: "target requires replacement"},
			{name: "hold unavailable", yes: true, status: 400, response: `{"code":"HOLD_UNAVAILABLE","error":"cannot hold"}`, wantPosts: 1, wantErr: "cannot hold"},
		} {
			name := "container/"
			if project {
				name = "project/"
			}
			t.Run(name+tt.name, func(t *testing.T) {
				posts := 0
				var bodies []map[string]any
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/api/containers/projects":
						io.WriteString(w, `[{"id":"project-1","repo":"acme/app"}]`)
					case r.Method == http.MethodGet && r.URL.Path == "/api/containers":
						if tt.currentReplace {
							io.WriteString(w, `[{"id":"current","name":"current-replace","repo":"acme/app","status":"running","gpus":8,"update_strategy":"replace"}]`)
						} else {
							io.WriteString(w, `[]`)
						}
					case r.Method == http.MethodGet:
						io.WriteString(w, `{"id":"`+testContainerID+`","name":"app","status":"running","gpus":1,"update_strategy":"blue_green"}`)
					case strings.HasSuffix(r.URL.Path, "/update/plan"):
						projectID := ""
						if project {
							projectID = "project-1"
						}
						strategy := updateStrategyBlueGreen
						if posts > 0 {
							strategy = updateStrategyReplace
						}
						writeTestUpdatePlan(t, w, r, testContainerID, projectID, strategy)
					case r.Method == http.MethodPost:
						posts++
						var body map[string]any
						if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
							t.Error(err)
						}
						bodies = append(bodies, body)
						if posts == 1 || tt.repeat {
							w.WriteHeader(tt.status)
							response := tt.response
							if response == "" {
								response = `{"code":"DOWNTIME_CONFIRMATION_REQUIRED","error":"target requires replacement","update_strategy":"replace"}`
								if project {
									response = `{"code":"DOWNTIME_CONFIRMATION_REQUIRED","error":"target requires replacement","instances":["current-replace","target-8gpu"]}`
								}
							}
							io.WriteString(w, response)
						} else {
							io.WriteString(w, `{}`)
						}
					default:
						t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					}
				}))
				defer server.Close()
				configureContainerPromotionTest(commandState, t, server.URL)
				configureProjectCommandTest(commandState, t, server.URL)
				commandState.containerUpdateOpts.updateYes, commandState.projectUpdateOpts.projectUpdateYes = tt.yes, tt.yes
				commandState.containerUpdateOpts.updateTag, commandState.projectUpdateOpts.projectUpdateTag = "v2-8gpu", "v2-8gpu"
				commandState.containerUpdateCmd.Flags().Lookup("tag").Changed = true
				out, err := captureTestStderr(func() error {
					_, err := captureTestStdout(func() error {
						if project {
							return commandState.projectUpdateCmd.RunE(commandState.projectUpdateCmd, []string{"acme/app"})
						}
						return commandState.containerUpdateCmd.RunE(commandState.containerUpdateCmd, []string{testContainerID})
					})
					return err
				})
				if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				if posts != tt.wantPosts {
					t.Fatalf("posts = %d, want %d", posts, tt.wantPosts)
				}
				if posts > 0 {
					if _, ok := bodies[0]["confirm_downtime"]; ok {
						t.Fatal("target preflight must be unconfirmed")
					}
				}
				if posts == 2 && bodies[1]["confirm_downtime"] != true {
					t.Fatal("retry must confirm downtime")
				}
				for _, body := range bodies {
					if body["tag"] != "v2-8gpu" {
						t.Fatalf("lost target tag: %v", body)
					}
				}
				if tt.status == 409 && tt.response == "" && posts > 0 {
					wants := []string{"app", "downtime", "unreachable"}
					for _, want := range wants {
						if !strings.Contains(string(out), want) {
							t.Fatalf("warning lacks %q: %s", want, out)
						}
					}
				}
			})
		}
	}
}

func captureTestStderr(run func() error) ([]byte, error) {
	previous := os.Stderr
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	defer writer.Close()
	os.Stderr = writer
	defer func() { os.Stderr = previous }()
	runErr := run()
	if err := writer.Close(); err != nil {
		return nil, err
	}
	output, err := io.ReadAll(reader)
	if runErr != nil {
		return output, runErr
	}
	return output, err
}

func TestChangedTagCanAllowHeldBlueGreenUpdate(t *testing.T) {
	commandState := newCommandFixture()

	for _, project := range []bool{false, true} {
		name := "container"
		if project {
			name = "project"
		}
		t.Run(name, func(t *testing.T) {
			posts := 0
			current := `{"id":"` + testContainerID + `","name":"app","repo":"acme/app","status":"running","current_tag":"v1","gpus":1,"update_strategy":"replace","volume_slots":[{"name":"optional"}]}`
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/containers/projects":
					io.WriteString(w, `[{"id":"project-1","repo":"acme/app"}]`)
				case r.Method == http.MethodGet && r.URL.Path == "/api/containers":
					io.WriteString(w, `[`+current+`]`)
				case r.Method == http.MethodGet:
					io.WriteString(w, current)
				case strings.HasSuffix(r.URL.Path, "/update/plan"):
					projectID := ""
					if project {
						projectID = "project-1"
					}
					writeTestUpdatePlan(t, w, r, testContainerID, projectID, updateStrategyBlueGreen)
				case r.Method == http.MethodPost:
					posts++
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if body["hold"] != true || body["tag"] != "v2-no-mounts" || body["confirm_downtime"] == true {
						t.Errorf("body = %v", body)
					}
					io.WriteString(w, `{}`)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()
			configureContainerPromotionTest(commandState, t, server.URL)
			configureProjectCommandTest(commandState, t, server.URL)
			commandState.containerUpdateOpts.updateYes, commandState.projectUpdateOpts.projectUpdateYes = true, true
			commandState.containerUpdateOpts.updateTag, commandState.projectUpdateOpts.projectUpdateTag = "v2-no-mounts", "v2-no-mounts"
			commandState.containerUpdateOpts.updateHold, commandState.projectUpdateOpts.projectUpdateHold = "true", "true"
			commandState.containerUpdateCmd.Flags().Lookup("tag").Changed = true
			commandState.containerUpdateCmd.Flags().Lookup("hold").Changed = true
			commandState.projectUpdateCmd.Flags().Lookup("hold").Changed = true
			_, err := captureTestStdout(func() error {
				if project {
					return commandState.projectUpdateCmd.RunE(commandState.projectUpdateCmd, []string{"acme/app"})
				}
				return commandState.containerUpdateCmd.RunE(commandState.containerUpdateCmd, []string{testContainerID})
			})
			if err != nil || posts != 1 {
				t.Fatalf("must defer target strategy to server: posts=%d err=%v", posts, err)
			}
		})
	}
}

func TestKnownReplaceConfirmationDoesNotRetryAgain(t *testing.T) {
	commandState := newCommandFixture()

	for _, yes := range []bool{false, true} {
		name := "without confirmation"
		if yes {
			name = "already confirmed"
		}
		t.Run(name, func(t *testing.T) {
			posts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					io.WriteString(w, `{"id":"`+testContainerID+`","name":"app","gpus":8,"update_strategy":"replace"}`)
					return
				}
				if strings.HasSuffix(r.URL.Path, "/update/plan") {
					writeTestUpdatePlan(t, w, r, testContainerID, "", updateStrategyReplace)
					return
				}
				posts++
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if body["confirm_downtime"] != true {
					t.Error("known replacement must be confirmed")
				}
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"code":"DOWNTIME_CONFIRMATION_REQUIRED","error":"still needs confirmation"}`)
			}))
			defer server.Close()
			configureContainerPromotionTest(commandState, t, server.URL)
			commandState.containerUpdateOpts.updateYes = yes
			_, err := captureTestStdout(func() error {
				return commandState.containerUpdateCmd.RunE(commandState.containerUpdateCmd, []string{testContainerID})
			})
			wantPosts := 0
			wantErr := "requires interactive confirmation"
			if yes {
				wantPosts, wantErr = 1, "still needs confirmation"
			}
			if posts != wantPosts || err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Fatalf("posts=%d err=%v", posts, err)
			}
		})
	}
}

func TestUpdateHostMovesRunningContainer(t *testing.T) {
	// A move is an update candidate like any other, so it is followed until
	// the candidate takes over rather than reported as finished at once.
	moveInFlight := `{"id":"` + testContainerID + `","name":"app","status":"running","current_tag":"v1","tinfoild_deployment_id":"old","host_name":"host-a",` +
		`"update_host_name":"host-b","update_deployment_id":"moved","update_tag":"v1","update_status":"deploying","update_type":"blue_green"}`
	var inFlight containerView
	if err := json.Unmarshal([]byte(moveInFlight), &inFlight); err != nil {
		t.Fatal(err)
	}
	if isTerminal(inFlight) {
		t.Fatal("a move in flight must be followed, not treated as finished")
	}
	if line := progressLine(inFlight); !strings.HasPrefix(line, "Move to host-b: ") {
		t.Fatalf("progress line = %q, want the move target", line)
	}
	done, err := followedDeploymentState(inFlight, "moved")
	if done || err != nil {
		t.Fatalf("move in flight done/err = %v/%v, want still following", done, err)
	}
	inFlight.TinfoildDeploymentID, inFlight.HostName = "moved", "host-b"
	inFlight.UpdateDeploymentID, inFlight.UpdateTag, inFlight.UpdateStatus, inFlight.UpdateHostName = "", "", "", ""
	if done, err := followedDeploymentState(inFlight, "moved"); !done || err != nil {
		t.Fatalf("finished move done/err = %v/%v, want done", done, err)
	}
	for _, tt := range []struct {
		name        string
		host        string
		withTag     bool
		withDebug   bool
		planLacks   bool
		wantErr     string
		wantPlans   int
		wantUpdates int
	}{
		{name: "moves with nothing but the host", host: "host-b", wantPlans: 2, wantUpdates: 1},
		{name: "takes a new version along", host: "host-b", withTag: true, wantPlans: 2, wantUpdates: 1},
		{name: "refuses --debug in the same command", host: "host-b", withDebug: true, wantErr: "cannot be combined with --debug"},
		{name: "refuses the host it is already on", host: "host-a", wantErr: "already on host host-a"},
		{name: "refuses a plan that does not move it", host: "host-b", planLacks: true, wantErr: "does not move the container to host-b", wantPlans: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			commandState := newCommandFixture()
			plans := 0
			var updates []map[string]any
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet:
					io.WriteString(w, `{"id":"`+testContainerID+`","name":"app","status":"running","host_name":"host-a","update_strategy":"blue_green"}`)
				case strings.HasSuffix(r.URL.Path, "/update/plan"):
					plans++
					if tt.planLacks {
						r.Body = io.NopCloser(strings.NewReader(`{}`))
					}
					writeTestUpdatePlan(t, w, r, testContainerID, "", updateStrategyBlueGreen)
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/update"):
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					updates = append(updates, body)
					io.WriteString(w, moveInFlight)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()
			configureContainerPromotionTest(commandState, t, server.URL)
			commandState.containerUpdateOpts.updateYes, commandState.waitOpts.noWait = true, true
			commandState.outputOpts.outputFormat = "table"
			commandState.containerUpdateOpts.updateHost = tt.host
			commandState.containerUpdateCmd.Flags().Lookup("host").Changed = true
			wantSent := map[string]any{"host_name": "host-b"}
			if tt.withTag {
				commandState.containerUpdateOpts.updateTag = "v2"
				commandState.containerUpdateCmd.Flags().Lookup("tag").Changed = true
				wantSent["tag"] = "v2"
			}
			if tt.withDebug {
				commandState.containerUpdateOpts.updateDebug = "true"
				commandState.containerUpdateCmd.Flags().Lookup("debug").Changed = true
			}
			var stdout []byte
			_, err := captureTestStderr(func() error {
				var err error
				stdout, err = captureTestStdout(func() error {
					return commandState.containerUpdateCmd.RunE(commandState.containerUpdateCmd, []string{testContainerID})
				})
				return err
			})
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if plans != tt.wantPlans || len(updates) != tt.wantUpdates {
				t.Fatalf("plans/updates = %d/%d, want %d/%d", plans, len(updates), tt.wantPlans, tt.wantUpdates)
			}
			if tt.wantUpdates == 1 {
				if !maps.Equal(updates[0], wantSent) {
					t.Fatalf("move sent %v, want %v", updates[0], wantSent)
				}
				if !strings.Contains(string(stdout), "Moving to:    host-b (") {
					t.Fatalf("output does not show the move: %s", stdout)
				}
			}
		})
	}
}

func TestUpdateDryRunShowsThePlanWithoutUpdating(t *testing.T) {
	for _, tt := range []struct {
		name, strategy string
		hold           bool
		wantErr        string
	}{
		{name: "plan that would run", strategy: updateStrategyBlueGreen},
		{name: "plan the real update would refuse", strategy: updateStrategyReplace, hold: true, wantErr: "holding for review is not available"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			commandState := newCommandFixture()
			plans := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet:
					io.WriteString(w, `{"id":"`+testContainerID+`","name":"app","status":"running","host_name":"host-a","update_strategy":"`+tt.strategy+`"}`)
				case strings.HasSuffix(r.URL.Path, "/update/plan"):
					plans++
					writeTestUpdatePlan(t, w, r, testContainerID, "", tt.strategy)
				default:
					t.Errorf("a dry run must not send %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()
			configureContainerPromotionTest(commandState, t, server.URL)
			commandState.outputOpts.outputFormat = "table"
			commandState.containerUpdateOpts.updateDryRun = true
			commandState.containerUpdateOpts.updateTag = "v2"
			commandState.containerUpdateCmd.Flags().Lookup("tag").Changed = true
			if tt.hold {
				commandState.containerUpdateOpts.updateHold = "true"
				commandState.containerUpdateCmd.Flags().Lookup("hold").Changed = true
			}
			stderr, err := captureTestStderr(func() error {
				_, err := captureTestStdout(func() error {
					return commandState.containerUpdateCmd.RunE(commandState.containerUpdateCmd, []string{testContainerID})
				})
				return err
			})
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if plans != 1 {
				t.Fatalf("plans = %d, want 1", plans)
			}
			if !strings.Contains(string(stderr), "Tag: v1 -> v2") {
				t.Fatalf("output lacks the plan: %s", stderr)
			}
			if sent := strings.Contains(string(stderr), "Dry run: no update was sent for app."); sent != (tt.wantErr == "") {
				t.Fatalf("dry-run notice shown = %v: %s", sent, stderr)
			}
		})
	}
}

// A controlplane that does not know the request would plan a replacement, and
// --yes would then confirm its downtime.
func TestUpdateBlueGreenRefusesAPlanThatReplaces(t *testing.T) {
	for _, tt := range []struct {
		name        string
		planned     string
		wantErr     string
		wantUpdates int
	}{
		{name: "plan starts the new version next to it", planned: updateStrategyBlueGreen, wantUpdates: 1},
		{name: "plan replaces it", planned: updateStrategyReplace, wantErr: "replaces the container instead of starting its new version next to it"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			commandState := newCommandFixture()
			var updates []map[string]any
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/containers/"+testContainerID:
					io.WriteString(w, `{"id":"`+testContainerID+`","name":"app","status":"running","gpus":4,"update_strategy":"replace"}`)
				case strings.HasSuffix(r.URL.Path, "/update/plan"):
					writeTestUpdatePlan(t, w, r, testContainerID, "", tt.planned)
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/update"):
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					updates = append(updates, body)
					io.WriteString(w, `{"id":"`+testContainerID+`","name":"app","status":"running","gpus":4,"update_deployment_id":"candidate","update_status":"deploying","update_type":"blue_green"}`)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()
			configureContainerPromotionTest(commandState, t, server.URL)
			_, err := captureTestStdout(func() error {
				return executeLifecycleCLI(commandState, t, "container", "update", testContainerID, "--tag", "v2", "--blue-green", "--yes", "--no-wait")
			})
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if len(updates) != tt.wantUpdates {
				t.Fatalf("updates = %d, want %d", len(updates), tt.wantUpdates)
			}
			if tt.wantUpdates == 1 && updates[0]["update_strategy"] != updateStrategyBlueGreen {
				t.Fatalf("update sent %v, want the blue_green strategy", updates[0])
			}
		})
	}
}

func TestRevisionIsSentUnderTheNameTheConfigSourceUses(t *testing.T) {
	for _, tt := range []struct {
		name, source, field, wantErr string
		release                      bool
		args                         []string
	}{
		{name: "registry container", source: containerSourceRegistry, field: "revision", args: []string{"container", "update", testContainerID, "--revision", "v2", "--dry-run"}},
		{name: "container built from a release", source: containerSourceRegistry, release: true, field: "tag", args: []string{"container", "update", testContainerID, "--tag", "v2", "--dry-run"}},
		{name: "GitHub container", source: containerSourceGitHub, field: "tag", args: []string{"container", "update", testContainerID, "--revision", "v2", "--dry-run"}},
		{name: "registry container with a tag", source: containerSourceRegistry, wantErr: "use --revision instead of --tag", args: []string{"container", "update", testContainerID, "--tag", "v2", "--dry-run"}},
		{name: "registry container moving to another host", source: containerSourceRegistry, field: "revision", args: []string{"container", "update", testContainerID, "--revision", "v2", "--host", "host-b", "--dry-run"}},
		{name: "registry project", source: containerSourceRegistry, field: "revision", args: []string{"project", "update", "project-1", "--revision", "v2", "--yes"}},
		{name: "GitHub project", source: containerSourceGitHub, field: "tag", args: []string{"project", "update", "project-1", "--revision", "v2", "--yes"}},
		{name: "registry project with a tag", source: containerSourceRegistry, wantErr: "use --revision instead of --tag", args: []string{"project", "update", "project-1", "--tag", "v2", "--yes"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var sent []map[string]any
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/projects"):
					io.WriteString(w, `[{"id":"project-1","repo":"acme/app","source":"`+tt.source+`"}]`)
				case r.Method == http.MethodGet:
					io.WriteString(w, `{"id":"`+testContainerID+`","name":"app","status":"running","source":"`+tt.source+`","supports_version_change":`+strconv.FormatBool(tt.release)+`,"update_strategy":"`+updateStrategyBlueGreen+`"}`)
				case strings.HasSuffix(r.URL.Path, "/update/plan"):
					data, _ := io.ReadAll(r.Body)
					var body map[string]any
					json.Unmarshal(data, &body)
					mu.Lock()
					sent = append(sent, body)
					mu.Unlock()
					r.Body = io.NopCloser(bytes.NewReader(data))
					projectID := ""
					if strings.Contains(r.URL.Path, "/projects/") {
						projectID = "project-1"
					}
					writeTestUpdatePlan(t, w, r, testContainerID, projectID, updateStrategyBlueGreen)
				default:
					var body map[string]any
					json.NewDecoder(r.Body).Decode(&body)
					mu.Lock()
					sent = append(sent, body)
					mu.Unlock()
					json.NewEncoder(w).Encode(projectUpdateResponse{Results: []projectInstanceResult{{ContainerID: testContainerID, Name: "app", Status: "updating"}}})
				}
			}))
			defer server.Close()
			out, err := consentCLIProcess(t, server.URL, tt.args...).CombinedOutput()
			mu.Lock()
			defer mu.Unlock()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(string(out), tt.wantErr) || len(sent) != 0 {
					t.Fatalf("error = %v, requests = %v, output: %s", err, sent, out)
				}
				return
			}
			if err != nil || len(sent) == 0 {
				t.Fatalf("error = %v, requests = %v, output: %s", err, sent, out)
			}
			other := map[string]string{"revision": "tag", "tag": "revision"}[tt.field]
			for _, body := range sent {
				if body[tt.field] != "v2" || body[other] != nil {
					t.Fatalf("body = %v, want only %s", body, tt.field)
				}
			}
		})
	}
}
