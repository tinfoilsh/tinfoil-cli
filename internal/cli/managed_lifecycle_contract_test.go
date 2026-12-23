package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPerimeterAutoStop(t *testing.T) {
	var writes []bool
	commandAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/auth/context":
			json.NewEncoder(w).Encode(authContext{ContextType: "personal", UserID: "owner"})
		case "GET /api/containers/" + testContainerID:
			json.NewEncoder(w).Encode(map[string]any{
				"id": testContainerID, "name": "gateway", "repo": monitorRepo, "clerk_user_id": "owner",
				"auto_stop": map[string]any{"enabled": true, "after_hours": 24, "stops_at": "2026-12-25T10:00:00Z"},
			})
		case "PUT /api/monitors/" + testContainerID + "/auto-stop":
			var body map[string]bool
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 1 {
				t.Errorf("invalid setting: %v, %v", body, err)
				http.Error(w, "invalid", http.StatusBadRequest)
				return
			}
			enabled, ok := body["enabled"]
			if !ok {
				t.Error("missing enabled")
			}
			writes = append(writes, enabled)
			json.NewEncoder(w).Encode(map[string]any{"enabled": enabled, "after_hours": 24})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		root := newRootCommandWithDependencies(commandDependencies{out: &out, err: io.Discard})
		root.SetArgs(append([]string{"perimeter", "auto-stop", testContainerID}, args...))
		require.NoError(t, root.Execute())
		return out.String()
	}
	require.Contains(t, run(), "scheduled for 2026-12-25T10:00:00Z")
	require.Empty(t, writes)
	require.Contains(t, run("off"), "off (compute charges continue while running)")
	require.JSONEq(t, `{"enabled":true,"after_hours":24}`, run("on", "-o", "json"))
	require.Equal(t, []bool{false, true}, writes)
}

func TestMonitorDeletionPreservesRemoteAndLocalFailureOrdering(t *testing.T) {
	const sandboxID = "11111111-1111-4111-8111-111111111111"
	for _, test := range []struct {
		name          string
		remoteStatus  int
		brokenProfile bool
		wantError     string
	}{
		{"remote failure", http.StatusServiceUnavailable, false, "temporarily unavailable"},
		{"local cleanup failure", http.StatusNoContent, true, "deleted Perimeter mon and its bunkers work, but"},
	} {
		t.Run(test.name, func(t *testing.T) {
			monitor := containerView{ID: testContainerID, Name: "mon", Repo: monitorRepo, ClerkUserID: "owner"}
			policy := sandboxNetworkPolicy(monitor.ID)
			sandbox := containerView{ID: sandboxID, Name: "work", Repo: defaultSandboxRepo, ClerkUserID: "owner", NetworkPolicy: &policy}
			deleted := false
			managedTestAPI(newCommandFixture(), t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /api/auth/context":
					json.NewEncoder(w).Encode(authContext{ContextType: "personal", UserID: "owner"})
				case "GET /api/containers/" + monitor.ID:
					json.NewEncoder(w).Encode(monitor)
				case "GET /api/containers":
					json.NewEncoder(w).Encode([]containerView{sandbox})
				case "DELETE /api/monitors/" + monitor.ID:
					deleted = true
					w.WriteHeader(test.remoteStatus)
					if test.remoteStatus != http.StatusNoContent {
						w.Write([]byte(`{"error":"temporarily unavailable"}`))
					}
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			})
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			profiles := filepath.Join(home, ".ssh", "tinfoil")
			require.NoError(t, os.MkdirAll(profiles, storageDirMode))
			profile := filepath.Join(profiles, sandbox.Name+".conf")
			marker := []byte("# tinfoil-resource: " + os.Getenv(envCPURL) + "//owner/" + sandbox.ID + "\n")
			if test.brokenProfile {
				require.NoError(t, os.Mkdir(profile, storageDirMode))
			} else {
				require.NoError(t, os.WriteFile(profile, marker, storageFileMode))
			}
			pins := filepath.Join(profiles, sandbox.Name+".known_hosts")
			require.NoError(t, os.WriteFile(pins, []byte("saved pin\n"), storageFileMode))
			var out, diagnostic bytes.Buffer
			cmd := newMonitorDeleteCmd(testScopeClient)
			cmd.SetOut(&out)
			cmd.SetErr(&diagnostic)
			require.NoError(t, cmd.Flags().Set("yes", "true"))

			err := cmd.RunE(cmd, []string{monitor.ID})
			require.ErrorContains(t, err, test.wantError)
			require.True(t, deleted)
			require.Empty(t, out.String())
			retainedPins, err := os.ReadFile(pins)
			require.NoError(t, err)
			require.Equal(t, "saved pin\n", string(retainedPins))
			if !test.brokenProfile {
				retained, err := os.ReadFile(profile)
				require.NoError(t, err)
				require.Equal(t, marker, retained)
			}
		})
	}
}

func TestMonitorDeletionWithoutConfirmationDoesNotMutate(t *testing.T) {
	monitor := containerView{ID: testContainerID, Name: "mon", Repo: monitorRepo, ClerkUserID: "owner"}
	mutations := 0
	managedTestAPI(newCommandFixture(), t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/auth/context":
			json.NewEncoder(w).Encode(authContext{ContextType: "personal", UserID: "owner"})
		case "GET /api/containers/" + monitor.ID:
			json.NewEncoder(w).Encode(monitor)
		case "GET /api/containers":
			json.NewEncoder(w).Encode([]containerView{})
		default:
			mutations++
			http.Error(w, "unexpected mutation", http.StatusInternalServerError)
		}
	})
	input, err := os.Open(os.DevNull)
	require.NoError(t, err)
	t.Cleanup(func() { input.Close() })
	previous := os.Stdin
	os.Stdin = input
	t.Cleanup(func() { os.Stdin = previous })
	var out, diagnostic bytes.Buffer
	cmd := newMonitorDeleteCmd(testScopeClient)
	cmd.SetOut(&out)
	cmd.SetErr(&diagnostic)

	require.ErrorContains(t, cmd.RunE(cmd, []string{monitor.ID}), "--yes")
	require.Zero(t, mutations)
	require.Empty(t, out.String())
	require.Contains(t, diagnostic.String(), "permanently deletes the Perimeter and all of its data")
}
