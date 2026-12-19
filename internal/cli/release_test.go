package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeTestRegistryConfig writes a YAML config and returns its path with the
// JSON form the registry stores, encoded as a request carries it, and its digest.
func writeTestRegistryConfig(t *testing.T) (path, encoded, digest string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "tinfoil-config.yml")
	require.NoError(t, os.WriteFile(path, []byte(yamlConfigFixture(jsonConfigVersion)), 0600))
	stored := []byte(jsonConfigFixture(jsonConfigVersion))
	return path, base64.StdEncoding.EncodeToString(stored), storageHash(stored)
}

func TestReleasePublishSendsTheConfigUnderItsName(t *testing.T) {
	path, encoded, digest := writeTestRegistryConfig(t)
	for _, test := range []struct {
		name    string
		flags   []string
		want    map[string]any
		private bool
	}{
		{name: "private and renewed by default", want: map[string]any{"name": "/acme/app/v1.2.3", "config": encoded}, private: true},
		{name: "public without renewal", flags: []string{"--public", "--no-auto-renew"},
			want: map[string]any{"name": "/acme/app/v1.2.3", "config": encoded, "visibility": "public", "auto_renew": false}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests []string
			commandAPI(t, func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path)
				var body map[string]any
				if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&body)) {
					return
				}
				assert.Equal(t, test.want, body)
				w.WriteHeader(http.StatusAccepted)
				json.NewEncoder(w).Encode(map[string]any{"name": body["name"], "digest": digest, "private": test.private, "auto_renew": true, "approved": true})
			})
			var out bytes.Buffer
			root := newRootCommandWithDependencies(commandDependencies{out: &out, err: io.Discard})
			root.SetArgs(append([]string{"release", "publish", path, "--project", "acme/app", "--version", "v1.2.3"}, test.flags...))
			require.NoError(t, root.Execute())
			require.Equal(t, []string{"POST /api/config-registry/v2/revisions"}, requests)
			visibility := "public"
			if test.private {
				visibility = "private"
			}
			require.Contains(t, out.String(), "Published /acme/app/v1.2.3\nDigest:     sha256:"+digest+"\nVisibility: "+visibility+"\n")
		})
	}
}

func TestReleasePublishReportsARefusal(t *testing.T) {
	t.Setenv(envNoUpdateCheck, "1")
	path, _, _ := writeTestRegistryConfig(t)
	const unscopedKey = "config registry changes require an admin key scoped to the action"
	for _, test := range []struct {
		name, project, want string
		requests, status    int
	}{
		{name: "from the registry", project: "acme/app", want: unscopedKey, requests: 1, status: http.StatusForbidden},
		{name: "of a name without a project", project: "acme", want: `invalid config identity "/acme"`},
		{name: "of another config than the one sent", project: "acme/app", want: "the registry stored sha256:" + registryConfigDigest, requests: 1, status: http.StatusAccepted},
	} {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			commandAPI(t, func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.WriteHeader(test.status)
				if test.status == http.StatusAccepted {
					json.NewEncoder(w).Encode(map[string]any{"name": "/acme/app/v1.2.3", "digest": registryConfigDigest})
					return
				}
				json.NewEncoder(w).Encode(map[string]string{"error": unscopedKey, "code": "FORBIDDEN"})
			})
			var out, stderr bytes.Buffer
			status := run([]string{"release", "publish", path, "--project", test.project, "--version", "v1.2.3"}, commandDependencies{out: &out, err: &stderr})
			require.Equal(t, 1, status)
			require.Equal(t, test.requests, requests)
			require.Empty(t, out.String())
			require.Contains(t, stderr.String(), "Error: "+test.want)
		})
	}
}

func TestReleaseListShowsEveryPage(t *testing.T) {
	const pending = `{"id":"1","name":"/acme/app/v1","digest":"` + registryConfigDigest + `","private":true,"auto_renew":true,"approved":true,"endorsement_ref":null}`
	const endorsed = `{"id":"2","name":"/acme/app/v2","digest":"` + registryConfigDigest + `","private":false,"auto_renew":true,"approved":true,"endorsement_ref":"ref","expires_at":"2999-01-08T00:00:00Z"}`
	const expired = `{"id":"4","name":"/acme/tools/v0","digest":"` + registryConfigDigest + `","private":false,"auto_renew":false,"approved":true,"endorsement_ref":"ref","expires_at":"2026-01-08T00:00:00Z"}`
	const withdrawn = `{"id":"3","name":"/acme/tools/v1","digest":"` + registryConfigDigest + `","private":true,"auto_renew":false,"approved":false,"endorsement_ref":"ref"}`
	for _, test := range []struct {
		name string
		args []string
		want []string
	}{
		{name: "the account's namespaces", want: []string{"GET " + registryEnrollmentPath + "?", "GET " + releasesPath + "?prefix=%2Facme", "GET " + releasesPath + "?after=%2Facme%2Fapp%2Fv2&prefix=%2Facme"}},
		{name: "one project", args: []string{"acme/app"}, want: []string{"GET " + releasesPath + "?prefix=%2Facme%2Fapp", "GET " + releasesPath + "?after=%2Facme%2Fapp%2Fv2&prefix=%2Facme%2Fapp"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests []string
			commandAPI(t, func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
				switch {
				case r.URL.Path == registryEnrollmentPath:
					io.WriteString(w, `{"owner_kind":"organization","namespaces":["/acme"]}`)
				case r.URL.Query().Get("after") == "":
					io.WriteString(w, `{"revisions":[`+pending+`,`+endorsed+`],"next_after":"/acme/app/v2"}`)
				default:
					io.WriteString(w, `{"revisions":[`+expired+`,`+withdrawn+`],"next_after":null}`)
				}
			})
			var out bytes.Buffer
			root := newRootCommandWithDependencies(commandDependencies{out: &out, err: io.Discard})
			root.SetArgs(append([]string{"release", "list"}, test.args...))
			require.NoError(t, root.Execute())
			require.Equal(t, test.want, requests)
			require.Equal(t, "RELEASE         STATE      VISIBILITY  RENEWAL  EXPIRES               DIGEST\n"+
				"/acme/app/v1    pending    private     auto     -                     sha256:"+registryConfigDigest+"\n"+
				"/acme/app/v2    endorsed   public      auto     2999-01-08T00:00:00Z  sha256:"+registryConfigDigest+"\n"+
				"/acme/tools/v0  expired    public      off      2026-01-08T00:00:00Z  sha256:"+registryConfigDigest+"\n"+
				"/acme/tools/v1  withdrawn  private     off      -                     sha256:"+registryConfigDigest+"\n", out.String())

			out.Reset()
			root.SetArgs(append([]string{"release", "list", "-o", "json"}, test.args...))
			require.NoError(t, root.Execute())
			require.JSONEq(t, "["+pending+","+endorsed+","+expired+","+withdrawn+"]", out.String())
		})
	}
}

const testReleaseID = "33333333-3333-4333-8333-333333333333"

func TestReleaseRenewSwitchesTheNamedRelease(t *testing.T) {
	const earlier = `{"id":"44444444-4444-4444-8444-444444444444","name":"/acme/app/v1.2.2","digest":"` + registryConfigDigest + `","auto_renew":true}`
	const listed = `{"id":"` + testReleaseID + `","name":"/acme/app/v1.2.3","digest":"` + registryConfigDigest + `","auto_renew":%t}`
	for _, test := range []struct {
		name, want string
		flags      []string
		renew      bool
	}{
		{name: "on", renew: true, want: "Renewal of /acme/app/v1.2.3: auto\n"},
		{name: "off", flags: []string{"--off"}, want: "Renewal of /acme/app/v1.2.3: off\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			answer := fmt.Sprintf(`{"id":"`+testReleaseID+`","name":"/acme/app/v1.2.3","digest":"`+registryConfigDigest+`","private":false,"scope":"https://registry.tinfoil.sh/scopes/public","auto_renew":%t,"approved":true}`, test.renew)
			var requests []string
			commandAPI(t, func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.RequestURI())
				switch {
				case r.Method == http.MethodPatch:
					var body map[string]any
					if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&body)) {
						return
					}
					assert.Equal(t, map[string]any{"auto_renew": test.renew}, body)
					io.WriteString(w, answer)
				case r.URL.Query().Get("after") == "":
					io.WriteString(w, `{"revisions":[`+earlier+`],"next_after":"/acme/app/v1.2.2"}`)
				default:
					fmt.Fprintf(w, `{"revisions":[`+listed+`],"next_after":null}`, !test.renew)
				}
			})
			var out bytes.Buffer
			root := newRootCommandWithDependencies(commandDependencies{out: &out, err: io.Discard})
			root.SetArgs(append([]string{"release", "renew", "--project", "acme/app", "--version", "v1.2.3"}, test.flags...))
			require.NoError(t, root.Execute())
			require.Equal(t, []string{
				"GET " + releasesPath + "?prefix=%2Facme%2Fapp%2Fv1.2.3",
				"GET " + releasesPath + "?after=%2Facme%2Fapp%2Fv1.2.2&prefix=%2Facme%2Fapp%2Fv1.2.3",
				"PATCH " + releasesPath + "/" + testReleaseID,
			}, requests)
			require.Equal(t, test.want, out.String())

			out.Reset()
			root.SetArgs(append([]string{"release", "renew", "--project", "acme/app", "--version", "v1.2.3", "-o", "json"}, test.flags...))
			require.NoError(t, root.Execute())
			require.JSONEq(t, answer, out.String())
		})
	}
}

func TestReleaseRenewReportsARefusal(t *testing.T) {
	t.Setenv(envNoUpdateCheck, "1")
	const noReplica = "auto-renew requires a running replica of this revision"
	for _, test := range []struct {
		name, project, version, want string
		requests                     []string
	}{
		{name: "from the registry", project: "acme/app", version: "v1.2.3", want: noReplica, requests: []string{http.MethodGet, http.MethodPatch}},
		{name: "of a release that does not exist", project: "acme/app", version: "v1.2", want: "no release named /acme/app/v1.2; see `tinfoil release list acme/app`", requests: []string{http.MethodGet}},
		{name: "of a name without a project", project: "acme", version: "v1.2.3", want: `invalid config identity "/acme"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests []string
			commandAPI(t, func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method)
				if r.Method == http.MethodPatch {
					w.WriteHeader(http.StatusConflict)
					json.NewEncoder(w).Encode(map[string]string{"error": noReplica, "code": "CONFLICT"})
					return
				}
				io.WriteString(w, `{"revisions":[{"id":"`+testReleaseID+`","name":"/acme/app/v1.2.3"}],"next_after":null}`)
			})
			var out, stderr bytes.Buffer
			status := run([]string{"release", "renew", "--project", test.project, "--version", test.version}, commandDependencies{out: &out, err: &stderr})
			require.Equal(t, 1, status)
			require.Equal(t, test.requests, requests)
			require.Empty(t, out.String())
			require.Contains(t, stderr.String(), "Error: "+test.want+"\n")
		})
	}
}
