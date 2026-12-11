package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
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

func TestConfigPublishSendsTheFileUnderItsRevisionName(t *testing.T) {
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
			root.SetArgs(append([]string{"config", "publish", path, "--project", "acme/app", "--revision", "v1.2.3"}, test.flags...))
			require.NoError(t, root.Execute())
			require.Equal(t, []string{"POST " + configRevisionsPath}, requests)
			visibility := "public"
			if test.private {
				visibility = "private"
			}
			require.Contains(t, out.String(), "Published /acme/app/v1.2.3\nDigest:     sha256:"+digest+"\nVisibility: "+visibility+"\n")
		})
	}
}

func TestConfigPublishReportsARefusal(t *testing.T) {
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
			status := run([]string{"config", "publish", path, "--project", test.project, "--revision", "v1.2.3"}, commandDependencies{out: &out, err: &stderr})
			require.Equal(t, 1, status)
			require.Equal(t, test.requests, requests)
			require.Empty(t, out.String())
			require.Contains(t, stderr.String(), "Error: "+test.want)
		})
	}
}

func TestConfigListShowsEveryPageOfRevisions(t *testing.T) {
	const pending = `{"id":"1","name":"/acme/app/v1","digest":"` + registryConfigDigest + `","private":true,"auto_renew":true,"approved":true,"endorsement_ref":null}`
	const endorsed = `{"id":"2","name":"/acme/app/v2","digest":"` + registryConfigDigest + `","private":false,"auto_renew":true,"approved":true,"endorsement_ref":"ref","expires_at":"2999-01-08T00:00:00Z"}`
	const expired = `{"id":"4","name":"/acme/tools/v0","digest":"` + registryConfigDigest + `","private":false,"auto_renew":false,"approved":true,"endorsement_ref":"ref","expires_at":"2026-01-08T00:00:00Z"}`
	const withdrawn = `{"id":"3","name":"/acme/tools/v1","digest":"` + registryConfigDigest + `","private":true,"auto_renew":false,"approved":false,"endorsement_ref":"ref"}`
	for _, test := range []struct {
		name string
		args []string
		want []string
	}{
		{name: "the account's namespaces", want: []string{"GET " + registryEnrollmentPath + "?", "GET " + configRevisionsPath + "?prefix=%2Facme", "GET " + configRevisionsPath + "?after=%2Facme%2Fapp%2Fv2&prefix=%2Facme"}},
		{name: "one project", args: []string{"acme/app"}, want: []string{"GET " + configRevisionsPath + "?prefix=%2Facme%2Fapp", "GET " + configRevisionsPath + "?after=%2Facme%2Fapp%2Fv2&prefix=%2Facme%2Fapp"}},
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
			root.SetArgs(append([]string{"config", "list"}, test.args...))
			require.NoError(t, root.Execute())
			require.Equal(t, test.want, requests)
			require.Equal(t, "NAME            STATE      VISIBILITY  RENEWAL  EXPIRES               DIGEST\n"+
				"/acme/app/v1    pending    private     auto     -                     sha256:"+registryConfigDigest+"\n"+
				"/acme/app/v2    endorsed   public      auto     2999-01-08T00:00:00Z  sha256:"+registryConfigDigest+"\n"+
				"/acme/tools/v0  expired    public      off      2026-01-08T00:00:00Z  sha256:"+registryConfigDigest+"\n"+
				"/acme/tools/v1  withdrawn  private     off      -                     sha256:"+registryConfigDigest+"\n", out.String())

			out.Reset()
			root.SetArgs(append([]string{"config", "list", "-o", "json"}, test.args...))
			require.NoError(t, root.Execute())
			require.JSONEq(t, "["+pending+","+endorsed+","+expired+","+withdrawn+"]", out.String())
		})
	}
}
