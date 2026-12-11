package cli

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigListShowsEveryPageOfRevisions(t *testing.T) {
	const pending = `{"id":"1","name":"/acme/app/v1","digest":"` + registryConfigDigest + `","private":true,"auto_renew":true,"approved":true,"endorsement_ref":null}`
	const endorsed = `{"id":"2","name":"/acme/app/v2","digest":"` + registryConfigDigest + `","private":false,"auto_renew":true,"approved":true,"endorsement_ref":"ref"}`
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
					io.WriteString(w, `{"revisions":[`+withdrawn+`],"next_after":null}`)
				}
			})
			var out bytes.Buffer
			root := newRootCommandWithDependencies(commandDependencies{out: &out, err: io.Discard})
			root.SetArgs(append([]string{"config", "list"}, test.args...))
			require.NoError(t, root.Execute())
			require.Equal(t, test.want, requests)
			require.Equal(t, "NAME            STATE      VISIBILITY  RENEWAL  DIGEST\n"+
				"/acme/app/v1    pending    private     auto     sha256:"+registryConfigDigest+"\n"+
				"/acme/app/v2    endorsed   public      auto     sha256:"+registryConfigDigest+"\n"+
				"/acme/tools/v1  withdrawn  private     off      sha256:"+registryConfigDigest+"\n", out.String())

			out.Reset()
			root.SetArgs(append([]string{"config", "list", "-o", "json"}, test.args...))
			require.NoError(t, root.Execute())
			require.JSONEq(t, "["+pending+","+endorsed+","+withdrawn+"]", out.String())
		})
	}
}
