package docker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

func TestUpdateRestartPolicy_SendsJSONBody(t *testing.T) {
	var gotPath, gotCT string
	var body struct{ RestartPolicy RestartPolicy }
	c, srv := newTestClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotCT = r.Method+" "+r.URL.Path, r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"Warnings":[]}`))
	}))
	defer srv.Close()
	if err := c.UpdateRestartPolicy(context.Background(), "abc", RestartPolicy{Name: "on-failure", MaximumRetryCount: 3}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "POST /containers/abc/update" || gotCT != "application/json" {
		t.Fatalf("request %q content-type %q", gotPath, gotCT)
	}
	if body.RestartPolicy.Name != "on-failure" || body.RestartPolicy.MaximumRetryCount != 3 {
		t.Fatalf("body %+v", body)
	}
}

func TestUpdateRestartPolicy_ErrorStatus(t *testing.T) {
	c, srv := newTestClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"No such container: abc"}`))
	}))
	defer srv.Close()
	if err := c.UpdateRestartPolicy(context.Background(), "abc", RestartPolicyNone); err == nil {
		t.Fatal("want an error on 404")
	}
}

func TestContainerInspect_RestartPolicy(t *testing.T) {
	cases := map[string]string{
		`{"RestartPolicy":{"Name":"always","MaximumRetryCount":0}}`: "always",
		`{"Binds":[]}`: "",
		`not json`:     "",
	}
	for hc, want := range cases {
		got := (&ContainerInspect{HostConfig: json.RawMessage(hc)}).RestartPolicy()
		if got.Name != want {
			t.Errorf("%s: got %q want %q", hc, got.Name, want)
		}
		if (want == "" || want == "no") != got.IsNone() {
			t.Errorf("%s: IsNone = %v", hc, got.IsNone())
		}
	}
}
