/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package docker

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestAuthorizerRetriesFailedTokenFetch(t *testing.T) {
	var tokenRequests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Fail the first token request, succeed afterwards.
		if tokenRequests.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"token":"tok"}`)
	}))
	defer ts.Close()

	ctx := t.Context()
	a := NewDockerAuthorizer(WithAuthClient(ts.Client()))

	registryURL := "https://registry.example.com/v2/library/busybox/manifests/latest"
	challenge, err := http.NewRequestWithContext(ctx, http.MethodGet, registryURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header: http.Header{
			"Www-Authenticate": {fmt.Sprintf(`Bearer realm=%q,service="registry.example.com"`, ts.URL+"/token")},
		},
		Request: challenge,
	}
	if err := a.AddResponses(ctx, []*http.Response{resp}); err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, registryURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Authorize(ctx, req); err == nil {
		t.Fatal("expected first Authorize to fail")
	}

	if err := a.Authorize(ctx, req); err != nil {
		t.Fatalf("expected the failed token fetch to be retried, got: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("unexpected Authorization header %q", got)
	}
	if n := tokenRequests.Load(); n != 2 {
		t.Fatalf("expected 2 token requests, got %d", n)
	}
}
