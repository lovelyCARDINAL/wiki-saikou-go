package mwapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestActionCompatibleWarningsAndContinuation(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		check      func(*testing.T, *Response)
	}{
		{"numeric continuation", `{"continue":{"sroffset":10,"continue":"-||"},"query":{"search":[]}}`, func(t *testing.T, r *Response) {
			if r.Continue["sroffset"] != "10" || r.Continue["continue"] != "-||" {
				t.Fatalf("continue: %v", r.Continue)
			}
		}},
		{"modern warnings", `{"warnings":[{"code":"example","text":"notice","module":"search"}],"query":{}}`, func(t *testing.T, r *Response) {
			if len(r.WarningList) != 1 || r.WarningList[0].Module != "search" {
				t.Fatal("lost modern warning metadata")
			}
			var raw struct{ Warnings []map[string]any }
			if err := r.Into(&raw); err != nil || len(raw.Warnings) != 1 {
				t.Fatalf("lost warning: %v", err)
			}
		}},
		{"legacy warning object", `{"warnings":{"search":{"warnings":"notice"}},"query":{}}`, func(t *testing.T, r *Response) {
			if len(r.Warnings) != 1 {
				t.Fatal("lost legacy warning")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, tc.body) }))
			defer srv.Close()
			c := New(srv.URL+"/api.php", WithThrowOnApiError(true))
			resp, err := c.Get(context.Background(), nil)
			if err != nil {
				t.Fatalf("successful API result failed: %v", err)
			}
			if !json.Valid(resp.Raw) {
				t.Fatal("raw response lost")
			}
			tc.check(t, resp)
		})
	}
}
