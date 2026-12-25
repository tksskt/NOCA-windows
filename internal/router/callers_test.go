// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestRequireCallersAcceptsOnlyRegisteredKeys(t *testing.T) {
	t.Setenv("NOCA_CREDENTIAL_ROOT", t.TempDir())
	proxy := NewProxy(Config{})
	proxy.RequireCallers()
	request := func(method, path, authorization string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(`{"model":"`+ProbeModelID+`"}`))
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		return w.Code
	}
	const chat = "/v1/chat/completions"
	if code := request(http.MethodPost, chat, "Bearer dummy"); code != http.StatusUnauthorized {
		t.Fatalf("no callers yet: %d", code)
	}
	first, err := RegisterCaller("one")
	if err != nil {
		t.Fatal(err)
	}
	second, err := RegisterCaller("two")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(callersPath())
	if err != nil || strings.Contains(string(stored), first) {
		t.Fatalf("the key itself is stored, err=%v", err)
	}
	for authorization, want := range map[string]int{
		"Bearer " + first: http.StatusOK, "Bearer " + second: http.StatusOK,
		"": http.StatusUnauthorized, "Bearer ": http.StatusUnauthorized, first: http.StatusUnauthorized,
		"Bearer " + hashCallerKey(first): http.StatusUnauthorized,
	} {
		if code := request(http.MethodPost, chat, authorization); code != want {
			t.Errorf("%.12q: %d, want %d", authorization, code, want)
		}
	}
	if code := request(http.MethodGet, "/health", ""); code != http.StatusOK {
		t.Errorf("health: %d", code)
	}
	if err := RevokeCaller("one"); err != nil {
		t.Fatal(err)
	}
	if one, two := request(http.MethodPost, chat, "Bearer "+first), request(http.MethodPost, chat, "Bearer "+second); one != http.StatusUnauthorized || two != http.StatusOK {
		t.Errorf("after revocation: %d and %d", one, two)
	}
	if err := os.WriteFile(callersPath(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := request(http.MethodPost, chat, "Bearer "+second); code != http.StatusUnauthorized {
		t.Errorf("damaged list: %d", code)
	}
}
