package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestOptionsValidated(t *testing.T) {
	ctx := context.Background()
	for _, p := range []string{"Wetsign_", "wet-sign_", "1abc", "a b", "x;drop table y", "a\"", strings.Repeat("a", 41)} {
		if _, err := New(ctx, nil, Options{TablePrefix: p}); err == nil || !strings.Contains(err.Error(), "prefix") {
			t.Errorf("prefix %q: %v", p, err)
		}
		if _, err := NewCredentials(ctx, nil, Options{TablePrefix: p}); err == nil || !strings.Contains(err.Error(), "prefix") {
			t.Errorf("credentials prefix %q: %v", p, err)
		}
	}
	if _, err := New(ctx, nil, Options{Timeout: -1}); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Errorf("negative timeout: %v", err)
	}
	if _, err := New(ctx, nil, Options{TablePrefix: "ok_prefix_"}); err == nil || !strings.Contains(err.Error(), "pool") {
		t.Errorf("nil pool: %v", err)
	}
	if !identifier.MatchString(DefaultTablePrefix) {
		t.Fatal("default prefix does not validate")
	}
}
