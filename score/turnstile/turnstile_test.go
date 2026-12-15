package turnstile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

var now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func source(t *testing.T, reply string) *Source {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/turnstile/v0/siteverify" || r.Method != http.MethodPost || r.PostFormValue("remoteip") != "" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	s, err := New(Config{Secret: "s3cret", Hostnames: []string{"portal.example"}, Action: "pay",
		Endpoint: srv.URL + "/turnstile/v0/siteverify", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ask(s *Source) (int, []string) {
	r := httptest.NewRequest("POST", "http://portal.example/pay", nil)
	r.Header.Set(gate.HeaderCaptcha, "tok")
	n, why, err := s.Score(context.Background(), r, "alice")
	if err != nil {
		panic(err)
	}
	return n, why
}

func TestPassOrFail(t *testing.T) {
	s := source(t, `{"success":true,"action":"pay","hostname":"portal.example","challenge_ts":"2026-12-15T09:59:50.123Z","cdata":"","metadata":{}}`)
	if n, why := ask(s); n != 0 || len(why) != 0 {
		t.Fatalf("pass: %d %v", n, why)
	}
	for reply, want := range map[string]string{
		`{"success":false,"error-codes":["invalid-input-response"]}`:                                              "rejected",
		`{"success":true,"action":"login","hostname":"portal.example","challenge_ts":"2026-12-15T09:59:50.123Z"}`: "wrong_action",
		`{"success":true,"action":"pay","hostname":"other.example","challenge_ts":"2026-12-15T09:59:50.123Z"}`:    "wrong_hostname",
		`{"success":true,"action":"pay","hostname":"portal.example","challenge_ts":"2026-12-15T09:56:00Z"}`:       "stale",
		`{"success":true,"action":"pay","hostname":"portal.example"}`:                                             "stale",
	} {
		if n, why := ask(source(t, reply)); n != 100 || len(why) != 1 || why[0] != want {
			t.Errorf("%s: %d %v, want 100 [%s]", reply, n, why, want)
		}
	}
	if s.Name() != "turnstile" {
		t.Fatal(s.Name())
	}
}
