package hcaptcha

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

var now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func source(t *testing.T, siteKey, reply string) *Source {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/siteverify" || r.Method != http.MethodPost || r.PostFormValue("sitekey") != siteKey || r.PostFormValue("remoteip") != "" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	s, err := New(Config{Secret: "s3cret", SiteKey: siteKey, Hostnames: []string{"portal.example"},
		Endpoint: srv.URL + "/siteverify", Now: func() time.Time { return now }})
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

func TestWithoutAScoreItIsPassOrFail(t *testing.T) {
	s := source(t, "site-1", `{"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T09:59:50.000000Z","credit":false}`)
	if n, why := ask(s); n != 0 || len(why) != 0 {
		t.Fatalf("pass: %d %v", n, why)
	}
	for reply, want := range map[string]string{
		`{"success":false,"error-codes":["sitekey-secret-mismatch"]}`:                        "rejected",
		`{"success":true,"hostname":"not-provided","challenge_ts":"2026-12-15T09:59:50Z"}`:   "wrong_hostname",
		`{"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T09:50:00Z"}`: "stale",
	} {
		if n, why := ask(source(t, "", reply)); n != 100 || len(why) != 1 || why[0] != want {
			t.Errorf("%s: %d %v, want 100 [%s]", reply, n, why, want)
		}
	}
}

func TestAnEnterpriseScoreIsARiskScore(t *testing.T) {
	// hCaptcha's score runs the other way from reCAPTCHA's: 0.0 is no risk, 1.0 a confirmed threat.
	for _, c := range []struct {
		score string
		want  int
	}{{"0.0", 0}, {"0.1", 10}, {"0.75", 75}, {"1.0", 100}} {
		s := source(t, "", `{"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T09:59:50Z","score":`+c.score+`,"score_reason":["x"]}`)
		if n, why := ask(s); n != c.want || len(why) != 0 {
			t.Errorf("score %s: %d %v, want %d", c.score, n, why, c.want)
		}
	}
	if n, why := ask(source(t, "", `{"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T09:59:50Z","score":7}`)); n != 100 || why[0] != "bad_score" {
		t.Fatalf("out-of-range score: %d %v", n, why)
	}
	if s := source(t, "", `{}`); s.Name() != "hcaptcha" {
		t.Fatal(s.Name())
	}
}
