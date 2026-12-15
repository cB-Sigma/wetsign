package recaptcha

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

var now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func source(t *testing.T, reply string) *Source {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/recaptcha/api/siteverify" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	s, err := New(Config{Secret: "s3cret", Hostnames: []string{"portal.example"}, Action: "pay",
		Endpoint: srv.URL + "/recaptcha/api/siteverify", Now: func() time.Time { return now }})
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

func TestTheScoreIsTurnedRoundAndScaled(t *testing.T) {
	for _, c := range []struct {
		score string
		want  int
	}{{"1.0", 0}, {"0.9", 10}, {"0.5", 50}, {"0.3", 70}, {"0.0", 100}} {
		s := source(t, `{"success":true,"score":`+c.score+`,"action":"pay","hostname":"portal.example","challenge_ts":"2026-12-15T09:59:50Z"}`)
		if n, why := ask(s); n != c.want || len(why) != 0 {
			t.Errorf("score %s: %d %v, want %d", c.score, n, why, c.want)
		}
	}
}

func TestAReplyWithoutAScoreIsRefused(t *testing.T) {
	// A v2 key answers without a score: it says nothing about how human the request looked.
	s := source(t, `{"success":true,"action":"pay","hostname":"portal.example","challenge_ts":"2026-12-15T09:59:50Z"}`)
	if n, why := ask(s); n != 100 || len(why) != 1 || why[0] != "bad_score" {
		t.Fatalf("%d %v", n, why)
	}
}

func TestFailuresAreAFullScoreWithAFixedReason(t *testing.T) {
	for reply, want := range map[string]string{
		`{"success":false,"error-codes":["timeout-or-duplicate"]}`:                                                        "rejected",
		`{"success":true,"score":0.9,"action":"login","hostname":"portal.example","challenge_ts":"2026-12-15T09:59:50Z"}`: "wrong_action",
		`{"success":true,"score":0.9,"action":"pay","hostname":"evil.example","challenge_ts":"2026-12-15T09:59:50Z"}`:     "wrong_hostname",
		`{"success":true,"score":0.9,"action":"pay","hostname":"portal.example","challenge_ts":"2026-12-15T09:50:00Z"}`:   "stale",
		`not json`: "unavailable",
	} {
		n, why := ask(source(t, reply))
		if n != 100 || len(why) != 1 || why[0] != want {
			t.Errorf("%s: %d %v, want 100 [%s]", reply, n, why, want)
		}
		if strings.Contains(strings.Join(why, ","), "timeout-or-duplicate") {
			t.Errorf("the provider's text reached the reasons")
		}
	}
	s := source(t, `{}`)
	n, why, err := s.Score(context.Background(), httptest.NewRequest("POST", "/pay", nil), "alice")
	if err != nil || n != 100 || why[0] != "missing_token" {
		t.Fatalf("no token: %d %v %v", n, why, err)
	}
}

func TestDefaults(t *testing.T) {
	if _, err := New(Config{Hostnames: []string{"portal.example"}}); err == nil {
		t.Fatal("no secret accepted")
	}
	s, err := New(Config{Secret: "x", Hostnames: []string{"portal.example"}})
	if err != nil || s.Name() != "recaptcha" {
		t.Fatal(err)
	}
}
