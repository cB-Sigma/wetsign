package otp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/cB-Sigma/wetsign/httpsig"
)

// Tag is the purpose tag of the HTTP sender's request signatures.
const Tag = "wetsign-otp"

// HTTPSender is the bring-your-own message contract described in the package doc: one signed POST of
// {"to", "text", "ref"} to URL; any 2xx is accepted, anything else is an error.
type HTTPSender struct {
	// URL of the adopter's bridge to its message provider. https is required unless the host is loopback.
	URL string
	// Key signs every request. Required. Use the gate's hop key so the bridge can fetch it from the keys endpoint.
	Key *httpsig.Key
	// Timeout bounds one call. Default 10 seconds.
	Timeout time.Duration
	Client  *http.Client
	// Now is the clock for the signature. For tests.
	Now func() time.Time
}

func (h *HTTPSender) check() error {
	if h.Key == nil || len(h.Key.Private) == 0 || h.Key.ID == "" {
		return errors.New("wetsign otp: HTTP sender needs a signing key")
	}
	u, err := url.Parse(h.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("wetsign otp: HTTP sender URL is not usable")
	}
	loopbackHTTP := u.Scheme == "http" && loopback(u.Hostname())
	if u.Scheme != "https" && !loopbackHTTP {
		return errors.New("wetsign otp: HTTP sender URL must be https (or http on a loopback address)")
	}
	return nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type refKey struct{}

func withRef(ctx context.Context, ref string) context.Context {
	return context.WithValue(ctx, refKey{}, ref)
}

// MessageRef returns the short reference of the message being sent, for a Sender that wants to pass it on to its
// provider. It is the same reference the message text and the page show.
func MessageRef(ctx context.Context) string {
	s, _ := ctx.Value(refKey{}).(string)
	return s
}

// Send posts one message. Errors never quote the request: it contains the code.
func (h *HTTPSender) Send(ctx context.Context, to Recipient, text string) error {
	if err := h.check(); err != nil {
		return err
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	client := h.Client
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	body, err := json.Marshal(struct {
		To   string `json:"to"`
		Text string `json:"text"`
		Ref  string `json:"ref"`
	}{to.Phone, text, MessageRef(ctx)})
	if err != nil {
		return errors.New("otp sender: cannot encode the message")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("otp sender: cannot build the request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Digest", httpsig.ContentDigest(body))
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	if err := httpsig.Sign(req, h.Key.Private, httpsig.Params{
		Components: []string{"@method", "@authority", "@path", "content-digest", "content-type"},
		Created:    now(), KeyID: h.Key.ID, Nonce: b64.EncodeToString(nonce), Tag: Tag,
	}); err != nil {
		return errors.New("otp sender: cannot sign the request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("otp sender: the provider did not answer")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("otp sender: HTTP %d", resp.StatusCode)
	}
	return nil
}
