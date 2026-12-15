// Package config reads the wetsign server's YAML configuration and builds the gate from it. Every integration
// is its own section and is off until that section is present; a section that is present but incomplete is an
// error at start-up, never a half-enabled integration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wetsign/summary"
)

// Duration reads "90s", "3m", "24h".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: %q is not a duration", n.Line, s)
	}
	*d = Duration(v)
	return nil
}

// File is the configuration file.
type File struct {
	// Site names the requester in every approval. Required.
	Site string `yaml:"site"`
	// Mode is "proxy" (the gate is the reverse proxy in front of the application), "authorizer" (Envoy or
	// Traefik consult the gate) or "engine" (a library in another language starts the gate next to the
	// application and asks it over the loopback interface). Required.
	Mode string `yaml:"mode"`
	// EngineSecret is the engine's shared secret. It is never read from the file: the library that starts the
	// engine passes it in the environment.
	EngineSecret string `yaml:"-"`
	Listen       string `yaml:"listen"`
	// Origins are the origins the site's pages are served from. Required.
	Origins []string `yaml:"origins"`
	// Prefix is the public path of the gate's own endpoints. Default "/.wetsign/".
	Prefix string `yaml:"prefix"`

	Upstream     string `yaml:"upstream"`
	PreserveHost bool   `yaml:"preserve_host"`
	Authorizer   *struct {
		Dialect    string `yaml:"dialect"`
		PathPrefix string `yaml:"path_prefix"`
		// Listen is a separate address for the check endpoint, so that only the proxy can reach it. Required.
		Listen string `yaml:"listen"`
	} `yaml:"authorizer"`

	Identity Identity `yaml:"identity"`
	Routes   []Route  `yaml:"routes"`

	ChallengeTTL Duration `yaml:"challenge_ttl"`
	RedeemWindow Duration `yaml:"redeem_window"`
	MaxBody      int64    `yaml:"max_body"`
	MaxPerMinute int      `yaml:"max_per_minute"`

	Approvers Approvers `yaml:"approvers"`
	// Caps lowers an approver's maximum tier by its ID. It cannot raise one.
	Caps map[string]int `yaml:"caps"`

	State    *State    `yaml:"state"`
	Receipts *Receipts `yaml:"receipts"`
	// HopKeyFile is the Ed25519 key (PKCS#8 PEM) that signs what the gate sends to the application, to a
	// bring-your-own approver and to audit webhooks. Without it a key is generated at start.
	HopKeyFile string  `yaml:"hop_key_file"`
	Audit      *Audit  `yaml:"audit"`
	Policy     *Policy `yaml:"policy"`
	// Score says what decides whether a request "looks automated" on routes with when: suspected.
	Score *Score `yaml:"score"`
}

// Score configures the scores behind when: suspected. Experimental.
type Score struct {
	// Builtin is the gate's own reading of what the page observed (the Wetsign-Evidence header). On unless set
	// to false; with false, at least one source is required.
	Builtin *bool `yaml:"builtin"`
	// Sources are CAPTCHA services the adopter already runs. Each is asked, and the worst score stands.
	Sources []ScoreSource `yaml:"sources"`
}

// ScoreSource is one CAPTCHA service. The page sends the service's token in the Wetsign-Captcha header.
type ScoreSource struct {
	// Type is recaptcha (v3), turnstile or hcaptcha.
	Type string `yaml:"type"`
	// The secret key: exactly one of a file that holds it or the name of an environment variable that does.
	SecretFile string `yaml:"secret_file"`
	SecretEnv  string `yaml:"secret_env"`
	// Hostnames the token may have been solved on. Required.
	Hostnames []string `yaml:"hostnames"`
	// Action, when set, must equal the action the service reports.
	Action string `yaml:"action"`
	// SiteKey is hCaptcha's site key, sent so hCaptcha refuses a token from another site. hcaptcha only.
	SiteKey string `yaml:"site_key"`
	// Endpoint replaces the service's siteverify URL: a regional endpoint (Turnstile's for mainland China), or a
	// local fake in tests. It must be https, except on the loopback interface. Default: the service's own.
	Endpoint string `yaml:"endpoint"`
	// MaxAge is how long ago the challenge may have been solved. Default 2m.
	MaxAge  Duration `yaml:"max_age"`
	Timeout Duration `yaml:"timeout"`
}

type Identity struct {
	Header *struct {
		Subject  string `yaml:"subject"`
		AuthTime string `yaml:"auth_time"`
	} `yaml:"header"`
	Endpoint *struct {
		URL           string   `yaml:"url"`
		Forward       []string `yaml:"forward"`
		SubjectField  string   `yaml:"subject_field"`
		AuthTimeField string   `yaml:"auth_time_field"`
		Timeout       Duration `yaml:"timeout"`
	} `yaml:"endpoint"`
}

type Route struct {
	Match              string `yaml:"match"`
	Tier               int    `yaml:"tier"`
	VerifiedSeparation bool   `yaml:"verified_separation"`
	// Message, Risk, Fields and AllowUnshownBody say how the action reads to a person: see summary.Template.
	summary.Template `yaml:",inline"`
	// BindHeaders names request headers that are part of the action: stored, compared on the retry and forwarded
	// from the stored copy. List every header the application reads to decide what it acts on.
	BindHeaders []string `yaml:"bind_headers"`
	// When is "always" (the default: every request needs an approval) or "suspected" (only requests that look
	// automated are asked). "suspected" rests on what the page reports and can be fooled by a determined
	// attacker: use "always" where a miss is not acceptable.
	When string `yaml:"when"`
	// Threshold is the score, from 1 to 100, at or above which a "suspected" route asks. Default 50.
	Threshold int `yaml:"threshold"`
}

type Approvers struct {
	Builtin *Builtin `yaml:"builtin"`
	OIDC    []OIDC   `yaml:"oidc"`
	Duo     *Duo     `yaml:"duo"`
	BYO     []BYO    `yaml:"byo"`
}

type Builtin struct {
	RPID        string `yaml:"rp_id"`
	RPName      string `yaml:"rp_name"`
	PhoneOrigin string `yaml:"phone_origin"`
	// Passkey and Phone default to on; set false to switch a mode off.
	Passkey  *bool    `yaml:"passkey"`
	Phone    *bool    `yaml:"phone"`
	CoolDown Duration `yaml:"cool_down"`
	// NoCoolDown lets a newly added credential approve at once. For demos and local trials only: with it, a
	// session that can add a credential can approve with it straight away.
	NoCoolDown   bool     `yaml:"no_cool_down"`
	FreshSignIn  Duration `yaml:"fresh_sign_in"`
	HardwareKeys *struct {
		RootsFile               string   `yaml:"roots_file"`
		AAGUIDs                 []string `yaml:"aaguids"`
		RequireUserVerification bool     `yaml:"require_user_verification"`
	} `yaml:"hardware_keys"`
	RefusePhoneInSignedInBrowser bool `yaml:"refuse_phone_in_signed_in_browser"`
	// Credentials is where enrolled public keys are kept: "memory" (default, lost on restart), "file" with
	// credentials_file, or "postgres" (uses state.postgres).
	Credentials     string `yaml:"credentials"`
	CredentialsFile string `yaml:"credentials_file"`
}

type OIDC struct {
	ID               string   `yaml:"id"`
	Label            string   `yaml:"label"`
	Issuer           string   `yaml:"issuer"`
	ClientID         string   `yaml:"client_id"`
	ClientSecretFile string   `yaml:"client_secret_file"`
	Scopes           []string `yaml:"scopes"`
	ACRValues        []string `yaml:"acr_values"`
	ACRClaim         string   `yaml:"acr_claim"`
	AcceptAMR        []string `yaml:"accept_amr"`
	SubjectClaim     string   `yaml:"subject_claim"`
	// Pinned is the operator's assertion that acr_values at the identity provider mean a hardware key or a phone
	// factor. Only with it, and with acr_values, does the adapter reach tier 2, and the receipt says "asserted".
	Pinned  bool     `yaml:"pinned"`
	PAR     string   `yaml:"par"`
	Timeout Duration `yaml:"timeout"`
}

type Duo struct {
	ID             string   `yaml:"id"`
	APIHost        string   `yaml:"api_host"`
	IntegrationKey string   `yaml:"integration_key"`
	SecretKeyFile  string   `yaml:"secret_key_file"`
	Timeout        Duration `yaml:"timeout"`
}

type BYO struct {
	ID                       string   `yaml:"id"`
	Label                    string   `yaml:"label"`
	URL                      string   `yaml:"url"`
	Tier                     int      `yaml:"tier"`
	VerifyKey                string   `yaml:"verify_key"` // base64url Ed25519 public key
	RequireDifferentApprover bool     `yaml:"require_different_approver"`
	Timeout                  Duration `yaml:"timeout"`
}

type State struct {
	Redis *struct {
		Address      string `yaml:"address"`
		Username     string `yaml:"username"`
		PasswordFile string `yaml:"password_file"`
		DB           int    `yaml:"db"`
		TLS          bool   `yaml:"tls"`
		KeyPrefix    string `yaml:"key_prefix"`
	} `yaml:"redis"`
	Postgres *struct {
		// DSNFile holds the connection string, so that the password is not in this file.
		DSNFile string `yaml:"dsn_file"`
		DSN     string `yaml:"dsn"`
		Prefix  string `yaml:"table_prefix"`
	} `yaml:"postgres"`
}

type Receipts struct {
	Issuer  string `yaml:"issuer"`
	KeyFile string `yaml:"key_file"`
	Transit *struct {
		Address   string   `yaml:"address"`
		Mount     string   `yaml:"mount"`
		Key       string   `yaml:"key"`
		TokenFile string   `yaml:"token_file"`
		Namespace string   `yaml:"namespace"`
		Timeout   Duration `yaml:"timeout"`
	} `yaml:"transit"`
}

type Audit struct {
	// Stdout is on unless set to false.
	Stdout  *bool `yaml:"stdout"`
	Webhook *struct {
		URL     string   `yaml:"url"`
		Timeout Duration `yaml:"timeout"`
	} `yaml:"webhook"`
}

type Policy struct {
	AuthZEN *struct {
		URL       string   `yaml:"url"`
		TokenFile string   `yaml:"token_file"`
		Timeout   Duration `yaml:"timeout"`
	} `yaml:"authzen"`
	OPA *struct {
		URL       string   `yaml:"url"`
		Path      string   `yaml:"path"`
		TokenFile string   `yaml:"token_file"`
		Timeout   Duration `yaml:"timeout"`
	} `yaml:"opa"`
}

// Load reads and checks a configuration file. Unknown keys are errors: a misspelt setting must not silently
// leave an integration off.
func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is the configuration file the operator passes on the command line
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse reads a configuration document.
func Parse(raw []byte) (*File, error) {
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	var errs []error
	need := func(ok bool, msg string) {
		if !ok {
			errs = append(errs, errors.New(msg))
		}
	}
	need(f.Site != "", "site is required: it names the requester in every approval")
	need(f.Mode == "proxy" || f.Mode == "authorizer" || f.Mode == "engine", "mode must be proxy, authorizer or engine")
	need(len(f.Origins) > 0, "origins is required")
	if f.Mode == "engine" {
		// The application's own code tells the engine who is signed in and which requests are protected.
		need(f.Identity.Header == nil && f.Identity.Endpoint == nil, "identity does not belong in engine mode: the library passes it")
		need(len(f.Routes) == 0, "routes do not belong in engine mode: the application's middleware names them")
		need(f.Upstream == "" && f.Authorizer == nil, "upstream and authorizer do not belong in engine mode")
	} else {
		need((f.Identity.Header != nil) != (f.Identity.Endpoint != nil), "identity needs exactly one of header or endpoint: the gate has no users of its own")
	}
	if f.Mode == "proxy" {
		need(f.Upstream != "", "upstream is required in proxy mode")
		need(f.Authorizer == nil, "authorizer settings do not belong in proxy mode")
	}
	if f.Mode == "authorizer" {
		need(f.Authorizer != nil && f.Authorizer.Listen != "", "authorizer.listen is required in authorizer mode: the check endpoint must be reachable by the proxy only")
		need(f.Upstream == "", "upstream does not belong in authorizer mode")
	}
	for i, r := range f.Routes {
		need(r.Tier >= 1 && r.Tier <= 3, fmt.Sprintf("routes[%d] (%s): tier must be 1, 2 or 3", i, r.Match))
		need(r.When == "" || r.When == "always" || r.When == "suspected", fmt.Sprintf("routes[%d] (%s): when must be always or suspected", i, r.Match))
		need(r.Threshold >= 0 && r.Threshold <= 100, fmt.Sprintf("routes[%d] (%s): threshold must be from 1 to 100", i, r.Match))
	}
	if b := f.Approvers.Builtin; b != nil {
		need(b.RPID != "", "approvers.builtin.rp_id is required")
		need(b.Credentials == "" || b.Credentials == "memory" || b.Credentials == "file" || b.Credentials == "postgres", "approvers.builtin.credentials must be memory, file or postgres")
		need(b.Credentials != "file" || b.CredentialsFile != "", "approvers.builtin.credentials_file is required with credentials: file")
		need(b.Credentials != "postgres" || (f.State != nil && f.State.Postgres != nil), "approvers.builtin.credentials: postgres needs state.postgres")
	}
	if s := f.State; s != nil {
		need((s.Redis != nil) != (s.Postgres != nil) || (s.Postgres != nil && f.Approvers.Builtin != nil && f.Approvers.Builtin.Credentials == "postgres"),
			"state needs one of redis or postgres (postgres may be listed beside redis only to hold the built-in approver's credentials)")
	}
	if r := f.Receipts; r != nil {
		need(r.KeyFile == "" || r.Transit == nil, "receipts takes key_file or transit, not both")
	}
	if p := f.Policy; p != nil {
		need((p.AuthZEN != nil) != (p.OPA != nil), "policy needs exactly one of authzen or opa")
	}
	if sc := f.Score; sc != nil {
		need(sc.Builtin == nil || *sc.Builtin || len(sc.Sources) > 0, "score.builtin: false needs at least one of score.sources, or nothing could ever pass")
		for i, src := range sc.Sources {
			at := fmt.Sprintf("score.sources[%d]", i)
			need(src.Type == "recaptcha" || src.Type == "turnstile" || src.Type == "hcaptcha", at+": type must be recaptcha, turnstile or hcaptcha")
			need((src.SecretFile != "") != (src.SecretEnv != ""), at+": exactly one of secret_file or secret_env is required")
			need(len(src.Hostnames) > 0, at+": hostnames is required: a token solved on another site must not count")
			for _, h := range src.Hostnames {
				need(h != "" && !strings.ContainsAny(h, "/:@ "), at+": hostnames must be plain host names, such as portal.example")
			}
			need(src.SiteKey == "" || src.Type == "hcaptcha", at+": site_key applies to hcaptcha only")
			need(src.Action == "" || src.Type != "hcaptcha", at+": action does not apply to hcaptcha, which reports none")
			need(src.MaxAge >= 0 && src.Timeout >= 0, at+": max_age and timeout cannot be negative")
		}
	}
	for id, t := range f.Caps {
		need(t >= 1 && t <= 3, fmt.Sprintf("caps.%s must be 1, 2 or 3", id))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("configuration:\n%w", err)
	}
	return &f, nil
}
