# Quick start

Three steps: run the demo to see the flow, put `wetsign proxy` in front of an application with a YAML file, then,
for a Go application, protect a route in code.

!!! tip "Using Node and React?"
    Start with [Node and React](node-react.md) instead: about ten lines on the server and ten on the page.

Each protected action has a **tier**: how the person must approve. **1** is a passkey on this computer, **2** a
security key, **3** their phone. See [Tiers](../how-it-works/tiers.md).

## 1. Run the demo

The demo is *Driftwood*, a pretend project-settings product (the same one as the [Node and React](node-react.md)
example), with three protected actions:

| Action | Requires | Approved with |
| --- | --- | --- |
| Delete project Harbor permanently | tier 1 | a passkey on this computer |
| Add sam@example.com as an admin of Atlas | tier 3 | your phone |
| Transfer ownership of the workspace to Ben | tier 2, verified separation | an attested hardware security key only |

[Install](install.md) the binary and run it:

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wetsign/main/scripts/install.sh | sh
wetsign demo
```

or, from a checkout, with Go 1.26:

```sh
go run ./cmd/wetsign demo      # the same as: make demo
```

It listens on `127.0.0.1:8080`. Open <http://localhost:8080>: passkeys need `localhost` or HTTPS, and the host name
is the WebAuthn relying party ID.

1. **Sign in** with any user name. There is no password: the demo's sign-in stands in for the one your site already
   runs. wetsign only asks it who is signed in, and when. Each sign-in also puts back any projects you deleted.
2. **Add a passkey.** Open **Security** and add a passkey on this computer. Adding one needs a sign-in from the last
   5 minutes. The demo starts with no cool-down, and says so in a banner; the production default is 24 hours before
   a new credential can approve.
3. **Delete a project.** On the **Dashboard**, click **Delete project Harbor permanently**. The first request is
   refused with a challenge. The dialog shows the server's summary ("Delete project Harbor permanently", the
   project and what deleting it does), what is needed to approve, in words, and the ways of approving. Approve with
   your passkey. The page sends the same request again with the retry token, and the delete runs once: Harbor
   leaves the list. **Results** logs it, and **What just happened** explains the signed receipt: approver, how
   strong the approval was, binding, separation, display and receipt ID. The terminal shows the audit events as
   JSON lines.
4. **Transfer ownership.** Click **Transfer ownership of ...'s workspace to Ben**. It is refused, and the page says
   why: the demo was started without hardware-key roots, so no approver can reach tier 2 with verified separation,
   and there is no weaker fallback.
5. **Cancel.** Start deleting another project and choose **Cancel: do nothing**. Nothing runs, and the project
   stays.

??? info "Adding an admin, and the phone"
    Adding an admin needs a phone credential, created on the phone itself from a QR code on the **Security** page.
    The phone must reach the demo at its origin over HTTPS. Serve the demo on a name the phone can reach, behind
    something that terminates TLS, and tell it that origin:

    ```sh
    wetsign demo -addr 0.0.0.0:8080 -origin https://demo.example.test
    ```

    Then add a phone on **Security**, scan the QR code with the phone, and create the credential there. Start
    adding the admin: the dialog shows a QR code; the phone opens it, fetches the stored action from the server,
    shows who is being added to which project, and asks for its own fingerprint or face.

??? info "The security key"
    Pass the attestation roots of the key makers you accept and the models (AAGUIDs) you accept:

    ```sh
    wetsign demo -key-roots key-roots.pem -key-aaguids 2fc0579f-8113-47ea-b116-bb5a8db9202a
    ```

    Both flags go together. Then add the key on **Security** and transfer ownership of the workspace. See
    [Built-in approver](../approvers/builtin.md#hardware-security-keys).

| Flag | Default | Meaning |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8080` | address to listen on |
| `-origin` | `http://localhost:8080` | URL the demo is opened at; its host name is the WebAuthn relying party ID |
| `-cool-down` | `0` | how long a new credential waits before it can approve (0: no wait, demo only) |
| `-key-roots` | | PEM file of attestation root certificates (with `-key-aaguids`) |
| `-key-aaguids` | | comma-separated AAGUIDs of accepted security-key models (with `-key-roots`) |

## 2. Put wetsign in front of an application

For an application in any language, `wetsign proxy` is the reverse proxy in front of it. It protects the routes
you list and passes everything else through. After approval it forwards its own stored copy of the action, signed.

A configuration for a site where deleting a project always needs an approval, and adding an admin needs one only
when the request looks automated:

```yaml
site: Example portal
mode: proxy
listen: ":8080"
origins: ["https://portal.example"]
upstream: http://app:3000

identity:
  endpoint:
    url: http://app:3000/whoami      # 200 {"sub": "...", "auth_time": 1797346800} for a signed-in session

routes:
  - match: DELETE /api/projects/{id}
    tier: 1
    message: "Delete project {{.path.id}} permanently"
    risk: delete
  - match: POST /api/admins
    tier: 1
    message: "Add {{.json.email}} as an admin"
    risk: change
    when: suspected          # ask only when the request looks automated

approvers:
  builtin:
    rp_id: portal.example
    credentials: file
    credentials_file: /var/lib/wetsign/credentials.json
```

A longer example is [examples/config/proxy.yaml](https://github.com/cB-Sigma/wetsign/blob/main/examples/config/proxy.yaml).

1. **Point it at your application.** Set `origins` to the origin your pages are served from, `upstream` to the
   application, and `approvers.builtin.rp_id` to your domain.
2. **Tell it who is signed in.** The application answers a "who am I" URL: `200` with `{"sub": "...", "auth_time":
   ...}` for a signed-in session (Unix seconds), anything else otherwise. wetsign calls it with the request's
   `Cookie` and `Authorization` headers. Or, behind an authenticating proxy, use `identity.header`; see
   [Configuration](../reference/configuration.md#identity).
3. **List the protected routes**, each with a tier and a `message`: the sentence the person approves. The message
   is built on the server from the request; a body with duplicate names or the wrong shape is refused.
4. **Check it**, then run it:

    ```sh
    wetsign proxy -config proxy.yaml -check     # configuration ok
    wetsign proxy -config proxy.yaml
    ```

5. **Add the page side.** Load `/.wetsign/wetsign.js` and wrap the forms of protected actions in `<wetsign-action>`
   (inside `<wetsign-guard>` for routes with `when: suspected`); add `<wetsign-enroll>` to your settings page so
   people can add a passkey ([web component](../reference/web-component.md)).
6. **Make the gate the only way in.** Firewall the application, or set `hop_key_file` and have the application
   verify the gate's signature and receipt ([receipts](../integrations/receipts.md#checking-a-released-request)).

Put nginx, Caddy or your load balancer in front of `wetsign proxy`, with everything routed through it. For Envoy or
Traefik, the gate can instead be an external authorizer: see [Proxies](../integrations/proxies.md).

## 3. Protect a route in Go

In a Go application the gate runs inside it. This is the strongest mode: your handler runs with the gate's stored
request, never with what the browser sent again.

```go
b, err := builtin.New(builtin.Config{RPID: "portal.example", Origins: []string{"https://portal.example"}})
if err != nil {
	log.Fatal(err)
}
g, err := gate.New(gate.Config{Site: "Example portal", Identity: currentUser, Approvers: b.Approvers()})
if err != nil {
	log.Fatal(err)
}
mux := http.NewServeMux()
mux.Handle("/.wetsign/", g.Handler()) // the approval endpoints, the script and enrolment
mux.Handle("DELETE /api/projects/{id}", g.Guard(gate.Route{
	Require: gate.Requirement{Tier: gate.TierFriction},
	Summarize: func(r *http.Request, body []byte) (gate.Summary, error) {
		return gate.Summary{Message: "Delete project " + r.PathValue("id") + " permanently", Risk: "delete"}, nil
	},
})(http.HandlerFunc(deleteProject)))
log.Fatal(http.ListenAndServe(":8080", mux))
```

- `currentUser` is your sign-in: a `gate.IdentityFunc`, `func(*http.Request) (gate.Identity, error)`. Set
  `AuthTime` to the last interactive sign-in, or enrolment is refused.
- `Summarize` runs on every attempt; a retry whose summary differs is refused. If it reads the body, parse it as
  your handler will.
- To ask only when the request looks automated, add `When: gate.WhenSuspected` to the route
  ([when to ask](../how-it-works/when-to-ask.md)).
- Without a store, a receipt key or an audit sink, the gate uses memory, a key generated at start and JSON lines on
  standard output. With more than one replica, configure a shared [store](../integrations/state.md).
- The handler can call `gate.Released(r.Context())` to get the release and its receipt, or to refuse to run without
  one.

More in the [Go API](../reference/go-api.md).
