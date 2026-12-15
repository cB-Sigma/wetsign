// Package softauthn is a software WebAuthn authenticator and client for tests. It produces the same JSON a
// browser's navigator.credentials would, so the gate's verifier is exercised end to end without a browser.
// It is test equipment: nothing outside tests imports it.
package softauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

var b64 = base64.RawURLEncoding

// Authenticator flags.
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	FlagAT = 0x40
)

// Vendor is a test attestation CA, standing in for a security-key maker.
type Vendor struct {
	Root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
}

// NewVendor makes a root certificate.
func NewVendor(name string) *Vendor {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " Root", Organization: []string{name}, Country: []string{"IN"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	root, _ := x509.ParseCertificate(der)
	return &Vendor{Root: root, rootKey: key}
}

// Pool returns the vendor's root as a trust pool.
func (v *Vendor) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(v.Root)
	return p
}

// Device is one authenticator: a platform passkey provider or a security key.
type Device struct {
	AAGUID [16]byte
	// Flags set on every response besides AT. A security key that needs a touch sets UP; with a PIN, UV as well.
	Flags byte
	// Vendor, when set, makes the device attest with a packed statement chained to the vendor's root.
	Vendor *Vendor
	// Origin is what the client writes into clientDataJSON.
	Origin string
	// Counter, when non-zero, is incremented and reported with each assertion.
	Counter uint32

	attKey  *ecdsa.PrivateKey
	attCert []byte
	creds   map[string]*ecdsa.PrivateKey
}

// NewDevice makes an authenticator for one origin.
func NewDevice(origin string, flags byte, vendor *Vendor) *Device {
	d := &Device{Flags: flags, Vendor: vendor, Origin: origin, creds: map[string]*ecdsa.PrivateKey{}}
	_, _ = rand.Read(d.AAGUID[:])
	if vendor != nil {
		d.attKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		aaguidExt, _ := asn1.Marshal(d.AAGUID[:])
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject: pkix.Name{CommonName: "Test Security Key", Organization: []string{"Test Vendor"},
				OrganizationalUnit: []string{"Authenticator Attestation"}, Country: []string{"IN"}},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
			BasicConstraintsValid: true,
			ExtraExtensions:       []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}, Value: aaguidExt}},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, vendor.Root, &d.attKey.PublicKey, vendor.rootKey)
		if err != nil {
			panic(err)
		}
		d.attCert = der
	}
	return d
}

func (d *Device) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": d.Origin, "crossOrigin": false})
	return b
}

// credIDLen is the length of the credential IDs this device makes.
const credIDLen = 32

func coseKey(pub *ecdsa.PublicKey) []byte {
	// Bytes is the uncompressed point: 0x04 || X || Y, each coordinate 32 bytes on P-256.
	raw, _ := pub.Bytes()
	x, y := raw[1:33], raw[33:65]
	b, _ := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	return b
}

func sign(key *ecdsa.PrivateKey, msg []byte) []byte {
	h := sha256.Sum256(msg)
	sig, _ := ecdsa.SignASN1(rand.Reader, key, h[:])
	return sig
}

// Create answers navigator.credentials.create for the given options JSON ({"publicKey":{...}}) and returns the
// credential as the JSON a page would post back.
func (d *Device) Create(options []byte) ([]byte, error) {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil || o.PublicKey.Challenge == "" {
		return nil, errors.New("softauthn: bad creation options")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, credIDLen)
	_, _ = rand.Read(id)
	d.creds[string(id)] = key

	rp := sha256.Sum256([]byte(o.PublicKey.RP.ID))
	auth := append([]byte{}, rp[:]...)
	auth = append(auth, d.Flags|FlagAT)
	auth = binary.BigEndian.AppendUint32(auth, d.Counter)
	auth = append(auth, d.AAGUID[:]...)
	auth = binary.BigEndian.AppendUint16(auth, credIDLen)
	auth = append(auth, id...)
	auth = append(auth, coseKey(&key.PublicKey)...)

	cdj := d.clientData("webauthn.create", o.PublicKey.Challenge)
	cdh := sha256.Sum256(cdj)
	att := map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth}
	if d.Vendor != nil {
		att["fmt"] = "packed"
		att["attStmt"] = map[string]any{"alg": -7, "sig": sign(d.attKey, append(append([]byte{}, auth...), cdh[:]...)), "x5c": []any{d.attCert}}
	}
	obj, err := webauthncbor.Marshal(att)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(id), "rawId": b64.EncodeToString(id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cdj), "attestationObject": b64.EncodeToString(obj)},
	})
}

// Get answers navigator.credentials.get for the given options JSON ({"publicKey":{...}}).
func (d *Device) Get(options []byte) ([]byte, error) {
	var o struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			RPID             string `json:"rpId"`
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil || o.PublicKey.Challenge == "" {
		return nil, errors.New("softauthn: bad request options")
	}
	for _, c := range o.PublicKey.AllowCredentials {
		id, _ := b64.DecodeString(c.ID)
		if key, ok := d.creds[string(id)]; ok {
			return d.Assert(id, key, o.PublicKey.RPID, o.PublicKey.Challenge), nil
		}
	}
	return nil, errors.New("softauthn: no credential on this device is allowed")
}

// Assert builds an assertion for one credential and challenge, whatever the options said. Tests use it to forge.
func (d *Device) Assert(id []byte, key *ecdsa.PrivateKey, rpID, challenge string) []byte {
	if key == nil {
		key = d.creds[string(id)]
	}
	if d.Counter > 0 {
		d.Counter++
	}
	rp := sha256.Sum256([]byte(rpID))
	auth := append([]byte{}, rp[:]...)
	auth = append(auth, d.Flags)
	auth = binary.BigEndian.AppendUint32(auth, d.Counter)
	cdj := d.clientData("webauthn.get", challenge)
	cdh := sha256.Sum256(cdj)
	sig := sign(key, append(append([]byte{}, auth...), cdh[:]...))
	out, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(id), "rawId": b64.EncodeToString(id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cdj), "authenticatorData": b64.EncodeToString(auth), "signature": b64.EncodeToString(sig),
		},
	})
	return out
}

// CredentialIDs lists the credentials this device holds.
func (d *Device) CredentialIDs() [][]byte {
	var ids [][]byte
	for id := range d.creds {
		ids = append(ids, []byte(id))
	}
	return ids
}

// NewKey returns a key that belongs to no credential, for forging.
func NewKey() *ecdsa.PrivateKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return k
}
