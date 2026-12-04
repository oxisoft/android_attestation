package attest

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
)

// Fixtures are shared with the Java tests; origin in tool/fixtures/README.md.
const fixtures = "../../../android/src/test/resources"

var challenge = []byte("abc")

func load(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func googleChain(t *testing.T) [][]byte {
	var c [][]byte
	for _, n := range []string{"cert0.der", "cert1.der", "cert2.der", "cert3.der"} {
		c = append(c, load(t, "google_ec_tee/"+n))
	}
	return c
}

func mustVerify(t *testing.T, chain [][]byte, opts Options) *Result {
	t.Helper()
	r, err := Verify(chain, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRealChainValidAndPinned(t *testing.T) {
	r := mustVerify(t, googleChain(t), Options{Challenge: challenge})
	if !r.ChainValid || !r.RootTrusted || !r.ChallengeMatches || r.Revoked || !r.OK() {
		t.Fatalf("want valid, trusted, matching, not revoked: %+v", r)
	}
	if r.ChainLength != 4 {
		t.Errorf("chainLength %d", r.ChainLength)
	}
	if r.RootSPKISHA256 != "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae" {
		t.Errorf("root spki %s", r.RootSPKISHA256)
	}
	want := []string{"1", "13206311789638820911", "388266760658996857d", "e8fa196314d2fa18"}
	if !reflect.DeepEqual(r.CertificateSerials, want) {
		t.Errorf("serials %v", r.CertificateSerials)
	}
}

func TestRealChainKeyDescription(t *testing.T) {
	r := mustVerify(t, googleChain(t), Options{Challenge: challenge})
	if r.AttestationVersion != 3 || r.AttestationSecurityLevel != TrustedEnvironment ||
		r.KeymasterVersion != 4 || r.KeymasterSecurityLevel != TrustedEnvironment {
		t.Errorf("versions/levels %+v", r)
	}
	if r.VerifiedBootKey != string(bytes.Repeat([]byte("0"), 64)) {
		t.Errorf("boot key %s", r.VerifiedBootKey)
	}
	if r.DeviceLocked == nil || *r.DeviceLocked {
		t.Errorf("deviceLocked %v", r.DeviceLocked)
	}
	if r.VerifiedBootState == nil || *r.VerifiedBootState != Unverified {
		t.Errorf("boot state %v", r.VerifiedBootState)
	}
	if r.VerifiedBootHash != "728db1274f1f1cf1571de4380b048a554ac4a380e76f5355083529084a937801" {
		t.Errorf("boot hash %s", r.VerifiedBootHash)
	}
	for name, p := range map[string]*int64{"os": r.OSPatchLevel, "vendor": r.VendorPatchLevel, "boot": r.BootPatchLevel} {
		if p == nil || *p != 201907 {
			t.Errorf("%s patch level %v", name, p)
		}
	}
	if r.OSVersion == nil || *r.OSVersion != 0 {
		t.Errorf("os version %v", r.OSVersion)
	}
}

func TestRealChainApplicationID(t *testing.T) {
	// Recorded from a system app with a shared UID: 13 packages, one signer.
	app := mustVerify(t, googleChain(t), Options{Challenge: challenge}).ApplicationID
	if app == nil {
		t.Fatal("no application id")
	}
	if len(app.Packages) != 13 {
		t.Fatalf("packages %d", len(app.Packages))
	}
	if app.Packages[0] != (Package{"android", 29}) || app.Packages[11] != (Package{"com.google.android.hiddenmenu", 1}) ||
		app.Packages[12].Name != "com.android.providers.settings" {
		t.Errorf("packages %v", app.Packages)
	}
	if !reflect.DeepEqual(app.SignatureDigests, []string{"301aa3cb081134501c45f1422abc66c24224fd5ded5fdc8f17e697176fd866aa"}) {
		t.Errorf("digests %v", app.SignatureDigests)
	}
}

func TestWrongOrMissingChallenge(t *testing.T) {
	for _, c := range [][]byte{[]byte("abd"), nil, {}} {
		r := mustVerify(t, googleChain(t), Options{Challenge: c})
		if r.ChallengeMatches || r.OK() {
			t.Errorf("challenge %q matched", c)
		}
		if !r.ChainValid || !r.RootTrusted {
			t.Errorf("chain facts changed with challenge %q", c)
		}
	}
}

func TestSelfMadeRootNotTrusted(t *testing.T) {
	chain := [][]byte{load(t, "self_made/leaf.der"), load(t, "self_made/root.der")}
	r, err := Verify(chain, Options{Challenge: challenge})
	if !errors.Is(err, ErrNoKeyDescription) {
		t.Fatalf("err %v", err)
	}
	if !r.ChainValid || r.RootTrusted || r.OK() {
		t.Errorf("want signed but untrusted: %+v", r)
	}
	// Trusting it explicitly works, which shows the pin is what decides.
	r, _ = Verify(chain, Options{TrustedRoots: map[string]bool{r.RootSPKISHA256: true}})
	if !r.RootTrusted {
		t.Error("explicit TrustedRoots ignored")
	}
}

func TestTamperedLeafBreaksChain(t *testing.T) {
	chain := googleChain(t)
	leaf := append([]byte(nil), chain[0]...)
	leaf[len(leaf)-5] ^= 0x01 // inside the signature BIT STRING
	chain[0] = leaf
	r := mustVerify(t, chain, Options{Challenge: challenge})
	if r.ChainValid || r.OK() {
		t.Error("tampered leaf accepted")
	}
	if !r.RootTrusted {
		t.Error("root itself is untouched")
	}
}

func TestReorderedOrTruncatedChain(t *testing.T) {
	c := googleChain(t)
	c[1], c[2] = c[2], c[1]
	if mustVerify(t, c, Options{Challenge: challenge}).ChainValid {
		t.Error("swapped chain valid")
	}
	r := mustVerify(t, googleChain(t)[:3], Options{Challenge: challenge})
	if r.ChainValid || r.RootTrusted {
		t.Error("chain without root accepted")
	}
	r, err := Verify(nil, Options{Challenge: challenge})
	if r.ChainValid || r.RootTrusted || err == nil {
		t.Error("empty chain accepted")
	}
}

func TestRevokedSerialRejected(t *testing.T) {
	// Case and leading zeros are normalised like Google's status list keys.
	r := mustVerify(t, googleChain(t), Options{Challenge: challenge, RevokedSerials: []string{"deadbeef", "00E8FA196314D2FA18"}})
	if !r.Revoked || r.OK() || !reflect.DeepEqual(r.RevokedSerials, []string{"e8fa196314d2fa18"}) {
		t.Errorf("revoked %v %v", r.Revoked, r.RevokedSerials)
	}
	if mustVerify(t, googleChain(t), Options{Challenge: challenge, RevokedSerials: []string{"deadbeef"}}).Revoked {
		t.Error("unrelated serial revoked the chain")
	}
}

func TestRevokedSerialsFromStatus(t *testing.T) {
	js := []byte(`{"entries":{"2c8cdddfd5e03bfc":{"status":"REVOKED","reason":"KEY_COMPROMISE"},"0E8FA196314D2FA18":{"status":"SUSPENDED"}}}`)
	s, err := RevokedSerialsFromStatus(js)
	if err != nil || len(s) != 2 {
		t.Fatalf("%v %v", s, err)
	}
	r := mustVerify(t, googleChain(t), Options{Challenge: challenge, RevokedSerials: s})
	if !r.Revoked {
		t.Error("serial from status list not applied")
	}
	if _, err := RevokedSerialsFromStatus([]byte(`{"foo":1}`)); err == nil {
		t.Error("missing entries accepted")
	}
}

func TestTruncatedKeyDescriptionErrorsWithoutPanic(t *testing.T) {
	ext := keyDescription(t)
	// Every truncation and every single-byte corruption must return, not panic.
	for n := 0; n < len(ext); n++ {
		var r Result
		if err := parseKeyDescription(ext[:n], challenge, &r); err == nil {
			t.Fatalf("truncated to %d bytes parsed without error", n)
		}
	}
	for i := range ext {
		b := append([]byte(nil), ext...)
		b[i] ^= 0xff
		var r Result
		_ = parseKeyDescription(b, challenge, &r)
	}
	var r Result
	if err := parseKeyDescription([]byte{0x30, 0x03, 0x02, 0x01, 0x03}, challenge, &r); err == nil {
		t.Error("short KeyDescription accepted")
	}
}

func TestGarbageCertificateIsAnError(t *testing.T) {
	_, err := Verify([][]byte{{0x30, 0x01}}, Options{})
	if err == nil {
		t.Error("garbage parsed")
	}
}

func TestResultJSON(t *testing.T) {
	b, err := json.Marshal(mustVerify(t, googleChain(t), Options{Challenge: challenge}))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"chainValid", "rootTrusted", "challengeMatches", "verifiedBootKey", "osPatchLevel", "attestationApplicationId"} {
		if _, ok := m[k]; !ok {
			t.Errorf("json lacks %s", k)
		}
	}
}

func TestRootPinsMatchJava(t *testing.T) {
	// keys-drift watches the Java list against Google; this keeps Go in step.
	src, err := os.ReadFile("../../../android/src/main/java/io/oxisoft/android_attestation/AttestationVerifier.java")
	if err != nil {
		t.Fatal(err)
	}
	java := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([0-9a-f]{64})"`).FindAllSubmatch(src, -1) {
		java[string(m[1])] = true
	}
	if len(java) == 0 || !reflect.DeepEqual(java, GoogleRootSPKISHA256) {
		t.Errorf("Go pins %v, Java pins %v", GoogleRootSPKISHA256, java)
	}
}

// keyDescription returns the leaf's key description extension value.
func keyDescription(t *testing.T) []byte {
	t.Helper()
	leaf, err := x509.ParseCertificate(googleChain(t)[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range leaf.Extensions {
		if e.Id.Equal(KeyDescriptionOID) {
			return e.Value
		}
	}
	t.Fatal("leaf has no key description")
	return nil
}
