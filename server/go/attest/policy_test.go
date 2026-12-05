package attest

import (
	"errors"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The recorded Google chain: TEE, unlocked, Unverified, all-zero boot key,
// patch levels 201907, app id "android" + 12 more, one signer.
const googleSigner = "301aa3cb081134501c45f1422abc66c24224fd5ded5fdc8f17e697176fd866aa"

func googleResult(t *testing.T) *Result {
	t.Helper()
	return mustVerify(t, googleChain(t), Options{Challenge: challenge})
}

func TestZeroPolicyIsOK(t *testing.T) {
	if v := googleResult(t).Check(Policy{}); len(v) != 0 {
		t.Fatalf("zero policy: %v", v)
	}
}

func TestGoogleChainFailsGrapheneOSPolicy(t *testing.T) {
	v := googleResult(t).Check(GrapheneOSPolicy())
	want := []string{
		"bootloader not locked",
		"verified boot state Unverified not in [SelfSigned]",
		"verified boot key " + strings.Repeat("0", 64) + " not allowed",
	}
	if !reflect.DeepEqual(v, want) {
		t.Fatalf("got %q\nwant %q", v, want)
	}
	err := googleResult(t).Enforce(GrapheneOSPolicy())
	if !errors.Is(err, ErrPolicy) || !strings.Contains(err.Error(), "bootloader not locked; verified boot state") {
		t.Fatalf("Enforce: %v", err)
	}
}

func TestPermissivePolicyPasses(t *testing.T) {
	p := Policy{
		MinSecurityLevel:          TrustedEnvironment,
		AllowedBootStates:         []int64{Verified, Unverified},
		AllowedVerifiedBootKeys:   []string{strings.Repeat("00:", 31) + "00"},
		PackageName:               "android",
		SigningCertSHA256:         []string{strings.ToUpper(googleSigner)},
		MinOSPatch:                201907,
		MinVendorPatch:            20190701,
		MinBootPatch:              201901,
		RequireVendorAndBootPatch: true,
	}
	r := googleResult(t)
	if v := r.Check(p); len(v) != 0 {
		t.Fatalf("permissive policy: %v", v)
	}
	if err := r.Enforce(p); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityLevel(t *testing.T) {
	v := googleResult(t).Check(Policy{MinSecurityLevel: StrongBox})
	if !reflect.DeepEqual(v, []string{"security level TrustedEnvironment below StrongBox"}) {
		t.Fatalf("%q", v)
	}
}

func TestPatchCutoffs(t *testing.T) {
	r := googleResult(t)
	for _, tc := range []struct {
		p    Policy
		want []string
	}{
		{Policy{MinOSPatch: 201906}, nil},
		{Policy{MinOSPatch: 201907}, nil},
		{Policy{MinOSPatch: 20190731}, nil}, // day ignored
		{Policy{MinOSPatch: 201908}, []string{"OS patch level 201907 older than 201908"}},
		{Policy{MinVendorPatch: 20200101}, []string{"vendor patch level 201907 older than 202001"}},
		{Policy{MinBootPatch: 202512}, []string{"boot patch level 201907 older than 202512"}},
		{Policy{MinOSPatch: 201913}, []string{"bad OS patch cutoff 201913 (want YYYYMM or YYYYMMDD)"}},
	} {
		if got := r.Check(tc.p); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: got %q want %q", tc.p, got, tc.want)
		}
	}
}

func TestMissingPatchLevels(t *testing.T) {
	r := *googleResult(t)
	r.OSPatchLevel, r.VendorPatchLevel, r.BootPatchLevel = nil, nil, nil
	p := Policy{MinOSPatch: 201907, MinVendorPatch: 201907, MinBootPatch: 201907}
	if got := r.Check(p); !reflect.DeepEqual(got, []string{"OS patch level missing"}) {
		t.Errorf("optional vendor/boot: %q", got)
	}
	p.RequireVendorAndBootPatch = true
	want := []string{"OS patch level missing", "vendor patch level missing", "boot patch level missing"}
	if got := r.Check(p); !reflect.DeepEqual(got, want) {
		t.Errorf("required vendor/boot: %q", got)
	}
}

func TestAppIDMismatch(t *testing.T) {
	r := googleResult(t)
	v := r.Check(Policy{PackageName: "com.example.app", SigningCertSHA256: []string{strings.Repeat("ab", 32)}})
	if len(v) != 2 || !strings.HasPrefix(v[0], "package com.example.app not attested (got android, ") ||
		v[1] != "signing certificate "+googleSigner+" not allowed" {
		t.Fatalf("%q", v)
	}
	if v := r.Check(Policy{PackageName: "android"}); !reflect.DeepEqual(v, []string{"signing certificate " + googleSigner + " not allowed"}) {
		t.Errorf("no certs given: %q", v)
	}
	noApp := *r
	noApp.ApplicationID = nil
	if v := noApp.Check(Policy{PackageName: "android"}); !reflect.DeepEqual(v, []string{"attested application id missing"}) {
		t.Errorf("no app id: %q", v)
	}
}

func TestBaseChecksAlwaysReported(t *testing.T) {
	r := mustVerify(t, googleChain(t), Options{Challenge: []byte("x"), RevokedSerials: []string{"0001"}})
	want := []string{"challenge does not match", "revoked certificate serial 1"}
	if v := r.Check(Policy{}); !reflect.DeepEqual(v, want) {
		t.Fatalf("%q", v)
	}
	r = mustVerify(t, googleChain(t), Options{Challenge: challenge, TrustedRoots: map[string]bool{}})
	if v := r.Check(Policy{}); len(v) != 1 || !strings.HasSuffix(v[0], "is not a Google attestation root") {
		t.Fatalf("%q", v)
	}
}

func TestGrapheneOSPolicyAcceptsAGrapheneOSFact(t *testing.T) {
	// No real GrapheneOS chain in the fixtures: take the Google chain's
	// verified checks and swap in GrapheneOS root of trust facts.
	r := *googleResult(t)
	locked, state := true, int64(SelfSigned)
	r.DeviceLocked, r.VerifiedBootState = &locked, &state
	r.VerifiedBootKey = "9e6a8f3e0d761a780179f93acd5721ba1ab7c8c537c7761073c0a754b0e932de"
	if v := r.Check(GrapheneOSPolicy()); len(v) != 0 {
		t.Fatalf("%q", v)
	}
	if d := r.GrapheneOSDevice(); d != "Pixel 9" {
		t.Errorf("device %q", d)
	}
	r.AttestationSecurityLevel = Software
	if v := r.Check(GrapheneOSPolicy()); !reflect.DeepEqual(v, []string{"security level Software below TrustedEnvironment"}) {
		t.Errorf("software: %q", v)
	}
}

func TestGrapheneOSPolicyIsACopy(t *testing.T) {
	p := GrapheneOSPolicy()
	p.AllowedVerifiedBootKeys[0] = "x"
	p.AllowedBootStates[0] = Verified
	if q := GrapheneOSPolicy(); q.AllowedVerifiedBootKeys[0] == "x" || q.AllowedBootStates[0] != SelfSigned {
		t.Fatal("preset shares state between calls")
	}
}

// keys-drift watches the Dart list against grapheneos.org; this keeps the Go
// copy in step with the Dart list. On failure: go generate ./...
func TestGrapheneOSKeysMatchDart(t *testing.T) {
	src, err := os.ReadFile("../../../lib/src/grapheneos_keys.dart")
	if err != nil {
		t.Fatal(err)
	}
	dart := map[string]string{}
	for _, m := range regexp.MustCompile(`'([0-9a-f]{64})':\s*'([^']*)'`).FindAllSubmatch(src, -1) {
		dart[string(m[1])] = string(m[2])
	}
	m := regexp.MustCompile(`grapheneOSVerifiedBootKeysTimestamp\s*=\s*(\d+)`).FindSubmatch(src)
	if len(dart) == 0 || m == nil {
		t.Fatal("could not parse the Dart key list")
	}
	if !reflect.DeepEqual(dart, GrapheneOSVerifiedBootKeys) {
		t.Errorf("Go keys differ from lib/src/grapheneos_keys.dart: run go generate ./...")
	}
	if string(m[1]) != strconv.FormatInt(GrapheneOSVerifiedBootKeysTimestamp, 10) {
		t.Errorf("timestamp Go %d, Dart %s: run go generate ./...", GrapheneOSVerifiedBootKeysTimestamp, m[1])
	}
}
