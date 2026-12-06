package attest

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// tlv encodes one DER element with a single-byte tag (short or long length).
func tlv(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	n := len(body)
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func seqOf(parts ...[]byte) []byte { return tlv(0x30, parts...) }
func octetsOf(b []byte) []byte     { return tlv(0x04, b) }

// tag724 is [724] EXPLICIT: context, constructed, high tag 724 = 0x85 0x54.
func tag724(inner []byte) []byte {
	return append([]byte{0xbf, 0x85, 0x54, byte(len(inner))}, inner...)
}

var moduleDigest = func() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}()

// v400KeyDescription is a minimal KeyMint 4.0 key description (version 400).
func v400KeyDescription(software, hardware []byte) []byte {
	return seqOf(
		tlv(0x02, []byte{0x01, 0x90}), tlv(0x0a, []byte{1}),
		tlv(0x02, []byte{0x01, 0x90}), tlv(0x0a, []byte{1}),
		octetsOf(challenge), octetsOf(nil), software, hardware)
}

func TestRealChainHasNoModuleHash(t *testing.T) {
	// Attestation version 3 predates tag 724.
	r := mustVerify(t, googleChain(t), Options{Challenge: challenge})
	if r.ModuleHash != "" {
		t.Errorf("module hash %q", r.ModuleHash)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "moduleHash") {
		t.Error("empty moduleHash not omitted from json")
	}
}

func TestModuleHashFromSoftwareList(t *testing.T) {
	var r Result
	kd := v400KeyDescription(seqOf(tag724(octetsOf(moduleDigest))), seqOf())
	if err := parseKeyDescription(kd, challenge, &r); err != nil {
		t.Fatal(err)
	}
	if r.AttestationVersion != 400 || !r.ChallengeMatches {
		t.Errorf("version %d challenge %v", r.AttestationVersion, r.ChallengeMatches)
	}
	if r.ModuleHash != hex.EncodeToString(moduleDigest) {
		t.Errorf("module hash %q", r.ModuleHash)
	}
	b, _ := json.Marshal(&r)
	if !strings.Contains(string(b), `"moduleHash":"000102`) {
		t.Errorf("json %s", b)
	}
}

func TestModuleHashPrefersHardwareList(t *testing.T) {
	var r Result
	kd := v400KeyDescription(seqOf(tag724(octetsOf(make([]byte, 32)))), seqOf(tag724(octetsOf(moduleDigest))))
	if err := parseKeyDescription(kd, challenge, &r); err != nil {
		t.Fatal(err)
	}
	if r.ModuleHash != hex.EncodeToString(moduleDigest) {
		t.Errorf("module hash %q", r.ModuleHash)
	}
}

func TestMalformedModuleHashIsAbsentNotAnError(t *testing.T) {
	for i, sw := range [][]byte{
		seqOf(tag724(tlv(0x02, []byte{1}))),               // INTEGER, not OCTET STRING
		seqOf(tag724(nil)),                                // nothing inside
		seqOf(tlv(0xa1, tlv(0x31, tlv(0x02, []byte{2})))), // other tags only
	} {
		var r Result
		if err := parseKeyDescription(v400KeyDescription(sw, seqOf()), challenge, &r); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if r.ModuleHash != "" {
			t.Errorf("case %d: module hash %q", i, r.ModuleHash)
		}
	}
}
