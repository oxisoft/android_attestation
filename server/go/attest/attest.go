// Package attest verifies an Android key attestation certificate chain on a
// server and reports the attested facts. Go standard library only.
//
// It is the server-side counterpart of AttestationVerifier.java in the
// android_attestation Flutter plugin: same pinned Google roots, same fields.
// Verify reports facts; Result.OK covers the checks every server needs
// (signatures, Google root, challenge, revocation). Policy on top of that
// (security level, locked bootloader, boot state and key, app id, patch
// levels) is Result.Check with a Policy; GrapheneOSPolicy is a preset.
//
// Certificate validity dates are not checked, same as the Java side: Google's
// roots and batch certificates outlive their notAfter in the field, and the
// challenge already proves freshness.
package attest

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// KeyDescriptionOID is the X.509 extension holding the attestation record.
var KeyDescriptionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

// GoogleRootSPKISHA256 holds the SHA-256 (hex) of the SubjectPublicKeyInfo of
// Google's hardware attestation roots, from
// https://android.googleapis.com/attestation/root. Keep in sync with
// AttestationVerifier.java (the repo's keys-drift workflow watches that list).
var GoogleRootSPKISHA256 = map[string]bool{
	// RSA-4096 root, in use since 2016 (re-issued 2019/2022 with the same key)
	"feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae": true,
	// ECDSA P-384 "Key Attestation CA1" root (2025+ rotation)
	"3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec": true,
	// ML-DSA-87 "PQC Key Attestation CA1" root (2026-10-30), used by Google
	// only for chains of post-quantum keys. Go's crypto/x509 cannot check
	// ML-DSA signatures yet, so such a chain reports RootTrusted but not
	// ChainValid (and not OK): it fails closed.
	"448683040b314116a2de8d318812da1d14ee2102a661859d8a8750ab1e4234c1": true,
}

// Security levels (attestationSecurityLevel, keymasterSecurityLevel).
const (
	Software           = 0
	TrustedEnvironment = 1
	StrongBox          = 2
)

// Verified boot states (RootOfTrust.verifiedBootState).
const (
	Verified   = 0
	SelfSigned = 1
	Unverified = 2
	Failed     = 3
)

const (
	tagRootOfTrust      = 704
	tagOSVersion        = 705
	tagOSPatchLevel     = 706
	tagApplicationID    = 709
	tagVendorPatchLevel = 718
	tagBootPatchLevel   = 719
	tagModuleHash       = 724
)

// Options for Verify.
type Options struct {
	// Challenge is the one-time nonce the server issued for this attestation.
	// Empty never matches.
	Challenge []byte
	// RevokedSerials are certificate serial numbers in lowercase hex without
	// leading zeros, the key format of https://android.googleapis.com/attestation/status
	// (see RevokedSerialsFromStatus). Case and leading zeros are normalised.
	RevokedSerials []string
	// TrustedRoots overrides GoogleRootSPKISHA256 when non-nil (tests, pinning
	// a future root before this package knows it).
	TrustedRoots map[string]bool
}

// Package is one entry of the attested application id (tag 709).
type Package struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
}

// ApplicationID is tag 709: the packages sharing the key's UID and the
// SHA-256 digests (hex) of their signing certificates.
type ApplicationID struct {
	Packages         []Package `json:"packages"`
	SignatureDigests []string  `json:"signatureDigests"`
}

// Result holds what Verify found. Fields read from the hardware-enforced
// authorization list only; pointers are nil when the tag is absent.
type Result struct {
	ChainLength        int      `json:"chainLength"`
	CertificateSerials []string `json:"certificateSerials"`
	ChainValid         bool     `json:"chainValid"`
	RootSPKISHA256     string   `json:"rootSpkiSha256,omitempty"`
	RootTrusted        bool     `json:"rootTrusted"`
	RevokedSerials     []string `json:"revokedSerials,omitempty"`
	Revoked            bool     `json:"revoked"`

	AttestationVersion       int64 `json:"attestationVersion"`
	AttestationSecurityLevel int64 `json:"attestationSecurityLevel"`
	KeymasterVersion         int64 `json:"keymasterVersion"`
	KeymasterSecurityLevel   int64 `json:"keymasterSecurityLevel"`
	ChallengeMatches         bool  `json:"challengeMatches"`

	VerifiedBootKey   string `json:"verifiedBootKey,omitempty"`
	DeviceLocked      *bool  `json:"deviceLocked,omitempty"`
	VerifiedBootState *int64 `json:"verifiedBootState,omitempty"`
	VerifiedBootHash  string `json:"verifiedBootHash,omitempty"`
	OSVersion         *int64 `json:"osVersion,omitempty"`
	OSPatchLevel      *int64 `json:"osPatchLevel,omitempty"`
	VendorPatchLevel  *int64 `json:"vendorPatchLevel,omitempty"`
	BootPatchLevel    *int64 `json:"bootPatchLevel,omitempty"`

	ApplicationID *ApplicationID `json:"attestationApplicationId,omitempty"`

	// ModuleHash is tag 724 (KeyMint 4.0, attestation version 400+, Android
	// 16): lowercase hex SHA-256 over the device's APEX (Mainline) modules and
	// their versions. Empty on older devices. Like the app id it is read from
	// the hardware list first, then the software-enforced list, where the
	// keystore normally writes it.
	ModuleHash string `json:"moduleHash,omitempty"`
}

// OK reports whether the chain passed the checks every server needs: valid
// signatures up to a pinned Google root, the server's challenge, and no
// revoked certificate. Policy (security level, bootloader, boot key, app id,
// patch levels) is checked by the caller on the other fields.
func (r *Result) OK() bool {
	return r.ChainValid && r.RootTrusted && r.ChallengeMatches && !r.Revoked
}

// ErrNoKeyDescription means no certificate in the chain carries the key
// attestation extension (not an attestation chain).
var ErrNoKeyDescription = errors.New("no key attestation extension in chain")

// Verify checks a chain of DER certificates, leaf first, root last, as
// returned by AttestationResult.certificateChain. Chain facts (signatures,
// root, revocation) are filled in even when an error is returned; the error
// reports an unparsable certificate or key description.
func Verify(chain [][]byte, opts Options) (*Result, error) {
	r := &Result{ChainLength: len(chain), CertificateSerials: []string{}}
	certs := make([]*x509.Certificate, 0, len(chain))
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return r, fmt.Errorf("certificate %d: %w", i, err)
		}
		certs = append(certs, c)
		r.CertificateSerials = append(r.CertificateSerials, c.SerialNumber.Text(16))
	}

	r.ChainValid = chainSignaturesValid(certs)
	if len(certs) > 0 {
		sum := sha256.Sum256(certs[len(certs)-1].RawSubjectPublicKeyInfo)
		r.RootSPKISHA256 = hex.EncodeToString(sum[:])
		roots := opts.TrustedRoots
		if roots == nil {
			roots = GoogleRootSPKISHA256
		}
		r.RootTrusted = roots[r.RootSPKISHA256]
	}

	revoked := map[string]bool{}
	for _, s := range opts.RevokedSerials {
		revoked[normSerial(s)] = true
	}
	for _, s := range r.CertificateSerials {
		if revoked[s] {
			r.RevokedSerials = append(r.RevokedSerials, s)
		}
	}
	r.Revoked = len(r.RevokedSerials) > 0

	var ext []byte
	for _, c := range certs {
		for _, e := range c.Extensions {
			if e.Id.Equal(KeyDescriptionOID) {
				ext = e.Value
				break
			}
		}
		if ext != nil {
			break
		}
	}
	if ext == nil {
		return r, ErrNoKeyDescription
	}
	if err := parseKeyDescription(ext, opts.Challenge, r); err != nil {
		return r, fmt.Errorf("key description: %w", err)
	}
	return r, nil
}

func normSerial(s string) string {
	s = strings.TrimLeft(strings.ToLower(strings.TrimSpace(s)), "0")
	if s == "" {
		return "0"
	}
	return s
}

// chainSignaturesValid: each certificate is signed by the next, the last one
// by itself. Like the Java side, CA flags and dates are not checked; the root
// pin is what makes the chain trustworthy.
func chainSignaturesValid(certs []*x509.Certificate) bool {
	if len(certs) < 2 {
		return false
	}
	for i, c := range certs {
		issuer := c
		if i+1 < len(certs) {
			issuer = certs[i+1]
		}
		if err := issuer.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
			return false
		}
	}
	return true
}

// parseKeyDescription reads:
//
//	KeyDescription ::= SEQUENCE {
//	  attestationVersion INTEGER, attestationSecurityLevel ENUMERATED,
//	  keymasterVersion INTEGER, keymasterSecurityLevel ENUMERATED,
//	  attestationChallenge OCTET STRING, uniqueId OCTET STRING,
//	  softwareEnforced AuthorizationList, hardwareEnforced AuthorizationList, ... }
func parseKeyDescription(ext []byte, challenge []byte, r *Result) error {
	kd, err := parseOne(ext)
	if err != nil {
		return err
	}
	if !is(kd, asn1.ClassUniversal, asn1.TagSequence) {
		return errors.New("not a SEQUENCE")
	}
	f, err := children(kd)
	if err != nil {
		return err
	}
	if len(f) < 8 {
		return errors.New("KeyDescription too short")
	}
	ints := []*int64{&r.AttestationVersion, &r.AttestationSecurityLevel, &r.KeymasterVersion, &r.KeymasterSecurityLevel}
	for i, dst := range ints {
		if *dst, err = asInt(f[i]); err != nil {
			return fmt.Errorf("field %d: %w", i, err)
		}
	}
	got, err := asOctets(f[4])
	if err != nil {
		return fmt.Errorf("attestationChallenge: %w", err)
	}
	r.ChallengeMatches = len(challenge) > 0 && subtle.ConstantTimeCompare(got, challenge) == 1

	// Only the hardware-enforced list is trusted; the software-enforced list
	// is written by the OS itself.
	hw, err := children(f[7])
	if err != nil {
		return fmt.Errorf("hardwareEnforced: %w", err)
	}
	for _, item := range hw {
		if item.Class != asn1.ClassContextSpecific {
			continue
		}
		switch item.Tag {
		case tagRootOfTrust:
			if err := parseRootOfTrust(item, r); err != nil {
				return fmt.Errorf("rootOfTrust: %w", err)
			}
		case tagOSVersion, tagOSPatchLevel, tagVendorPatchLevel, tagBootPatchLevel:
			inner, err := explicitInner(item)
			if err != nil {
				return err
			}
			v, err := asInt(inner)
			if err != nil {
				return fmt.Errorf("[%d]: %w", item.Tag, err)
			}
			switch item.Tag {
			case tagOSVersion:
				r.OSVersion = &v
			case tagOSPatchLevel:
				r.OSPatchLevel = &v
			case tagVendorPatchLevel:
				r.VendorPatchLevel = &v
			case tagBootPatchLevel:
				r.BootPatchLevel = &v
			}
		}
	}

	// The app id is filled in by the OS keystore, so it normally sits in the
	// software-enforced list; prefer the hardware list if a KeyMint puts it
	// there. A malformed app id is left out, never an error (same as Java).
	r.ApplicationID = findApplicationID(hw)
	if r.ApplicationID == nil {
		if sw, err := children(f[6]); err == nil {
			r.ApplicationID = findApplicationID(sw)
		}
	}
	r.ModuleHash = findModuleHash(hw)
	if r.ModuleHash == "" {
		if sw, err := children(f[6]); err == nil {
			r.ModuleHash = findModuleHash(sw)
		}
	}
	return nil
}

// findModuleHash reads [724] EXPLICIT OCTET STRING as lowercase hex; "" when
// absent or malformed, never an error (same as the app id).
func findModuleHash(list []asn1.RawValue) string {
	for _, item := range list {
		if item.Class != asn1.ClassContextSpecific || item.Tag != tagModuleHash {
			continue
		}
		inner, err := explicitInner(item)
		if err != nil {
			return ""
		}
		b, err := asOctets(inner)
		if err != nil {
			return ""
		}
		return hex.EncodeToString(b)
	}
	return ""
}

// RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN,
// verifiedBootState ENUMERATED, verifiedBootHash OCTET STRING (v3+) }
func parseRootOfTrust(item asn1.RawValue, r *Result) error {
	inner, err := explicitInner(item)
	if err != nil {
		return err
	}
	rot, err := children(inner)
	if err != nil {
		return err
	}
	if len(rot) < 3 {
		return errors.New("too short")
	}
	key, err := asOctets(rot[0])
	if err != nil {
		return err
	}
	locked, err := asBool(rot[1])
	if err != nil {
		return err
	}
	state, err := asInt(rot[2])
	if err != nil {
		return err
	}
	r.VerifiedBootKey = hex.EncodeToString(key)
	r.DeviceLocked = &locked
	r.VerifiedBootState = &state
	if len(rot) > 3 {
		h, err := asOctets(rot[3])
		if err != nil {
			return err
		}
		r.VerifiedBootHash = hex.EncodeToString(h)
	}
	return nil
}

func findApplicationID(list []asn1.RawValue) *ApplicationID {
	for _, item := range list {
		if item.Class == asn1.ClassContextSpecific && item.Tag == tagApplicationID {
			return parseApplicationID(item)
		}
	}
	return nil
}

// parseApplicationID reads [709] EXPLICIT OCTET STRING containing
//
//	AttestationApplicationId ::= SEQUENCE {
//	  package_infos SET OF SEQUENCE { package_name OCTET STRING, version INTEGER },
//	  signature_digests SET OF OCTET STRING }
//
// and returns nil when anything is malformed.
func parseApplicationID(tagged asn1.RawValue) *ApplicationID {
	octets, err := explicitInner(tagged)
	if err != nil {
		return nil
	}
	b, err := asOctets(octets)
	if err != nil {
		return nil
	}
	seq, err := parseOne(b)
	if err != nil || !is(seq, asn1.ClassUniversal, asn1.TagSequence) {
		return nil
	}
	parts, err := children(seq)
	if err != nil || len(parts) < 2 {
		return nil
	}
	if !is(parts[0], asn1.ClassUniversal, asn1.TagSet) || !is(parts[1], asn1.ClassUniversal, asn1.TagSet) {
		return nil
	}
	infos, err := children(parts[0])
	if err != nil {
		return nil
	}
	digests, err := children(parts[1])
	if err != nil {
		return nil
	}
	out := &ApplicationID{Packages: []Package{}, SignatureDigests: []string{}}
	for _, info := range infos {
		if !is(info, asn1.ClassUniversal, asn1.TagSequence) {
			return nil
		}
		fields, err := children(info)
		if err != nil || len(fields) < 2 {
			return nil
		}
		name, err := asOctets(fields[0])
		if err != nil || !utf8.Valid(name) {
			return nil
		}
		if !is(fields[1], asn1.ClassUniversal, asn1.TagInteger) {
			return nil
		}
		v, err := asInt(fields[1])
		if err != nil {
			return nil
		}
		out.Packages = append(out.Packages, Package{Name: string(name), Version: v})
	}
	for _, d := range digests {
		b, err := asOctets(d)
		if err != nil {
			return nil
		}
		out.SignatureDigests = append(out.SignatureDigests, hex.EncodeToString(b))
	}
	return out
}

// RevokedSerialsFromStatus extracts the serial numbers from Google's
// revocation list (https://android.googleapis.com/attestation/status), whose
// shape is {"entries": {"<serial hex>": {"status": "REVOKED", ...}}}. Every
// listed serial is returned (REVOKED and SUSPENDED both mean: do not trust).
func RevokedSerialsFromStatus(statusJSON []byte) ([]string, error) {
	var doc struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(statusJSON, &doc); err != nil {
		return nil, err
	}
	if doc.Entries == nil {
		return nil, errors.New("no \"entries\" object")
	}
	out := make([]string, 0, len(doc.Entries))
	for s := range doc.Entries {
		out = append(out, normSerial(s))
	}
	return out, nil
}
