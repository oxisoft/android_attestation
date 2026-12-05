package attest

//go:generate go run gen_grapheneos_keys.go

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Policy is what a server accepts on top of the facts Verify reports. The
// zero value only asks for Result.OK(); every non-zero field adds a check.
// Check reports every violated rule, so a log line says why a chain failed.
type Policy struct {
	// MinSecurityLevel is the lowest accepted attestationSecurityLevel
	// (Software, TrustedEnvironment, StrongBox). Use TrustedEnvironment for
	// anything that must be hardware-backed.
	MinSecurityLevel int64
	// RequireLocked rejects an unlocked or unreported bootloader.
	RequireLocked bool
	// AllowedBootStates lists accepted verifiedBootState values (Verified,
	// SelfSigned, ...). Empty = any.
	AllowedBootStates []int64
	// AllowedVerifiedBootKeys lists accepted verified boot keys (SHA-256 hex,
	// any case, colons and spaces allowed). Empty = any.
	AllowedVerifiedBootKeys []string
	// PackageName, when set, must be one of the attested app id packages and
	// every signing certificate digest of the app must be in
	// SigningCertSHA256 (hex as printed by keytool is fine). Same rule as
	// AttestationApplicationId.matches on the Dart side.
	PackageName       string
	SigningCertSHA256 []string
	// MinOSPatch, MinVendorPatch, MinBootPatch are cutoffs as YYYYMM or
	// YYYYMMDD; only year and month are compared (as isPatchedSince in Dart).
	// 0 = no check. A missing OS patch level fails MinOSPatch; a missing
	// vendor or boot level is skipped (older Keymaster omits them) unless
	// RequireVendorAndBootPatch is set.
	MinOSPatch, MinVendorPatch, MinBootPatch int64
	RequireVendorAndBootPatch                bool
}

// ErrPolicy is wrapped by the error Enforce returns, for errors.Is.
var ErrPolicy = errors.New("attestation rejected")

// Check returns the rules r breaks under p, human-readable, in a fixed
// order; empty means accepted. The Result.OK() checks (signatures, Google
// root, challenge, revocation) are always part of it, so Check alone is a
// complete verdict.
func (r *Result) Check(p Policy) []string {
	var v []string
	if !r.ChainValid {
		v = append(v, "certificate chain signatures invalid")
	}
	if !r.RootTrusted {
		v = append(v, fmt.Sprintf("root key %s is not a Google attestation root", orNone(r.RootSPKISHA256)))
	}
	if !r.ChallengeMatches {
		v = append(v, "challenge does not match")
	}
	if r.Revoked {
		v = append(v, "revoked certificate serial "+strings.Join(r.RevokedSerials, ", "))
	}

	if r.AttestationSecurityLevel < p.MinSecurityLevel {
		v = append(v, fmt.Sprintf("security level %s below %s",
			securityLevelName(r.AttestationSecurityLevel), securityLevelName(p.MinSecurityLevel)))
	}
	if p.RequireLocked && (r.DeviceLocked == nil || !*r.DeviceLocked) {
		v = append(v, "bootloader not locked")
	}
	if len(p.AllowedBootStates) > 0 {
		if r.VerifiedBootState == nil {
			v = append(v, "verified boot state missing")
		} else if !slices.Contains(p.AllowedBootStates, *r.VerifiedBootState) {
			names := make([]string, len(p.AllowedBootStates))
			for i, s := range p.AllowedBootStates {
				names[i] = bootStateName(s)
			}
			v = append(v, fmt.Sprintf("verified boot state %s not in [%s]",
				bootStateName(*r.VerifiedBootState), strings.Join(names, ", ")))
		}
	}
	if len(p.AllowedVerifiedBootKeys) > 0 {
		key := normHex(r.VerifiedBootKey)
		ok := false
		for _, k := range p.AllowedVerifiedBootKeys {
			if key != "" && normHex(k) == key {
				ok = true
				break
			}
		}
		if !ok {
			v = append(v, fmt.Sprintf("verified boot key %s not allowed", orNone(key)))
		}
	}

	if p.PackageName != "" || len(p.SigningCertSHA256) > 0 {
		v = append(v, r.appViolations(p)...)
	}

	v = append(v, patchViolation("OS", r.OSPatchLevel, p.MinOSPatch, true)...)
	v = append(v, patchViolation("vendor", r.VendorPatchLevel, p.MinVendorPatch, p.RequireVendorAndBootPatch)...)
	v = append(v, patchViolation("boot", r.BootPatchLevel, p.MinBootPatch, p.RequireVendorAndBootPatch)...)
	return v
}

// Enforce is Check as one error: nil when accepted, else an error wrapping
// ErrPolicy that lists every violation.
func (r *Result) Enforce(p Policy) error {
	v := r.Check(p)
	if len(v) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrPolicy, strings.Join(v, "; "))
}

func (r *Result) appViolations(p Policy) []string {
	app := r.ApplicationID
	if app == nil {
		return []string{"attested application id missing"}
	}
	var v []string
	if p.PackageName != "" && !slices.ContainsFunc(app.Packages, func(x Package) bool { return x.Name == p.PackageName }) {
		names := make([]string, len(app.Packages))
		for i, x := range app.Packages {
			names[i] = x.Name
		}
		v = append(v, fmt.Sprintf("package %s not attested (got %s)", p.PackageName, orNone(strings.Join(names, ", "))))
	}
	if len(app.SignatureDigests) == 0 {
		return append(v, "no signing certificate digest attested")
	}
	allowed := map[string]bool{}
	for _, c := range p.SigningCertSHA256 {
		allowed[normHex(c)] = true
	}
	for _, d := range app.SignatureDigests {
		if !allowed[normHex(d)] {
			v = append(v, fmt.Sprintf("signing certificate %s not allowed", d))
		}
	}
	return v
}

func patchViolation(what string, got *int64, min int64, required bool) []string {
	if min == 0 {
		return nil
	}
	want := yearMonth(&min)
	if want == 0 {
		return []string{fmt.Sprintf("bad %s patch cutoff %d (want YYYYMM or YYYYMMDD)", what, min)}
	}
	have := yearMonth(got)
	if have == 0 {
		if required {
			return []string{fmt.Sprintf("%s patch level missing", what)}
		}
		return nil
	}
	if have < want {
		return []string{fmt.Sprintf("%s patch level %d older than %d", what, have, want)}
	}
	return nil
}

// yearMonth reads YYYYMMDD or YYYYMM as YYYYMM; 0 for absent or implausible.
func yearMonth(v *int64) int64 {
	if v == nil {
		return 0
	}
	ym := *v
	if ym >= 10000000 {
		ym /= 100
	}
	if ym < 100000 || ym > 999999 || ym%100 < 1 || ym%100 > 12 {
		return 0
	}
	return ym
}

func normHex(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func securityLevelName(l int64) string {
	switch l {
	case Software:
		return "Software"
	case TrustedEnvironment:
		return "TrustedEnvironment"
	case StrongBox:
		return "StrongBox"
	}
	return fmt.Sprintf("unknown(%d)", l)
}

func bootStateName(s int64) string {
	switch s {
	case Verified:
		return "Verified"
	case SelfSigned:
		return "SelfSigned"
	case Unverified:
		return "Unverified"
	case Failed:
		return "Failed"
	}
	return fmt.Sprintf("unknown(%d)", s)
}

// GrapheneOSPolicy accepts an official GrapheneOS release on a locked
// device: hardware-backed (TEE or StrongBox), bootloader locked, boot state
// SelfSigned and a verified boot key from GrapheneOSVerifiedBootKeys (the
// same list as grapheneOSVerifiedBootKeys in the Dart package). Add app id
// or patch cutoffs to the returned value as needed; extra keys for devices
// newer than this copy go into AllowedVerifiedBootKeys.
func GrapheneOSPolicy() Policy {
	keys := make([]string, 0, len(GrapheneOSVerifiedBootKeys))
	for k := range GrapheneOSVerifiedBootKeys {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return Policy{
		MinSecurityLevel:        TrustedEnvironment,
		RequireLocked:           true,
		AllowedBootStates:       []int64{SelfSigned},
		AllowedVerifiedBootKeys: keys,
	}
}

// GrapheneOSDevice names the device whose official GrapheneOS key r carries
// ("Pixel 9"), or "" when the key is not in GrapheneOSVerifiedBootKeys. A
// name alone proves nothing: check GrapheneOSPolicy first.
func (r *Result) GrapheneOSDevice() string {
	return GrapheneOSVerifiedBootKeys[normHex(r.VerifiedBootKey)]
}
