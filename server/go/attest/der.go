package attest

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// ASN.1 helpers on top of encoding/asn1.RawValue. The key description uses
// explicit context tags above 30 (e.g. [709]), which struct tags cannot
// express, so the lists are walked element by element.

var errTrailing = errors.New("trailing data after element")

// parseOne parses exactly one element filling all of b.
func parseOne(b []byte) (asn1.RawValue, error) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(b, &v)
	if err != nil {
		return v, err
	}
	if len(rest) != 0 {
		return v, errTrailing
	}
	return v, nil
}

// children returns the elements inside a constructed value.
func children(v asn1.RawValue) ([]asn1.RawValue, error) {
	if !v.IsCompound {
		return nil, fmt.Errorf("element (class %d tag %d) is not constructed", v.Class, v.Tag)
	}
	var out []asn1.RawValue
	b := v.Bytes
	for len(b) > 0 {
		var c asn1.RawValue
		rest, err := asn1.Unmarshal(b, &c)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
		b = rest
	}
	return out, nil
}

// explicitInner unwraps an EXPLICIT context tag: [n] { inner }.
func explicitInner(v asn1.RawValue) (asn1.RawValue, error) {
	if !v.IsCompound {
		return asn1.RawValue{}, fmt.Errorf("[%d] is not explicitly tagged", v.Tag)
	}
	return parseOne(v.Bytes)
}

func is(v asn1.RawValue, class, tag int) bool {
	return v.Class == class && v.Tag == tag
}

// asInt reads an INTEGER or ENUMERATED that fits an int64.
func asInt(v asn1.RawValue) (int64, error) {
	if v.Class != asn1.ClassUniversal || (v.Tag != asn1.TagInteger && v.Tag != asn1.TagEnum) {
		return 0, fmt.Errorf("expected INTEGER or ENUMERATED, got class %d tag %d", v.Class, v.Tag)
	}
	if v.IsCompound || len(v.Bytes) == 0 {
		return 0, errors.New("empty or constructed INTEGER")
	}
	n := new(big.Int).SetBytes(v.Bytes)
	if v.Bytes[0]&0x80 != 0 { // two's complement negative
		n.Sub(n, new(big.Int).Lsh(big.NewInt(1), uint(len(v.Bytes))*8))
	}
	if !n.IsInt64() {
		return 0, errors.New("INTEGER does not fit int64")
	}
	return n.Int64(), nil
}

func asBool(v asn1.RawValue) (bool, error) {
	if !is(v, asn1.ClassUniversal, asn1.TagBoolean) || v.IsCompound || len(v.Bytes) != 1 {
		return false, errors.New("expected BOOLEAN")
	}
	return v.Bytes[0] != 0, nil
}

func asOctets(v asn1.RawValue) ([]byte, error) {
	if !is(v, asn1.ClassUniversal, asn1.TagOctetString) || v.IsCompound {
		return nil, fmt.Errorf("expected OCTET STRING, got class %d tag %d", v.Class, v.Tag)
	}
	return v.Bytes, nil
}
