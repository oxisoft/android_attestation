// Command verifychain verifies an Android key attestation chain and prints
// the result as JSON. Exit status: 0 = Result.OK(), 1 = checks failed,
// 2 = usage or parse error.
//
//	verifychain -challenge abc cert0.der cert1.der cert2.der cert3.der
//	verifychain -challenge-hex 616263 -status status.json chain.txt
//
// Each file holds one DER certificate, PEM blocks, or base64 lines (one
// certificate per line); certificates are taken leaf first in the order given.
// -status takes a saved copy of https://android.googleapis.com/attestation/status.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/oxisoft/android_attestation/server/go/attest"
)

func main() {
	challenge := flag.String("challenge", "", "expected challenge as a UTF-8 string")
	challengeHex := flag.String("challenge-hex", "", "expected challenge as hex")
	status := flag.String("status", "", "Google revocation list JSON file")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: verifychain [-challenge s | -challenge-hex h] [-status file] cert-file...")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	var opts attest.Options
	opts.Challenge = []byte(*challenge)
	if *challengeHex != "" {
		b, err := hex.DecodeString(*challengeHex)
		if err != nil {
			fail("challenge-hex: %v", err)
		}
		opts.Challenge = b
	}
	if *status != "" {
		b, err := os.ReadFile(*status)
		if err != nil {
			fail("%v", err)
		}
		if opts.RevokedSerials, err = attest.RevokedSerialsFromStatus(b); err != nil {
			fail("status: %v", err)
		}
	}

	var chain [][]byte
	for _, name := range flag.Args() {
		b, err := os.ReadFile(name)
		if err != nil {
			fail("%v", err)
		}
		certs, err := readCerts(b)
		if err != nil {
			fail("%s: %v", name, err)
		}
		chain = append(chain, certs...)
	}

	r, err := attest.Verify(chain, opts)
	out := struct {
		*attest.Result
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}{Result: r, OK: err == nil && r.OK()}
	if err != nil {
		out.Error = err.Error()
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	if !out.OK {
		os.Exit(1)
	}
}

// readCerts accepts DER, PEM or base64 lines.
func readCerts(b []byte) ([][]byte, error) {
	if len(b) > 0 && b[0] == 0x30 {
		return [][]byte{b}, nil
	}
	if bytes.Contains(b, []byte("-----BEGIN")) {
		var out [][]byte
		for {
			var blk *pem.Block
			blk, b = pem.Decode(b)
			if blk == nil {
				break
			}
			out = append(out, blk.Bytes)
		}
		return out, nil
	}
	var out [][]byte
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			return nil, fmt.Errorf("not DER, PEM or base64 lines: %v", err)
		}
		out = append(out, der)
	}
	return out, sc.Err()
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "verifychain: "+format+"\n", a...)
	os.Exit(2)
}
