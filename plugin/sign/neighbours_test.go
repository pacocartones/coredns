package sign

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"

	"github.com/miekg/dns"
)

// Proof only: prints which zone each file name in a key directory goes to.
func TestNeighbourNames(t *testing.T) {
	for i, c := range []struct{ file, zones, want string }{
		{"Ka.example", "a.example", "-"},
		{"Ka.example", "a.example.key", "-"},
		{"Ka.example+blue.example", "a.example", "-"},
		{"Ka.example+blue+green.example", "a.example", "-"},
		{"Ka.example+blue+green+red.example", "a.example a.example+blue", "-"},
		{"Ka.example.+013+12345", "a.example b.example", "a.example."},
		{"Ka.example+013+12345", "a.example", "a.example."},
		{"Ka.example.+13+345", "a.example", "a.example."},
		{"Ka.example+blue.example.+013+12345", "a.example a.example+blue.example", "a.example+blue.example."},
		{"Ka.example+013+12345.+013+54321", "a.example a.example+013+12345", "a.example+013+12345."},
		{"Ka.example+1+2", "a.example", "a.example."},
		{"Ka.example.+ECDSA+12345", "a.example", "-"},
		{"Ka.example.+013+12345.old", "a.example", "-"},
		{"Ka.example.+013+12345-copy", "a.example", "-"},
		{"Ka.example.+013+", "a.example", "-"},
		{"KA.EXAMPLE.+013+12345", "a.example", "a.example."},
		{"KA.Example+Blue.example", "a.example", "-"},
		{"K.+013+12345", ". a.example", "."},
		{"K+013+12345", ". a.example", "-"},
		{"K+blue+green", ". a.example", "-"},
	} {
		dir := t.TempDir()
		writeKey(t, dir, "x.example.", c.file)
		tc := caddy.NewTestController("dns", fmt.Sprintf("sign testdata/db.miek.nl %s {\nkey directory %s\n}", c.zones, filepath.ToSlash(dir)))
		s, err := parse(tc)
		if err != nil {
			t.Errorf("%s: %v", c.file, err)
			continue
		}
		got := []string{}
		for _, sg := range s.signers {
			if len(sg.keys) > 0 {
				got = append(got, sg.origin)
			}
		}
		g := strings.Join(got, " ")
		if g == "" {
			g = "-"
		}
		verdict := "ok"
		if g != c.want {
			verdict = "WRONG"
			t.Errorf("%s for %q: want %s, got %s", c.file, c.zones, c.want, g)
		}
		fmt.Printf("CASE %02d | %s.key | %s | %s | %s\n", i+1, c.file, c.zones, g, verdict)
	}
}

// Proof only: one directory with a custom-named key, two standard keys and a key of another zone.
func TestNeighbourPaths(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "keys+1+2")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	a1, a2 := writeKey(t, dir, "a.example.", ""), writeKey(t, dir, "a.example.", "")
	writeKey(t, dir, "b.example.", "")
	writeKey(t, dir, "a.example+blue.example.", "Ka.example+blue.example")
	for _, p := range []struct{ kind, root, dir string }{{"absolute", "", filepath.ToSlash(dir)}, {"relative", root, "keys+1+2"}} {
		tc := caddy.NewTestController("dns", "sign testdata/db.miek.nl a.example {\nkey directory "+p.dir+"\n}")
		dnsserver.GetConfig(tc).Root = p.root
		s, err := parse(tc)
		if err != nil {
			t.Fatal(err)
		}
		tags := map[uint16]bool{}
		for _, k := range s.signers[0].keys {
			tags[k.KeyTag] = true
		}
		ok := len(s.signers[0].keys) == 2 && tags[a1] && tags[a2]
		fmt.Printf("PATH %s: %d keys, only its own two: %t\n", p.kind, len(s.signers[0].keys), ok)
		if !ok {
			t.Errorf("%s: want keys %d and %d, got %s", p.kind, a1, a2, keyTag(s.signers[0].keys))
		}
	}
}

// Proof only: the reviewer's case through signing, with and without a key for a.example.
func TestNeighbourSigning(t *testing.T) {
	const zone = "$TTL 30M\n@ IN SOA ns.example.com. h.example.com. ( 1282630060 4H 1H 7D 4H )\n IN NS ns.example.com.\n"
	const old = "a.example. 1800 IN RRSIG SOA 13 2 1800 20190808191936 20190717161936 59725 a.example. eU6gI1OkSEbyt\n"
	for _, own := range []bool{true, false} {
		dir := t.TempDir()
		db := filepath.Join(dir, "db.zone")
		signed := filepath.Join(dir, "db.a.example.signed")
		if err := os.WriteFile(db, []byte(zone), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(signed, []byte(old), 0644); err != nil {
			t.Fatal(err)
		}
		writeKey(t, dir, "a.example+blue.example.", "Ka.example+blue.example")
		want := 0
		if own {
			writeKey(t, dir, "a.example.", "")
			want = 1
		}
		d := filepath.ToSlash(dir)
		tc := caddy.NewTestController("dns", fmt.Sprintf("sign %[1]s/db.zone a.example {\nkey directory %[1]s\ndirectory %[1]s\n}\nsign %[1]s/db.zone a.example+blue.example {\nkey file %[1]s/Ka.example+blue.example\ndirectory %[1]s\n}", d))
		s, err := parse(tc)
		if err != nil {
			t.Fatal(err)
		}
		keys, sigs := 0, 0
		z, err := s.signers[0].Sign(time.Now().UTC())
		if err == nil {
			for _, rr := range z.Apex.SIGSOA {
				if rr.(*dns.RRSIG).TypeCovered == dns.TypeSOA {
					sigs++
				}
			}
			if e, ok := z.Search("a.example."); ok {
				keys = len(e.Type(dns.TypeDNSKEY))
			}
		}
		signAndLog(s.signers[0], fmt.Errorf("proof"))
		after, err := os.ReadFile(signed)
		if err != nil {
			t.Fatal(err)
		}
		kept := string(after) == old
		fmt.Printf("SIGN own key %t: %d DNSKEY, %d SOA signatures, old file kept: %t\n", own, keys, sigs, kept)
		if keys != want || sigs != want || kept == own {
			t.Errorf("own key %t: want %d DNSKEY and SOA signatures", own, want)
		}
	}
}
