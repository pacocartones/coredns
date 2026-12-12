package sign

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredns/caddy"

	"github.com/miekg/dns"
)

// Review probe for SD1, not part of the change.

const probeZone = `$TTL 3600
@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600
@ IN NS ns1
ns1 IN A 192.0.2.1
`

// probeKey writes a K<zone>+013+<tag>.{key,private} pair with the given flags into dir.
func probeKey(t *testing.T, dir, zone string, flags uint16) {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, fmt.Sprintf("K%s+%03d+%05d", dns.Fqdn(zone), k.Algorithm, k.KeyTag()))
	if err := os.WriteFile(base+".key", []byte(k.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".private", []byte(k.PrivateKeyString(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProbeSD1TwoZonesApex(t *testing.T) {
	dir := t.TempDir()
	probeKey(t, dir, "example.org", 257)
	probeKey(t, dir, "example.net", 257)
	db := filepath.Join(dir, "db.zone")
	if err := os.WriteFile(db, []byte(probeZone), 0o600); err != nil {
		t.Fatal(err)
	}
	input := fmt.Sprintf("sign %s example.org example.net {\n\tkey directory %s\n}", filepath.ToSlash(db), filepath.ToSlash(dir))
	sign, err := parse(caddy.NewTestController("dns", input))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sign.signers {
		z, err := s.Sign(time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		apex, _ := z.Search(s.origin)
		dnskey, cds, cdnskey := len(apex.Type(dns.TypeDNSKEY)), len(apex.Type(dns.TypeCDS)), len(apex.Type(dns.TypeCDNSKEY))
		t.Logf("PROBE zone %s: %d DNSKEY, %d CDS, %d CDNSKEY, %d RRSIG over the SOA", s.origin, dnskey, cds, cdnskey, len(z.SIGSOA))
		if dnskey != 1 || cds != 1 || cdnskey != 1 || len(z.SIGSOA) != 1 {
			t.Errorf("zone %s: want 1 DNSKEY, 1 CDS, 1 CDNSKEY, 1 SOA RRSIG", s.origin)
		}
	}
}

func TestProbeSD1ForeignZSK(t *testing.T) {
	dir := t.TempDir()
	probeKey(t, dir, "example.org", 257)
	probeKey(t, dir, "example.net", 256)
	input := fmt.Sprintf("sign db.example.org example.org {\n\tkey directory %s\n}", filepath.ToSlash(dir))
	sign, err := parse(caddy.NewTestController("dns", input))
	t.Logf("PROBE ZSK of example.net in DIR, block signs example.org: err=%v", err)
	if err != nil {
		t.Fatalf("block fails: %v", err)
	}
	if n := len(sign.signers[0].keys); n != 1 {
		t.Errorf("example.org: want 1 key, got %d", n)
	}
}

func TestProbeSD1OwnZSK(t *testing.T) {
	dir := t.TempDir()
	probeKey(t, dir, "example.org", 257)
	probeKey(t, dir, "example.org", 256)
	input := fmt.Sprintf("sign db.example.org example.org {\n\tkey directory %s\n}", filepath.ToSlash(dir))
	_, err := parse(caddy.NewTestController("dns", input))
	t.Logf("PROBE ZSK of example.org in DIR, block signs example.org: err=%v", err)
	if err == nil || !strings.Contains(err.Error(), "is not a CSK/KSK") {
		t.Errorf("want the zone's own ZSK to fail the block, got %v", err)
	}
}
