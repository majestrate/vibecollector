package iptoasn

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/majestrate/vibecollector/internal/enrich"
	"github.com/majestrate/vibecollector/internal/flow"
)

func TestLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeMMDB(t, path, map[string]mmdbtype.DataType{
		"8.8.8.0/24": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(15169),
			"autonomous_system_organization": mmdbtype.String("GOOGLE"),
		},
		"1.1.1.0/24": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(13335),
			"autonomous_system_organization": mmdbtype.String("CLOUDFLARENET"),
		},
		"9.9.9.0/24": mmdbtype.Map{
			"autonomous_system_number": mmdbtype.Uint64(1 << 32),
		},
		"2001:4860:4860::/48": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(15169),
			"autonomous_system_organization": mmdbtype.String("GOOGLE"),
		},
	})
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if db.Name() != enrich.ProviderASN || db.Path() != path {
		t.Fatal(db.Name(), db.Path())
	}
	got, prefix := db.Record(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if got.Kind != flow.OutcomeValue || got.ASN == nil || got.ASN.Number != 15169 || got.ASN.Name != "GOOGLE" || got.ErrCode != "" {
		t.Fatalf("%+v %+v", got, got.ASN)
	}
	if prefix.String() != "8.8.8.0/24" {
		t.Fatal(prefix)
	}
	if again := db.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8")); again.Kind != got.Kind || again.ASN.Number != got.ASN.Number {
		t.Fatalf("lookup %+v", again)
	}
	mapped := db.Lookup(context.Background(), netip.MustParseAddr("::ffff:1.1.1.1"))
	if mapped.Kind != flow.OutcomeValue || mapped.ASN == nil || mapped.ASN.Number != 13335 || mapped.ASN.Name != "CLOUDFLARENET" {
		t.Fatalf("mapped %+v %+v", mapped, mapped.ASN)
	}
	v6 := db.Lookup(context.Background(), netip.MustParseAddr("2001:4860:4860::8888"))
	if v6.Kind != flow.OutcomeValue || v6.ASN == nil || v6.ASN.Number != 15169 {
		t.Fatalf("v6 %+v %+v", v6, v6.ASN)
	}
	miss := db.Lookup(context.Background(), netip.MustParseAddr("203.0.113.1"))
	if miss.Kind != flow.OutcomeNoData || miss.ASN != nil || miss.ErrCode != "" {
		t.Fatalf("miss %+v", miss)
	}
	wide := db.Lookup(context.Background(), netip.MustParseAddr("9.9.9.9"))
	if wide.Kind != flow.OutcomeError || wide.ErrCode != "asn_range" || wide.ASN != nil {
		t.Fatalf("range %+v", wide)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	timed := db.Lookup(ctx, netip.MustParseAddr("8.8.8.8"))
	if timed.Kind != flow.OutcomeError || timed.ErrCode != "timeout" {
		t.Fatalf("timeout %+v", timed)
	}
}

func TestPrefixes(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeMMDB(t, path, map[string]mmdbtype.DataType{
		"8.8.8.0/24": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(15169),
			"autonomous_system_organization": mmdbtype.String("GOOGLE"),
		},
		"2001:4860:4860::/48": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(15169),
			"autonomous_system_organization": mmdbtype.String("GOOGLE"),
		},
		"1.1.1.0/24": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(13335),
			"autonomous_system_organization": mmdbtype.String("CLOUDFLARENET"),
		},
		"4.4.4.0/24": mmdbtype.Map{
			"autonomous_system_number": mmdbtype.Uint32(3356),
		},
		"4.4.5.0/24": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(3356),
			"autonomous_system_organization": mmdbtype.String("LEVEL3"),
		},
		"9.9.9.0/24": mmdbtype.Map{
			"autonomous_system_number": mmdbtype.Uint64(1 << 32),
		},
	})
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	name, prefs, ok := db.Prefixes(15169)
	if !ok || name != "GOOGLE" || len(prefs) != 2 {
		t.Fatalf("%s %v %v", name, prefs, ok)
	}
	got := []string{prefs[0].String(), prefs[1].String()}
	want := []string{"8.8.8.0/24", "2001:4860:4860::/48"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
	prefs[0] = netip.MustParsePrefix("0.0.0.0/8")
	_, again, ok := db.Prefixes(15169)
	if !ok || again[0] == prefs[0] {
		t.Fatal("prefix slice aliases the index")
	}
	if _, prefs, ok = db.Prefixes(13335); !ok || len(prefs) != 1 || prefs[0].String() != "1.1.1.0/24" {
		t.Fatal(prefs, ok)
	}
	if n, _, ok := db.Prefixes(3356); !ok || n != "LEVEL3" {
		t.Fatalf("name %q ok %v", n, ok)
	}
	if _, _, ok := db.Prefixes(999); ok {
		t.Fatal("missing asn")
	}
	if _, _, ok := db.Prefixes(0); ok {
		t.Fatal("asn 0")
	}
	n, p, ok := (*DB)(nil).Prefixes(15169)
	if ok || n != "" || p != nil {
		t.Fatal(n, p, ok)
	}
}

func TestOpenRejects(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("empty path")
	}
	missing := filepath.Join(t.TempDir(), "missing.mmdb")
	if _, err := Open(missing); err == nil || !os.IsNotExist(err) {
		t.Fatal(err)
	}
	garbage := filepath.Join(t.TempDir(), "garbage.mmdb")
	if err := os.WriteFile(garbage, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(garbage); err == nil {
		t.Fatal("opened garbage")
	}
	if err := (&DB{}).Close(); err != nil {
		t.Fatal(err)
	}
}

func writeMMDB(t *testing.T, path string, records map[string]mmdbtype.DataType) {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            "GeoLite2-ASN",
		Description:             map[string]string{"en": "test"},
		IPVersion:               6,
		RecordSize:              24,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for cidr, rec := range records {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Insert(network, rec); err != nil {
			t.Fatal(cidr, err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := w.WriteTo(f); err != nil {
		t.Fatal(err)
	}
}
