package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/majestrate/vibecollector/internal/enrich"
	"github.com/majestrate/vibecollector/internal/enrich/geoip"
	"github.com/majestrate/vibecollector/internal/flow"
)

func TestOpenGeoIP(t *testing.T) {
	missing4 := filepath.Join(t.TempDir(), "missing-v4.mmdb")
	missing6 := filepath.Join(t.TempDir(), "missing-v6.mmdb")
	p, closer, err := openGeoIP(missing4, missing6)
	if err != nil || closer != nil || p == nil || p.Name() != enrich.ProviderGeoIP {
		t.Fatal(err)
	}
	miss := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if miss.Kind != flow.OutcomeNotConfigured {
		t.Fatalf("%+v", miss)
	}
	garbage := filepath.Join(t.TempDir(), "bad.mmdb")
	if err := os.WriteFile(garbage, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openGeoIP(garbage, missing6); err == nil {
		t.Fatal("opened garbage")
	}
	dir := t.TempDir()
	v4 := filepath.Join(dir, geoip.FileNameIPv4)
	v6 := filepath.Join(dir, geoip.FileNameIPv6)
	writeCityDB(t, v4, 4, "city ipv4", "8.8.8.0/24")
	writeCityDB(t, v6, 6, "city ipv6", "2001:4860:4860::/48")
	p, closer, err = openGeoIP(v4, v6)
	if err != nil || closer == nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closer.Close() })
	got := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if got.Kind != flow.OutcomeValue || got.Geo == nil || got.Geo.Country != "US" || got.Geo.City != "Mountain View" {
		t.Fatalf("%+v %+v", got, got.Geo)
	}
	v6got := p.Lookup(context.Background(), netip.MustParseAddr("2001:4860:4860::8888"))
	if v6got.Kind != flow.OutcomeValue || v6got.Geo == nil || v6got.Geo.Country != "US" {
		t.Fatalf("v6 %+v %+v", v6got, v6got.Geo)
	}
	p, closer, err = openGeoIP(v4, missing6)
	if err != nil || closer == nil {
		t.Fatal(err)
	}
	_ = closer.Close()
	if p.Lookup(context.Background(), netip.MustParseAddr("2001:4860:4860::8888")).Kind != flow.OutcomeNoData {
		t.Fatal("missing ipv6 family")
	}
}

func TestGeoIPProviderUsesXDGCache(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", base)
	t.Setenv("HOME", t.TempDir())
	dir := filepath.Join(base, "vibecollector")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeCityDB(t, filepath.Join(dir, geoip.FileNameIPv4), 4, "city ipv4", "8.8.8.0/24")
	writeCityDB(t, filepath.Join(dir, geoip.FileNameIPv6), 6, "city ipv6", "2001:4860:4860::/48")
	p, closer, err := geoipProvider("", "")
	if err != nil || closer == nil {
		t.Fatal(err)
	}
	got := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	_ = closer.Close()
	if got.Kind != flow.OutcomeValue || got.Geo == nil || got.Geo.City != "Mountain View" {
		t.Fatalf("%+v %+v", got, got.Geo)
	}

	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")
	p, closer, err = geoipProvider("", "")
	if err != nil || closer != nil || p == nil {
		t.Fatal(err)
	}
	if p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8")).Kind != flow.OutcomeNotConfigured {
		t.Fatal("expected stub without a cache directory")
	}
}

func writeCityDB(t *testing.T, path string, ipVersion int, dbType, cidr string) {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: dbType,
		Description:  map[string]string{"en": "test"},
		IPVersion:    ipVersion,
		RecordSize:   24,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	rec := mmdbtype.Map{
		"country_code": mmdbtype.String("US"),
		"state1":       mmdbtype.String("California"),
		"city":         mmdbtype.String("Mountain View"),
		"latitude":     mmdbtype.Float64(37.4056),
		"longitude":    mmdbtype.Float64(-122.0775),
	}
	if err := w.Insert(network, rec); err != nil {
		t.Fatal(err)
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
