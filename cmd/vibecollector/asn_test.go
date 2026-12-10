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
	"github.com/majestrate/vibecollector/internal/flow"
)

func TestOpenASN(t *testing.T) {
	p, closer, err := openASN(filepath.Join(t.TempDir(), "missing.mmdb"))
	if err != nil || closer != nil || p == nil || p.Name() != enrich.ProviderASN {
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
	if _, _, err := openASN(garbage); err == nil {
		t.Fatal("opened garbage")
	}
	path := filepath.Join(t.TempDir(), "iptoasn-asn.mmdb")
	writeASN(t, path)
	p, closer, err = openASN(path)
	if err != nil || closer == nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closer.Close() })
	got := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if got.Kind != flow.OutcomeValue || got.ASN == nil || got.ASN.Number != 15169 || got.ASN.Name != "GOOGLE" {
		t.Fatalf("%+v %+v", got, got.ASN)
	}
	if _, _, err := openASN(""); err != nil {
		t.Fatal(err)
	}
}

func TestASNProviderUsesXDGCache(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", base)
	t.Setenv("HOME", t.TempDir())
	dir := filepath.Join(base, "vibecollector")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "iptoasn-asn.mmdb")
	writeASN(t, path)
	p, closer, err := asnProvider("")
	if err != nil || closer == nil {
		t.Fatal(err)
	}
	got := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	_ = closer.Close()
	if got.Kind != flow.OutcomeValue || got.ASN == nil || got.ASN.Number != 15169 {
		t.Fatalf("%+v %+v", got, got.ASN)
	}

	t.Setenv("XDG_CACHE_HOME", "relative")
	home := t.TempDir()
	t.Setenv("HOME", home)
	homePath := filepath.Join(home, ".cache", "vibecollector", "iptoasn-asn.mmdb")
	if err := os.MkdirAll(filepath.Dir(homePath), 0o750); err != nil {
		t.Fatal(err)
	}
	writeASN(t, homePath)
	p, closer, err = asnProvider("")
	if err != nil || closer == nil {
		t.Fatal(err)
	}
	got = p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	_ = closer.Close()
	if got.Kind != flow.OutcomeValue || got.ASN == nil || got.ASN.Number != 15169 {
		t.Fatalf("home %+v %+v", got, got.ASN)
	}

	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")
	p, closer, err = asnProvider("")
	if err != nil || closer != nil || p == nil {
		t.Fatal(err)
	}
	if p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8")).Kind != flow.OutcomeNotConfigured {
		t.Fatal("expected stub without a cache directory")
	}
}

func writeASN(t *testing.T, path string) {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: "GeoLite2-ASN",
		Description:  map[string]string{"en": "test"},
		IPVersion:    6,
		RecordSize:   24,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, network, err := net.ParseCIDR("8.8.8.0/24")
	if err != nil {
		t.Fatal(err)
	}
	rec := mmdbtype.Map{
		"autonomous_system_number":       mmdbtype.Uint32(15169),
		"autonomous_system_organization": mmdbtype.String("GOOGLE"),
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
