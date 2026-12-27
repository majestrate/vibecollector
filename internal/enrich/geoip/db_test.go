package geoip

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

func TestLookup(t *testing.T) {
	dir := t.TempDir()
	v4 := filepath.Join(dir, FileNameIPv4)
	v6 := filepath.Join(dir, FileNameIPv6)
	writeCity(t, v4, 4, "city ipv4", map[string]mmdbtype.DataType{
		"8.8.8.0/24": cityMap("US", "California", "Mountain View", 37.4056, -122.0775),
		"4.2.2.0/24": cityMap("us", "South Carolina", "Greenville", 34.8308, -82.3507),
		"9.9.9.0/24": mmdbtype.Map{
			"country_code": mmdbtype.String("US"),
		},
	})
	writeCity(t, v6, 6, "city ipv6", map[string]mmdbtype.DataType{
		"2001:4860:4860::/48": cityMap("US", "", "", 37.751, -97.822),
	})
	db, err := Open(v4, v6)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if db.Name() != enrich.ProviderGeoIP {
		t.Fatal(db.Name())
	}
	got4, got6 := db.Path()
	if got4 != v4 || got6 != v6 {
		t.Fatal(got4, got6)
	}

	got := db.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if got.Kind != flow.OutcomeValue || got.Geo == nil || got.Geo.Country != "US" || got.Geo.Region != "California" || got.Geo.City != "Mountain View" || !got.Geo.HasLatLon {
		t.Fatalf("%+v %+v", got, got.Geo)
	}
	if got.Geo.Lat != 37.4056 || got.Geo.Lon != -122.0775 {
		t.Fatalf("coords %+v", got.Geo)
	}
	mapped := db.Lookup(context.Background(), netip.MustParseAddr("::ffff:4.2.2.2"))
	if mapped.Kind != flow.OutcomeValue || mapped.Geo == nil || mapped.Geo.City != "Greenville" || mapped.Geo.Country != "US" {
		t.Fatalf("mapped %+v %+v", mapped, mapped.Geo)
	}
	countryOnly := db.Lookup(context.Background(), netip.MustParseAddr("9.9.9.9"))
	if countryOnly.Kind != flow.OutcomeValue || countryOnly.Geo == nil || countryOnly.Geo.Country != "US" || countryOnly.Geo.HasLatLon {
		t.Fatalf("country %+v %+v", countryOnly, countryOnly.Geo)
	}
	v6got := db.Lookup(context.Background(), netip.MustParseAddr("2001:4860:4860::8888"))
	if v6got.Kind != flow.OutcomeValue || v6got.Geo == nil || v6got.Geo.Country != "US" || !v6got.Geo.HasLatLon || v6got.Geo.City != "" {
		t.Fatalf("v6 %+v %+v", v6got, v6got.Geo)
	}
	miss := db.Lookup(context.Background(), netip.MustParseAddr("1.1.1.1"))
	if miss.Kind != flow.OutcomeNoData || miss.Geo != nil {
		t.Fatalf("miss %+v", miss)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	timed := db.Lookup(ctx, netip.MustParseAddr("8.8.8.8"))
	if timed.Kind != flow.OutcomeError || timed.ErrCode != "timeout" {
		t.Fatalf("timeout %+v", timed)
	}
	if (*DB)(nil).Lookup(context.Background(), netip.MustParseAddr("8.8.8.8")).ErrCode != "lookup" {
		t.Fatal("nil db")
	}
}

func TestLookupOneFamily(t *testing.T) {
	dir := t.TempDir()
	v4 := filepath.Join(dir, FileNameIPv4)
	writeCity(t, v4, 4, "city ipv4", map[string]mmdbtype.DataType{
		"8.8.8.0/24": cityMap("US", "California", "Mountain View", 37.4056, -122.0775),
	})
	db, err := Open(v4, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if db.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8")).Kind != flow.OutcomeValue {
		t.Fatal("ipv4")
	}
	if db.Lookup(context.Background(), netip.MustParseAddr("2001:4860:4860::8888")).Kind != flow.OutcomeNoData {
		t.Fatal("ipv6 family closed")
	}
}

func TestOpenRejects(t *testing.T) {
	if _, err := Open("", ""); err == nil {
		t.Fatal("empty paths")
	}
	missing := filepath.Join(t.TempDir(), "missing.mmdb")
	if _, err := Open(missing, ""); err == nil || !os.IsNotExist(err) {
		t.Fatal(err)
	}
	garbage := filepath.Join(t.TempDir(), "garbage.mmdb")
	if err := os.WriteFile(garbage, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(garbage, ""); err == nil {
		t.Fatal("opened garbage")
	}
	dir := t.TempDir()
	v6 := filepath.Join(dir, FileNameIPv6)
	writeCity(t, v6, 6, "city ipv6", map[string]mmdbtype.DataType{
		"2001:4860:4860::/48": cityMap("US", "", "", 37.751, -97.822),
	})
	if _, err := Open(v6, ""); err == nil {
		t.Fatal("ipv6 file opened as ipv4")
	}
	asn := filepath.Join(dir, "asn.mmdb")
	writeCity(t, asn, 6, "GeoLite2-ASN", map[string]mmdbtype.DataType{
		"8.8.8.0/24": mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(15169)},
	})
	if _, err := Open("", asn); err == nil {
		t.Fatal("asn file opened as city")
	}
	if err := (*DB)(nil).Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenEmptyDescription(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileNameIPv4)
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: "city ipv4",
		Description:  map[string]string{},
		IPVersion:    4,
		RecordSize:   24,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, network, err := net.ParseCIDR("8.8.8.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Insert(network, cityMap("US", "California", "Mountain View", 37.4056, -122.0775)); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteTo(f); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	got := db.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if got.Kind != flow.OutcomeValue || got.Geo == nil || got.Geo.City != "Mountain View" {
		t.Fatalf("%+v %+v", got, got.Geo)
	}
}

func TestDatabaseFiles(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", base)
	t.Setenv("HOME", t.TempDir())
	v4, v6, err := DatabaseFiles()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "vibecollector")
	if v4 != filepath.Join(dir, FileNameIPv4) || v6 != filepath.Join(dir, FileNameIPv6) {
		t.Fatal(v4, v6)
	}
}

func cityMap(country, region, city string, lat, lon float64) mmdbtype.Map {
	return mmdbtype.Map{
		"country_code": mmdbtype.String(country),
		"state1":       mmdbtype.String(region),
		"city":         mmdbtype.String(city),
		"latitude":     mmdbtype.Float64(lat),
		"longitude":    mmdbtype.Float64(lon),
	}
}

func writeCity(t *testing.T, path string, ipVersion int, dbType string, records map[string]mmdbtype.DataType) {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            dbType,
		Description:             map[string]string{"en": "test"},
		IPVersion:               ipVersion,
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
