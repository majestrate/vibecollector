// Package geoip is the GeoIP provider backed by the local GeoLite2 City
// MMDB files published by sapics/ip-location-db. IPv4 and IPv6 are separate
// files. Lookup reads those files and does no network I/O. Fetch, used by
// vibecollector-ext-resource-fetch, is the only call in this package that
// uses the network.
package geoip

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/majestrate/vibecollector/internal/enrich"
	"github.com/majestrate/vibecollector/internal/enrich/iptoasn"
	"github.com/majestrate/vibecollector/internal/flow"
)

// FileNameIPv4 is the IPv4 city MMDB Fetch writes and the daemon opens.
const FileNameIPv4 = "geolite2-city-ipv4.mmdb"

// FileNameIPv6 is the IPv6 city MMDB Fetch writes and the daemon opens.
const FileNameIPv6 = "geolite2-city-ipv6.mmdb"

// DefaultDatabaseURLv4 is the GeoLite2 City IPv4 database on the same
// sapics/ip-location-db latest release as the IPtoASN database.
const DefaultDatabaseURLv4 = "https://github.com/sapics/ip-location-db/releases/download/latest/geolite2-city-ipv4.mmdb"

// DefaultDatabaseURLv6 is the GeoLite2 City IPv6 database on that release.
const DefaultDatabaseURLv6 = "https://github.com/sapics/ip-location-db/releases/download/latest/geolite2-city-ipv6.mmdb"

// DefaultChecksumURLv4 is the SHA-256 file for DefaultDatabaseURLv4.
const DefaultChecksumURLv4 = "https://github.com/sapics/ip-location-db/releases/download/checksum/geolite2-city-ipv4.mmdb.sha256"

// DefaultChecksumURLv6 is the SHA-256 file for DefaultDatabaseURLv6.
const DefaultChecksumURLv6 = "https://github.com/sapics/ip-location-db/releases/download/checksum/geolite2-city-ipv6.mmdb.sha256"

// DefaultReleaseURL is the GitHub API document for the latest release.
// Fetch reads the sha256 digest of each city asset from it.
const DefaultReleaseURL = iptoasn.DefaultReleaseURL

// DB looks up country, region, city, and coordinates in the two city files.
// Either file may be absent. Lookup, Name, Path, and Close are safe for concurrent callers.
type DB struct {
	mu     sync.RWMutex
	v4Path string
	v6Path string
	v4     *maxminddb.Reader
	v6     *maxminddb.Reader
}

// cityRecord is the sapics city MMDB layout. Latitude and longitude are
// pointers so a missing coordinate is distinct from zero.
type cityRecord struct {
	Country   string   `maxminddb:"country_code"`
	Region    string   `maxminddb:"state1"`
	City      string   `maxminddb:"city"`
	Latitude  *float64 `maxminddb:"latitude"`
	Longitude *float64 `maxminddb:"longitude"`
}

// DatabaseFiles returns the city MMDB paths the daemon opens when the
// enrich.geoip_database_ipv4 and enrich.geoip_database_ipv6 keys are empty.
// Both files sit in the same cache directory as the IPtoASN database.
// The error is iptoasn.CacheDir's error.
func DatabaseFiles() (ipv4, ipv6 string, err error) {
	dir, err := iptoasn.CacheDir("")
	if err != nil {
		return "", "", err
	}
	return filepath.Join(dir, FileNameIPv4), filepath.Join(dir, FileNameIPv6), nil
}

// Open opens the IPv4 and IPv6 city databases. An empty path leaves that
// address family closed. At least one path must name a readable city MMDB.
// A missing file returns an error that reports os.ErrNotExist.
// A file that is not a city MMDB for that family returns an error.
// Open checks the address family and the city database type.
// The caller closes the returned DB.
func Open(ipv4Path, ipv6Path string) (*DB, error) {
	if ipv4Path == "" && ipv6Path == "" {
		return nil, fmt.Errorf("empty database path")
	}
	db := &DB{v4Path: ipv4Path, v6Path: ipv6Path}
	if ipv4Path != "" {
		r, err := openCity(ipv4Path, 4, "city ipv4")
		if err != nil {
			return nil, err
		}
		db.v4 = r
	}
	if ipv6Path != "" {
		r, err := openCity(ipv6Path, 6, "city ipv6")
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		db.v6 = r
	}
	return db, nil
}

func openCity(path string, ipVersion uint, wantType string) (*maxminddb.Reader, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	meta := r.Metadata
	if meta.IPVersion != ipVersion {
		_ = r.Close()
		return nil, fmt.Errorf("%s: ip version %d, want %d", path, meta.IPVersion, ipVersion)
	}
	if !strings.EqualFold(meta.DatabaseType, wantType) && !strings.Contains(strings.ToLower(meta.DatabaseType), "city") {
		_ = r.Close()
		return nil, fmt.Errorf("%s: database type %q", path, meta.DatabaseType)
	}
	return r, nil
}

// Name returns the GeoIP provider name.
func (db *DB) Name() enrich.ProviderName { return enrich.ProviderGeoIP }

// Path returns the IPv4 and IPv6 files Open was given. An empty string means
// that family was not opened.
func (db *DB) Path() (ipv4, ipv6 string) {
	if db == nil {
		return "", ""
	}
	return db.v4Path, db.v6Path
}

// Lookup returns the city record for ip.
// ip may be IPv4-mapped IPv6; Lookup unmaps it before the search.
// IPv4 addresses use the IPv4 file and IPv6 addresses use the IPv6 file.
// A cancelled ctx returns OutcomeError with ErrCode "timeout" and does not read the file.
// A record with a country, region, city, or both coordinates yields OutcomeValue.
// Country is the ISO alpha-2 code, Region is state1, and City is the city name.
// HasLatLon is true only when both coordinates are present.
// No record, a closed family, or a record with none of those fields is OutcomeNoData.
// A read or decode failure is OutcomeError with ErrCode "lookup".
// A nil DB returns OutcomeError with ErrCode "lookup".
// Lookup does not return a Go error.
func (db *DB) Lookup(ctx context.Context, ip netip.Addr) enrich.Result {
	out := enrich.Result{Provider: enrich.ProviderGeoIP}
	if db == nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "lookup"
		return out
	}
	if ctx != nil && ctx.Err() != nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "timeout"
		return out
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	ip = ip.Unmap()
	r := db.v6
	if ip.Is4() {
		r = db.v4
	}
	if r == nil {
		out.Kind = flow.OutcomeNoData
		return out
	}
	res := r.Lookup(ip)
	if err := res.Err(); err != nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "lookup"
		return out
	}
	if !res.Found() {
		out.Kind = flow.OutcomeNoData
		return out
	}
	var rec cityRecord
	if err := res.Decode(&rec); err != nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "lookup"
		return out
	}
	geo := &enrich.Geo{
		Country: strings.ToUpper(strings.TrimSpace(rec.Country)),
		Region:  strings.TrimSpace(rec.Region),
		City:    strings.TrimSpace(rec.City),
	}
	if rec.Latitude != nil && rec.Longitude != nil {
		geo.Lat = *rec.Latitude
		geo.Lon = *rec.Longitude
		geo.HasLatLon = true
	}
	if geo.Country == "" && geo.Region == "" && geo.City == "" && !geo.HasLatLon {
		out.Kind = flow.OutcomeNoData
		return out
	}
	out.Kind = flow.OutcomeValue
	out.Geo = geo
	return out
}

// Close releases both database mappings. It returns the first reader error.
// A nil DB returns nil. Close waits for in-flight Lookup calls before unmapping.
func (db *DB) Close() error {
	if db == nil {
		return nil
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	var err error
	if db.v4 != nil {
		err = db.v4.Close()
		db.v4 = nil
	}
	if db.v6 != nil {
		if cerr := db.v6.Close(); err == nil {
			err = cerr
		}
		db.v6 = nil
	}
	return err
}
