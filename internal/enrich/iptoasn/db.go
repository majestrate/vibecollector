// Package iptoasn is the ASN provider backed by a local IPtoASN MMDB file.
// Lookup reads that file and does no network I/O. Fetch, used by
// vibecollector-ext-resource-fetch, is the only call in this package that uses the network.
package iptoasn

import (
	"context"
	"fmt"
	"math"
	"net/netip"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/majestrate/vibecollector/internal/enrich"
	"github.com/majestrate/vibecollector/internal/flow"
)

// FileName is the MMDB file Fetch writes and the daemon opens.
const FileName = "iptoasn-asn.mmdb"

// DefaultDatabaseURL is the combined IPv4 and IPv6 IPtoASN database
// published by sapics/ip-location-db. The records use the GeoLite2-ASN
// fields autonomous_system_number and autonomous_system_organization.
const DefaultDatabaseURL = "https://github.com/sapics/ip-location-db/releases/download/latest/iptoasn-asn.mmdb"

// DefaultChecksumURL is the SHA-256 file for DefaultDatabaseURL.
// The body is a hex digest, then whitespace, then the file name.
// That file can lag the database asset. Fetch prefers DefaultReleaseURL.
const DefaultChecksumURL = "https://github.com/sapics/ip-location-db/releases/download/checksum/iptoasn-asn.mmdb.sha256"

// DefaultReleaseURL is the GitHub API document for the latest release.
// Fetch reads the sha256 digest of the iptoasn-asn.mmdb asset from it.
const DefaultReleaseURL = "https://api.github.com/repos/sapics/ip-location-db/releases/tags/latest"

// DB looks up autonomous system number and organization in one MMDB file.
// Lookup is safe for concurrent callers. Close is not, and it must run
// only after the last Lookup has returned.
type DB struct {
	path string
	r    *maxminddb.Reader
}

type asnRecord struct {
	Number uint64 `maxminddb:"autonomous_system_number"`
	Name   string `maxminddb:"autonomous_system_organization,maxsize:4096"`
}

// Open opens path and checks that the file is a readable MMDB.
// path is the file the caller names. An empty path, a missing file, an
// empty file, and a file that is not a valid database return an error.
// A missing file returns an error that reports os.ErrNotExist.
// The caller closes the returned DB.
func Open(path string) (*DB, error) {
	if path == "" {
		return nil, fmt.Errorf("empty database path")
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	if err := r.Verify(); err != nil {
		_ = r.Close()
		return nil, err
	}
	return &DB{path: path, r: r}, nil
}

// Name returns the ASN provider name.
func (db *DB) Name() enrich.ProviderName { return enrich.ProviderASN }

// Path returns the file Open was given.
func (db *DB) Path() string {
	if db == nil {
		return ""
	}
	return db.path
}

// Lookup returns the autonomous system for ip.
// ip may be IPv4-mapped IPv6; Lookup unmaps it before the search.
// A cancelled ctx returns OutcomeError with ErrCode "timeout" and does not read the file.
// A record yields OutcomeValue. Number is the autonomous system number and Name is the organization.
// No record, or a record whose number is 0, is OutcomeNoData.
// A number above uint32 max is OutcomeError with ErrCode "asn_range".
// A read or decode failure is OutcomeError with ErrCode "lookup".
// Lookup does not return a Go error.
func (db *DB) Lookup(ctx context.Context, ip netip.Addr) enrich.Result {
	out := enrich.Result{Provider: enrich.ProviderASN}
	if ctx != nil && ctx.Err() != nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "timeout"
		return out
	}
	res := db.r.Lookup(ip.Unmap())
	if err := res.Err(); err != nil || !res.Found() {
		if err != nil {
			out.Kind = flow.OutcomeError
			out.ErrCode = "lookup"
			return out
		}
		out.Kind = flow.OutcomeNoData
		return out
	}
	var rec asnRecord
	if err := res.Decode(&rec); err != nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "lookup"
		return out
	}
	if rec.Number == 0 {
		out.Kind = flow.OutcomeNoData
		return out
	}
	if rec.Number > math.MaxUint32 {
		out.Kind = flow.OutcomeError
		out.ErrCode = "asn_range"
		return out
	}
	out.Kind = flow.OutcomeValue
	out.ASN = &enrich.ASN{Number: uint32(rec.Number), Name: rec.Name}
	return out
}

// Close releases the database mapping. It returns the reader error.
// A nil DB returns nil. Close must not run concurrent with Lookup.
func (db *DB) Close() error {
	if db == nil || db.r == nil {
		return nil
	}
	err := db.r.Close()
	db.r = nil
	return err
}
