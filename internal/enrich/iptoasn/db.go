// Package iptoasn is the ASN provider backed by a local IPtoASN MMDB file.
// Lookup reads that file and does no network I/O. Fetch, used by
// vibecollector-ext-resource-fetch, is the only call in this package that uses the network.
package iptoasn

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sync"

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
// The reverse map from ASN to prefixes is built lazily on the first Prefixes
// call and cached in memory for subsequent calls.
// Lookup, Record, Prefixes, and Close are safe for concurrent callers.
type DB struct {
	indexMu sync.Mutex
	mu      sync.RWMutex
	path    string
	r       *maxminddb.Reader
	indexed bool
	byASN   map[uint32]asnNets
}

type asnRecord struct {
	Number uint64 `maxminddb:"autonomous_system_number"`
	Name   string `maxminddb:"autonomous_system_organization,maxsize:4096"`
}

// asnNets is the organization and prefixes stored for one ASN.
// prefixes is sorted and has no duplicate. name is the first non-empty organization.
type asnNets struct {
	name     string
	prefixes []netip.Prefix
}

// Open opens path and checks that the file is a readable MMDB.
// path is the file the caller names. An empty path, a missing file, an
// empty file, and a file that is not a valid database return an error.
// A missing file returns an error that reports os.ErrNotExist.
// The reverse prefix index used by Prefixes is deferred until the first
// Prefixes call so startup does not allocate that table unless needed.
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
// A nil DB or a DB whose file is closed returns OutcomeError with ErrCode "lookup".
// Lookup does not return a Go error.
func (db *DB) Lookup(ctx context.Context, ip netip.Addr) enrich.Result {
	out, _ := db.Record(ctx, ip)
	return out
}

// Record returns the same outcome as Lookup.
// Prefix is the network stored for ip when the outcome is value.
// Otherwise Prefix is the zero prefix. ip may be IPv4-mapped IPv6.
// A nil DB or a closed file returns OutcomeError with ErrCode "lookup".
func (db *DB) Record(ctx context.Context, ip netip.Addr) (enrich.Result, netip.Prefix) {
	out := enrich.Result{Provider: enrich.ProviderASN}
	if db == nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "lookup"
		return out, netip.Prefix{}
	}
	if ctx != nil && ctx.Err() != nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "timeout"
		return out, netip.Prefix{}
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	if db.r == nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "lookup"
		return out, netip.Prefix{}
	}
	res := db.r.Lookup(ip.Unmap())
	if err := res.Err(); err != nil || !res.Found() {
		if err != nil {
			out.Kind = flow.OutcomeError
			out.ErrCode = "lookup"
			return out, netip.Prefix{}
		}
		out.Kind = flow.OutcomeNoData
		return out, netip.Prefix{}
	}
	var rec asnRecord
	if err := res.Decode(&rec); err != nil {
		out.Kind = flow.OutcomeError
		out.ErrCode = "lookup"
		return out, netip.Prefix{}
	}
	if rec.Number == 0 {
		out.Kind = flow.OutcomeNoData
		return out, netip.Prefix{}
	}
	if rec.Number > math.MaxUint32 {
		out.Kind = flow.OutcomeError
		out.ErrCode = "asn_range"
		return out, netip.Prefix{}
	}
	out.Kind = flow.OutcomeValue
	out.ASN = &enrich.ASN{Number: uint32(rec.Number), Name: rec.Name}
	return out, res.Prefix()
}

// Prefixes returns the networks stored for asn, ordered by address and then prefix length.
// name is the first non-empty organization stored with those networks.
// ok is false when asn is absent, including when db is nil or closed before the
// index was built. The first call builds and caches the in-memory ASN index from
// the local MMDB without blocking concurrent Lookup or Record calls; subsequent
// calls read that cache. The returned slice is a copy. Prefixes does no network I/O.
func (db *DB) Prefixes(asn uint32) (name string, prefixes []netip.Prefix, ok bool) {
	if db == nil {
		return "", nil, false
	}
	db.mu.RLock()
	if db.indexed {
		rec, ok := db.byASN[asn]
		db.mu.RUnlock()
		if !ok {
			return "", nil, false
		}
		out := make([]netip.Prefix, len(rec.prefixes))
		copy(out, rec.prefixes)
		return rec.name, out, true
	}
	db.mu.RUnlock()

	db.indexMu.Lock()
	defer db.indexMu.Unlock()

	db.mu.RLock()
	if db.indexed {
		rec, ok := db.byASN[asn]
		db.mu.RUnlock()
		if !ok {
			return "", nil, false
		}
		out := make([]netip.Prefix, len(rec.prefixes))
		copy(out, rec.prefixes)
		return rec.name, out, true
	}
	if db.r == nil {
		db.mu.RUnlock()
		return "", nil, false
	}
	idx, err := buildIndex(db.r)
	db.mu.RUnlock()
	if err != nil {
		return "", nil, false
	}

	db.mu.Lock()
	if db.r == nil {
		db.mu.Unlock()
		return "", nil, false
	}
	db.byASN = idx
	db.indexed = true
	rec, ok := db.byASN[asn]
	db.mu.Unlock()
	if !ok {
		return "", nil, false
	}
	out := make([]netip.Prefix, len(rec.prefixes))
	copy(out, rec.prefixes)
	return rec.name, out, true
}

// buildIndex walks every network once. IPv4 aliases inside an IPv6 database are visited once.
// A decode error is returned. A number of 0 or above uint32 max is skipped.
func buildIndex(r *maxminddb.Reader) (map[uint32]asnNets, error) {
	byASN := map[uint32]asnNets{}
	for res := range r.Networks() {
		if err := res.Err(); err != nil {
			return nil, err
		}
		if !res.Found() {
			continue
		}
		var rec asnRecord
		if err := res.Decode(&rec); err != nil {
			return nil, err
		}
		if rec.Number == 0 || rec.Number > math.MaxUint32 {
			continue
		}
		prefix := res.Prefix()
		if !prefix.IsValid() {
			continue
		}
		asn := uint32(rec.Number)
		cur := byASN[asn]
		if cur.name == "" && rec.Name != "" {
			cur.name = rec.Name
		}
		cur.prefixes = append(cur.prefixes, prefix)
		byASN[asn] = cur
	}
	for asn, cur := range byASN {
		slices.SortFunc(cur.prefixes, comparePrefix)
		src := append([]netip.Prefix(nil), cur.prefixes...)
		deduped := make([]netip.Prefix, 0, len(src))
		var prev netip.Prefix
		for i, p := range src {
			if i > 0 && p == prev {
				continue
			}
			deduped = append(deduped, p)
			prev = p
		}
		cur.prefixes = deduped
		byASN[asn] = cur
	}
	return byASN, nil
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// Close releases the database mapping and any lazily built prefix index.
// It returns the reader error. A nil DB returns nil. Close waits for in-flight
// Lookup, Record, and index builds before unmapping.
func (db *DB) Close() error {
	if db == nil {
		return nil
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.byASN = nil
	db.indexed = false
	if db.r == nil {
		return nil
	}
	err := db.r.Close()
	db.r = nil
	return err
}
