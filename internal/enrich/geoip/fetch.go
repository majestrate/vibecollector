package geoip

import (
	"context"
	"net/http"

	"github.com/majestrate/vibecollector/internal/enrich/fetch"
)

// Result is one cache file Fetch left in the directory.
// Path is that file. Updated is true when this call replaced it.
// Stale is true when the refresh failed and Path is the previous readable file.
// RefreshErr is that failure when Stale is true, and nil otherwise.
type Result = fetch.Result

// Source names the files Fetch downloads. An empty URL uses the published
// default for that file. A nil Client uses fetch.NewClient.
type Source struct {
	DatabaseURLv4 string
	DatabaseURLv6 string
	ReleaseURL    string
	ChecksumURLv4 string
	ChecksumURLv6 string
	Client        *http.Client
}

// CacheFiles are the IPv4 and IPv6 city MMDBs Fetch writes.
// src fills the download URLs and leaves Check as a call to openCity.
func CacheFiles(src Source) []fetch.File {
	return []fetch.File{
		{Name: FileNameIPv4, DatabaseURL: urlOr(src.DatabaseURLv4, DefaultDatabaseURLv4), ChecksumURL: urlOr(src.ChecksumURLv4, DefaultChecksumURLv4), Check: checkIPv4},
		{Name: FileNameIPv6, DatabaseURL: urlOr(src.DatabaseURLv6, DefaultDatabaseURLv6), ChecksumURL: urlOr(src.ChecksumURLv6, DefaultChecksumURLv6), Check: checkIPv6},
	}
}

// Fetcher returns the shared fetcher for both city databases.
// An empty Source uses the published URLs and fetch.NewClient.
func Fetcher(src Source) *fetch.Fetcher {
	return &fetch.Fetcher{
		ReleaseURL: urlOr(src.ReleaseURL, DefaultReleaseURL),
		Client:     src.Client,
		Files:      CacheFiles(src),
	}
}

// Fetch downloads both GeoLite2 City MMDB files into dir.
// dir is created with mode 0750 when it is missing. Each file mode is 0600.
// Fetch writes a temporary file, checks it against the SHA-256 of the release
// asset, opens the file as a city MMDB, then renames it onto the cache name.
// The digest comes from the GitHub release document. When that document has
// no digest, Fetch uses the checksum file instead.
// When the existing file already has that digest, Fetch does not download that database.
// When one file cannot be refreshed and a previous copy still opens, that
// file's result has Stale set. Fetch still refreshes the other file.
// When a file cannot be refreshed and no readable copy is present, Fetch
// still attempts the other file, then returns the results and the first error.
// An empty dir returns an error. Source URLs, when set, replace the published locations.
func Fetch(ctx context.Context, dir string, src Source) ([]Result, error) {
	return Fetcher(src).Fetch(ctx, dir)
}

func urlOr(got, fallback string) string {
	if got != "" {
		return got
	}
	return fallback
}

func checkIPv4(path string) error {
	r, err := openCity(path, 4, "city ipv4")
	if err != nil {
		return err
	}
	return r.Close()
}

func checkIPv6(path string) error {
	r, err := openCity(path, 6, "city ipv6")
	if err != nil {
		return err
	}
	return r.Close()
}
