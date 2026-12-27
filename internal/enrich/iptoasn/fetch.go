package iptoasn

import (
	"context"
	"net/http"

	"github.com/majestrate/vibecollector/internal/enrich/fetch"
)

// Result is the cache file Fetch left in the directory.
// Path is that file. Updated is true when this call replaced it.
// Stale is true when the refresh failed and Path is the previous readable file.
// RefreshErr is that failure when Stale is true, and nil otherwise.
type Result = fetch.Result

// Source names the files Fetch downloads. An empty DatabaseURL uses
// DefaultDatabaseURL, an empty ReleaseURL uses DefaultReleaseURL, and an
// empty ChecksumURL uses DefaultChecksumURL. A nil Client uses fetch.NewClient.
type Source struct {
	DatabaseURL string
	ReleaseURL  string
	ChecksumURL string
	Client      *http.Client
}

// CacheFile is the IPtoASN MMDB Fetch writes.
// src fills the download URLs and leaves Check as a call to Open.
func CacheFile(src Source) fetch.File {
	return fetch.File{
		Name:        FileName,
		DatabaseURL: databaseURL(src),
		ChecksumURL: checksumURL(src),
		Check:       checkDatabase,
	}
}

// Fetcher returns the shared fetcher for the IPtoASN database.
// An empty Source uses the published URLs and fetch.NewClient.
func Fetcher(src Source) *fetch.Fetcher {
	return &fetch.Fetcher{
		ReleaseURL: releaseURL(src),
		Client:     src.Client,
		Files:      []fetch.File{CacheFile(src)},
	}
}

// Fetch downloads the IPtoASN MMDB into dir and writes FileName there.
// dir is created with mode 0750 when it is missing. The file mode is 0600.
// Fetch writes a temporary file in dir, checks it against the SHA-256 of the
// release asset, opens the file as an MMDB, then renames it onto FileName.
// The digest comes from the GitHub release document. When that document has
// no digest, Fetch uses the checksum file instead.
// When the existing file already has that digest, Fetch does not download the database.
// When the digest or the database cannot be fetched and a previous FileName
// still opens, Fetch returns that path with Stale set and a nil error.
// When no readable copy is present, Fetch returns the refresh error.
// An empty dir returns an error. Source URLs, when set, replace the published locations.
func Fetch(ctx context.Context, dir string, src Source) (Result, error) {
	got, err := Fetcher(src).Fetch(ctx, dir)
	if len(got) == 0 {
		return Result{}, err
	}
	return got[0], err
}

func databaseURL(src Source) string {
	if src.DatabaseURL != "" {
		return src.DatabaseURL
	}
	return DefaultDatabaseURL
}

func releaseURL(src Source) string {
	if src.ReleaseURL != "" {
		return src.ReleaseURL
	}
	return DefaultReleaseURL
}

func checksumURL(src Source) string {
	if src.ChecksumURL != "" {
		return src.ChecksumURL
	}
	return DefaultChecksumURL
}

func checkDatabase(path string) error {
	db, err := Open(path)
	if err != nil {
		return err
	}
	return db.Close()
}
