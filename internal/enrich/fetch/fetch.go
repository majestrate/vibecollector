// Package fetch downloads MMDB files from a GitHub release into a cache directory.
// vibecollector-ext-resource-fetch uses one Fetcher for the IPtoASN database
// and the GeoLite2 City databases. Lookup packages do not call this package.
package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/majestrate/vibecollector/internal/version"
)

// RepoURL is the GitHub repository named in the User-Agent.
const RepoURL = "https://github.com/majestrate/vibecollector"

// UserAgent returns the User-Agent Fetch sends on every request.
// The value is vibecollector-ext-resource-fetch/ followed by version.Version
// and RepoURL in parentheses.
func UserAgent() string {
	return "vibecollector-ext-resource-fetch/" + version.Version + " (" + RepoURL + ")"
}

// MaxDatabaseBytes is the largest MMDB Fetch will write.
// The published IPv4 city database is about 26 MiB.
const MaxDatabaseBytes = 128 << 20

// Result is one cache file Fetch left in the directory.
// Path is that file. Updated is true when this call replaced it.
// Stale is true when the refresh failed and Path is the previous readable file.
// RefreshErr is that failure when Stale is true, and nil otherwise.
type Result struct {
	Path       string
	Updated    bool
	Stale      bool
	RefreshErr error
}

// Check opens path and returns nil when the file is a usable database for that cache name.
// Fetch calls Check on a downloaded file before renaming it, and on an existing
// file when a refresh fails.
type Check func(path string) error

// File is one MMDB Fetch writes into the cache directory.
// Name is the cache file name. DatabaseURL is the download location.
// ChecksumURL is the fallback SHA-256 file used when the release document
// has no digest for Name. Check validates a local copy.
type File struct {
	Name        string
	DatabaseURL string
	ChecksumURL string
	Check       Check
}

// Fetcher downloads Files into a cache directory.
// An empty ReleaseURL skips the GitHub release document and uses each
// file's ChecksumURL. A nil Client uses NewClient.
type Fetcher struct {
	ReleaseURL string
	Client     *http.Client
	Files      []File
}

// NewClient returns an HTTP client with compression disabled and a
// five-minute timeout. Fetch disables compression so the downloaded bytes
// match the published digest.
func NewClient() *http.Client {
	return &http.Client{
		Timeout:   5 * time.Minute,
		Transport: &http.Transport{DisableCompression: true},
	}
}

// Fetch downloads each file in f.Files into dir.
// dir is created with mode 0750 when it is missing. Each file mode is 0600.
// Fetch writes a temporary file, checks it against the SHA-256 of the release
// asset, calls File.Check, then renames it onto the cache name.
// The digest comes from the GitHub release document. When that document has
// no digest for a file, Fetch uses that file's checksum URL instead.
// When the existing file already has that digest, Fetch does not download that database.
// When one file cannot be refreshed and a previous copy still passes Check,
// that file's result has Stale set. Fetch still refreshes the other files.
// When a file cannot be refreshed and no readable copy is present, Fetch
// still attempts the other files, then returns the results and the first error.
// An empty dir, an empty Files list, a file with an empty Name, DatabaseURL,
// or Check, returns an error. A nil Fetcher returns an error.
func (f *Fetcher) Fetch(ctx context.Context, dir string) ([]Result, error) {
	if f == nil {
		return nil, fmt.Errorf("nil fetcher")
	}
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("empty cache directory")
	}
	if len(f.Files) == 0 {
		return nil, fmt.Errorf("no files")
	}
	for _, file := range f.Files {
		name := strings.TrimSpace(file.Name)
		if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
			return nil, fmt.Errorf("invalid file name %q", file.Name)
		}
		if strings.TrimSpace(file.DatabaseURL) == "" || file.Check == nil {
			return nil, fmt.Errorf("incomplete file")
		}
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	client := f.Client
	if client == nil {
		client = NewClient()
	}
	release, releaseErr := f.loadRelease(ctx, client)
	out := make([]Result, 0, len(f.Files))
	var firstErr error
	for _, file := range f.Files {
		got, err := f.fetchOne(ctx, client, dir, file, release, releaseErr)
		out = append(out, got)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return out, firstErr
}

type releaseAsset struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

func (f *Fetcher) loadRelease(ctx context.Context, client *http.Client) ([]releaseAsset, error) {
	if strings.TrimSpace(f.ReleaseURL) == "" {
		return nil, fmt.Errorf("empty release url")
	}
	body, err := getLimited(ctx, client, f.ReleaseURL, 4<<20, "release")
	if err != nil {
		return nil, err
	}
	var rel struct {
		Assets []releaseAsset `json:"assets"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, err
	}
	return rel.Assets, nil
}

func (f *Fetcher) fetchOne(ctx context.Context, client *http.Client, dir string, file File, release []releaseAsset, releaseErr error) (Result, error) {
	dest := filepath.Join(dir, file.Name)
	sum, err := expectedSum(ctx, client, file, release, releaseErr)
	if err != nil {
		return keep(dest, file, err)
	}
	have, err := fileSHA256(dest)
	if err == nil && have == sum {
		return Result{Path: dest}, nil
	}
	if err := install(ctx, client, file, dest, sum); err != nil {
		return keep(dest, file, err)
	}
	return Result{Path: dest, Updated: true}, nil
}

func expectedSum(ctx context.Context, client *http.Client, file File, release []releaseAsset, releaseErr error) (string, error) {
	if releaseErr == nil {
		sum, err := digestFor(release, file.Name)
		if err == nil {
			return sum, nil
		}
		releaseErr = err
	}
	if strings.TrimSpace(file.ChecksumURL) == "" {
		return "", releaseErr
	}
	fileSum, fileErr := fetchSum(ctx, client, file.ChecksumURL)
	if fileErr == nil {
		return fileSum, nil
	}
	if releaseErr == nil || strings.Contains(releaseErr.Error(), "empty release url") {
		return "", fileErr
	}
	return "", fmt.Errorf("%v; checksum fallback: %w", releaseErr, fileErr)
}

func digestFor(release []releaseAsset, name string) (string, error) {
	for _, asset := range release {
		if asset.Name != name {
			continue
		}
		return parseDigest(asset.Digest)
	}
	return "", fmt.Errorf("release has no %s digest", name)
}

func parseDigest(digest string) (string, error) {
	hexPart, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(digest)), "sha256:")
	if !ok {
		return "", fmt.Errorf("digest")
	}
	return parseSum([]byte(hexPart))
}

func keep(dest string, file File, refreshErr error) (Result, error) {
	if err := file.Check(dest); err != nil {
		return Result{}, refreshErr
	}
	return Result{Path: dest, Stale: true, RefreshErr: refreshErr}, nil
}

func fetchSum(ctx context.Context, client *http.Client, url string) (string, error) {
	body, err := getLimited(ctx, client, url, 4096, "checksum")
	if err != nil {
		return "", err
	}
	return parseSum(body)
}

func parseSum(body []byte) (string, error) {
	fields := strings.Fields(string(body))
	if len(fields) == 0 {
		return "", fmt.Errorf("empty checksum")
	}
	sum := strings.ToLower(fields[0])
	if len(sum) != sha256.Size*2 {
		return "", fmt.Errorf("checksum")
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", fmt.Errorf("checksum")
	}
	return sum, nil
}

func install(ctx context.Context, client *http.Client, file File, dest, want string) error {
	f, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".partial-*")
	if err != nil {
		return err
	}
	partial := f.Name()
	remove := true
	defer func() {
		if remove {
			_ = f.Close()
			_ = os.Remove(partial)
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, file.DatabaseURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("database: http %d", resp.StatusCode)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, MaxDatabaseBytes+1))
	if err != nil {
		return err
	}
	if n > MaxDatabaseBytes {
		return fmt.Errorf("database exceeds %d bytes", MaxDatabaseBytes)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sum != want {
		return fmt.Errorf("checksum mismatch")
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := file.Check(partial); err != nil {
		return err
	}
	if err := os.Rename(partial, dest); err != nil {
		return err
	}
	remove = false
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func getLimited(ctx context.Context, client *http.Client, url string, limit int64, label string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: http %d", label, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", label, limit)
	}
	return body, nil
}
