package iptoasn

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
)

// maxDatabaseBytes is the largest MMDB Fetch will write.
// The published combined database is about 11 MiB.
const maxDatabaseBytes = 128 << 20

// Result is the cache file Fetch left in the directory.
// Path is that file. Updated is true when this call replaced it.
// Stale is true when the refresh failed and Path is the previous readable file.
// RefreshErr is that failure when Stale is true, and nil otherwise.
type Result struct {
	Path       string
	Updated    bool
	Stale      bool
	RefreshErr error
}

// Source names the files Fetch downloads. An empty DatabaseURL uses
// DefaultDatabaseURL, an empty ReleaseURL uses DefaultReleaseURL, and an
// empty ChecksumURL uses DefaultChecksumURL. A nil Client uses an HTTP
// client with compression disabled and a two-minute timeout.
type Source struct {
	DatabaseURL string
	ReleaseURL  string
	ChecksumURL string
	Client      *http.Client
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
	if strings.TrimSpace(dir) == "" {
		return Result{}, fmt.Errorf("empty cache directory")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return Result{}, err
	}
	client := src.Client
	if client == nil {
		client = &http.Client{
			Timeout:   2 * time.Minute,
			Transport: &http.Transport{DisableCompression: true},
		}
	}
	dest := filepath.Join(dir, FileName)
	sum, err := fetchExpectedSum(ctx, client, src)
	if err != nil {
		return keep(dest, err)
	}
	have, err := fileSHA256(dest)
	if err == nil && have == sum {
		return Result{Path: dest}, nil
	}
	if err := install(ctx, client, databaseURL(src), dest, sum); err != nil {
		return keep(dest, err)
	}
	return Result{Path: dest, Updated: true}, nil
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

func fetchExpectedSum(ctx context.Context, client *http.Client, src Source) (string, error) {
	sum, err := fetchReleaseDigest(ctx, client, releaseURL(src))
	if err == nil {
		return sum, nil
	}
	fileSum, fileErr := fetchSum(ctx, client, checksumURL(src))
	if fileErr == nil {
		return fileSum, nil
	}
	return "", err
}

func fetchReleaseDigest(ctx context.Context, client *http.Client, url string) (string, error) {
	body, err := getLimited(ctx, client, url, 4<<20, "release")
	if err != nil {
		return "", err
	}
	var rel struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return "", err
	}
	for _, asset := range rel.Assets {
		if asset.Name != FileName {
			continue
		}
		return parseDigest(asset.Digest)
	}
	return "", fmt.Errorf("release has no %s digest", FileName)
}

func parseDigest(digest string) (string, error) {
	hexPart, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(digest)), "sha256:")
	if !ok {
		return "", fmt.Errorf("digest")
	}
	return parseSum([]byte(hexPart))
}

func keep(dest string, refreshErr error) (Result, error) {
	db, err := Open(dest)
	if err != nil {
		return Result{}, refreshErr
	}
	_ = db.Close()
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

func install(ctx context.Context, client *http.Client, url, dest, want string) error {
	partial := dest + ".partial"
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	remove := true
	defer func() {
		if remove {
			_ = f.Close()
			_ = os.Remove(partial)
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "vibecollector-ext-resource-fetch")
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
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxDatabaseBytes+1))
	if err != nil {
		return err
	}
	if n > maxDatabaseBytes {
		return fmt.Errorf("database exceeds %d bytes", maxDatabaseBytes)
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
	db, err := Open(partial)
	if err != nil {
		return err
	}
	if err := db.Close(); err != nil {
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
	req.Header.Set("User-Agent", "vibecollector-ext-resource-fetch")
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
