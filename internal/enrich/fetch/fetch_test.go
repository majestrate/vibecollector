package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/majestrate/vibecollector/internal/version"
)

func TestFetch(t *testing.T) {
	body := []byte("mmdb-bytes")
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	var hits int
	wantUA := "vibecollector-ext-resource-fetch/" + version.Version + " (" + RepoURL + ")"
	var badUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); ua != wantUA {
			badUA = ua
		}
		switch r.URL.Path {
		case "/release":
			fmt.Fprintf(w, `{"assets":[{"name":"a.mmdb","digest":"sha256:%s"},{"name":"b.mmdb","digest":"sha256:%s"}]}`, digest, digest)
		case "/empty-release":
			_, _ = w.Write([]byte(`{"assets":[]}`))
		case "/sum-a":
			_, _ = w.Write([]byte(digest + "  a.mmdb\n"))
		case "/sum-b":
			_, _ = w.Write([]byte(digest + "  b.mmdb\n"))
		case "/db":
			hits++
			_, _ = w.Write(body)
		case "/bad-sum":
			_, _ = w.Write([]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  x\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	check := func(path string) error {
		got, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(got) != string(body) {
			return fmt.Errorf("contents")
		}
		return nil
	}
	files := []File{
		{Name: "a.mmdb", DatabaseURL: srv.URL + "/db", ChecksumURL: srv.URL + "/sum-a", Check: check},
		{Name: "b.mmdb", DatabaseURL: srv.URL + "/db", ChecksumURL: srv.URL + "/sum-b", Check: check},
	}
	dir := t.TempDir()
	f := &Fetcher{ReleaseURL: srv.URL + "/release", Client: srv.Client(), Files: files}
	got, err := f.Fetch(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Updated || !got[1].Updated || hits != 2 {
		t.Fatalf("%+v hits %d", got, hits)
	}
	again, err := f.Fetch(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if again[0].Updated || again[1].Updated || hits != 2 {
		t.Fatalf("second %+v hits %d", again, hits)
	}
	stale, err := (&Fetcher{ReleaseURL: srv.URL + "/missing", Client: srv.Client(), Files: []File{
		{Name: "a.mmdb", DatabaseURL: srv.URL + "/db", ChecksumURL: srv.URL + "/missing", Check: check},
		{Name: "b.mmdb", DatabaseURL: srv.URL + "/db", ChecksumURL: srv.URL + "/missing", Check: check},
	}}).Fetch(context.Background(), dir)
	if err != nil || !stale[0].Stale || !stale[1].Stale || stale[0].RefreshErr == nil {
		t.Fatalf("stale %+v %v", stale, err)
	}
	mismatch, err := (&Fetcher{ReleaseURL: srv.URL + "/missing", Client: srv.Client(), Files: []File{
		{Name: "a.mmdb", DatabaseURL: srv.URL + "/db", ChecksumURL: srv.URL + "/bad-sum", Check: check},
	}}).Fetch(context.Background(), dir)
	if err != nil || !mismatch[0].Stale || mismatch[0].RefreshErr == nil {
		t.Fatalf("mismatch %+v %v", mismatch, err)
	}
	empty := t.TempDir()
	if _, err := (&Fetcher{ReleaseURL: srv.URL + "/missing", Client: srv.Client(), Files: []File{
		{Name: "a.mmdb", DatabaseURL: srv.URL + "/db", ChecksumURL: srv.URL + "/missing", Check: check},
		{Name: "b.mmdb", DatabaseURL: srv.URL + "/db", ChecksumURL: srv.URL + "/missing", Check: check},
	}}).Fetch(context.Background(), empty); err == nil {
		t.Fatal("missing cache should fail")
	}
	if _, err := f.Fetch(context.Background(), "  "); err == nil {
		t.Fatal("blank dir")
	}
	if _, err := (*Fetcher)(nil).Fetch(context.Background(), dir); err == nil {
		t.Fatal("nil fetcher")
	}
	if _, err := parseSum(nil); err == nil {
		t.Fatal("empty sum")
	}
	if _, err := parseSum([]byte("zz")); err == nil {
		t.Fatal("short sum")
	}
	fallbackDir := t.TempDir()
	fallback, err := (&Fetcher{ReleaseURL: srv.URL + "/empty-release", Client: srv.Client(), Files: files}).Fetch(context.Background(), fallbackDir)
	if err != nil || !fallback[0].Updated || !fallback[1].Updated || hits != 5 {
		t.Fatalf("fallback %+v %v hits %d", fallback, err, hits)
	}
	if _, err := os.Stat(filepath.Join(fallbackDir, "a.mmdb")); err != nil {
		t.Fatal(err)
	}
	if UserAgent() != wantUA {
		t.Fatal(UserAgent())
	}
	if badUA != "" {
		t.Fatalf("user-agent %q", badUA)
	}
}

func TestFetchRejectsPathTraversalAndPreservesChecksumError(t *testing.T) {
	dir := t.TempDir()
	noop := func(string) error { return nil }
	for _, badName := range []string{"../evil.mmdb", "sub/a.mmdb", "..", "."} {
		f := &Fetcher{
			Files: []File{{Name: badName, DatabaseURL: "http://127.0.0.1/x", Check: noop}},
		}
		if _, err := f.Fetch(context.Background(), dir); err == nil {
			t.Fatalf("expected path traversal rejection for %q", badName)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "missing", http.StatusNotFound)
	}))
	defer srv.Close()
	f := &Fetcher{
		Client: srv.Client(),
		Files: []File{{
			Name:        "a.mmdb",
			DatabaseURL: srv.URL + "/a.mmdb",
			ChecksumURL: srv.URL + "/a.mmdb.sha256",
			Check:       func(p string) error { _, err := os.Stat(p); return err },
		}},
	}
	_, err := f.Fetch(context.Background(), dir)
	if err == nil || strings.Contains(err.Error(), "empty release url") {
		t.Fatalf("expected checksum error, got %v", err)
	}
}
