package geoip

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func TestFetch(t *testing.T) {
	dir := t.TempDir()
	v4Path := filepath.Join(dir, "src-v4.mmdb")
	v6Path := filepath.Join(dir, "src-v6.mmdb")
	writeCity(t, v4Path, 4, "city ipv4", map[string]mmdbtype.DataType{
		"8.8.8.0/24": cityMap("US", "California", "Mountain View", 37.4056, -122.0775),
	})
	writeCity(t, v6Path, 6, "city ipv6", map[string]mmdbtype.DataType{
		"2001:4860:4860::/48": cityMap("US", "", "", 37.751, -97.822),
	})
	v4Body, err := os.ReadFile(v4Path)
	if err != nil {
		t.Fatal(err)
	}
	v6Body, err := os.ReadFile(v6Path)
	if err != nil {
		t.Fatal(err)
	}
	v4Sum := sha256.Sum256(v4Body)
	v6Sum := sha256.Sum256(v6Body)
	v4Digest := hex.EncodeToString(v4Sum[:])
	v6Digest := hex.EncodeToString(v6Sum[:])
	var v4Hits, v6Hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/release":
			fmt.Fprintf(w, `{"assets":[{"name":%q,"digest":"sha256:%s"},{"name":%q,"digest":"sha256:%s"}]}`, FileNameIPv4, v4Digest, FileNameIPv6, v6Digest)
		case "/empty-release":
			_, _ = w.Write([]byte(`{"assets":[]}`))
		case "/sum-v4":
			_, _ = w.Write([]byte(v4Digest + "  " + FileNameIPv4 + "\n"))
		case "/sum-v6":
			_, _ = w.Write([]byte(v6Digest + "  " + FileNameIPv6 + "\n"))
		case "/db-v4":
			v4Hits++
			_, _ = w.Write(v4Body)
		case "/db-v6":
			v6Hits++
			_, _ = w.Write(v6Body)
		case "/bad-sum":
			_, _ = w.Write([]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  x\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cache := t.TempDir()
	src := Source{
		DatabaseURLv4: srv.URL + "/db-v4",
		DatabaseURLv6: srv.URL + "/db-v6",
		ReleaseURL:    srv.URL + "/release",
		ChecksumURLv4: srv.URL + "/sum-v4",
		ChecksumURLv6: srv.URL + "/sum-v6",
		Client:        srv.Client(),
	}
	got, err := Fetch(context.Background(), cache, src)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Updated || !got[1].Updated || v4Hits != 1 || v6Hits != 1 {
		t.Fatalf("%+v hits %d %d", got, v4Hits, v6Hits)
	}
	db, err := Open(got[0].Path, got[1].Path)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	again, err := Fetch(context.Background(), cache, src)
	if err != nil {
		t.Fatal(err)
	}
	if again[0].Updated || again[1].Updated || v4Hits != 1 || v6Hits != 1 {
		t.Fatalf("second %+v hits %d %d", again, v4Hits, v6Hits)
	}
	stale, err := Fetch(context.Background(), cache, Source{
		DatabaseURLv4: srv.URL + "/db-v4",
		DatabaseURLv6: srv.URL + "/db-v6",
		ReleaseURL:    srv.URL + "/missing",
		ChecksumURLv4: srv.URL + "/missing",
		ChecksumURLv6: srv.URL + "/missing",
		Client:        srv.Client(),
	})
	if err != nil || !stale[0].Stale || !stale[1].Stale || stale[0].RefreshErr == nil {
		t.Fatalf("stale %+v %v", stale, err)
	}
	mismatch, err := Fetch(context.Background(), cache, Source{
		DatabaseURLv4: srv.URL + "/db-v4",
		DatabaseURLv6: srv.URL + "/db-v6",
		ReleaseURL:    srv.URL + "/missing",
		ChecksumURLv4: srv.URL + "/bad-sum",
		ChecksumURLv6: srv.URL + "/bad-sum",
		Client:        srv.Client(),
	})
	if err != nil || !mismatch[0].Stale || mismatch[0].RefreshErr == nil {
		t.Fatalf("mismatch %+v %v", mismatch, err)
	}
	empty := t.TempDir()
	if _, err := Fetch(context.Background(), empty, Source{
		DatabaseURLv4: srv.URL + "/db-v4",
		DatabaseURLv6: srv.URL + "/db-v6",
		ReleaseURL:    srv.URL + "/missing",
		ChecksumURLv4: srv.URL + "/missing",
		ChecksumURLv6: srv.URL + "/missing",
		Client:        srv.Client(),
	}); err == nil {
		t.Fatal("missing cache should fail")
	}
	if _, err := Fetch(context.Background(), "  ", Source{}); err == nil {
		t.Fatal("blank dir")
	}
	fallbackDir := t.TempDir()
	fallback, err := Fetch(context.Background(), fallbackDir, Source{
		DatabaseURLv4: srv.URL + "/db-v4",
		DatabaseURLv6: srv.URL + "/db-v6",
		ReleaseURL:    srv.URL + "/empty-release",
		ChecksumURLv4: srv.URL + "/sum-v4",
		ChecksumURLv6: srv.URL + "/sum-v6",
		Client:        srv.Client(),
	})
	if err != nil || !fallback[0].Updated || !fallback[1].Updated || v4Hits != 3 || v6Hits != 3 {
		t.Fatalf("fallback %+v %v hits %d %d", fallback, err, v4Hits, v6Hits)
	}
}
