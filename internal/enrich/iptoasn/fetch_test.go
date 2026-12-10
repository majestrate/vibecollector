package iptoasn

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
	dbPath := filepath.Join(t.TempDir(), "src.mmdb")
	writeMMDB(t, dbPath, map[string]mmdbtype.DataType{
		"8.8.8.0/24": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(15169),
			"autonomous_system_organization": mmdbtype.String("GOOGLE"),
		},
	})
	body, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	var databaseHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/release":
			fmt.Fprintf(w, `{"assets":[{"name":%q,"digest":"sha256:%s"}]}`, FileName, digest)
		case "/empty-release":
			_, _ = w.Write([]byte(`{"assets":[]}`))
		case "/sum":
			_, _ = w.Write([]byte(digest + "  " + FileName + "\n"))
		case "/db":
			databaseHits++
			_, _ = w.Write(body)
		case "/bad-sum":
			_, _ = w.Write([]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  x\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	src := Source{DatabaseURL: srv.URL + "/db", ReleaseURL: srv.URL + "/release", ChecksumURL: srv.URL + "/sum", Client: srv.Client()}
	got, err := Fetch(context.Background(), dir, src)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Updated || got.Stale || got.Path != filepath.Join(dir, FileName) || databaseHits != 1 {
		t.Fatalf("%+v hits %d", got, databaseHits)
	}
	db, err := Open(got.Path)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	again, err := Fetch(context.Background(), dir, src)
	if err != nil {
		t.Fatal(err)
	}
	if again.Updated || again.Stale || databaseHits != 1 {
		t.Fatalf("second %+v hits %d", again, databaseHits)
	}
	stale, err := Fetch(context.Background(), dir, Source{DatabaseURL: srv.URL + "/db", ReleaseURL: srv.URL + "/missing", ChecksumURL: srv.URL + "/missing", Client: srv.Client()})
	if err != nil || !stale.Stale || stale.RefreshErr == nil || stale.Path != got.Path {
		t.Fatalf("stale %+v %v", stale, err)
	}
	mismatch, err := Fetch(context.Background(), dir, Source{DatabaseURL: srv.URL + "/db", ReleaseURL: srv.URL + "/bad-sum", ChecksumURL: srv.URL + "/bad-sum", Client: srv.Client()})
	if err != nil || !mismatch.Stale || mismatch.RefreshErr == nil {
		t.Fatalf("mismatch %+v %v", mismatch, err)
	}
	empty := t.TempDir()
	if _, err := Fetch(context.Background(), empty, Source{DatabaseURL: srv.URL + "/db", ReleaseURL: srv.URL + "/missing", ChecksumURL: srv.URL + "/missing", Client: srv.Client()}); err == nil {
		t.Fatal("missing cache should fail")
	}
	if _, err := Fetch(context.Background(), "  ", Source{}); err == nil {
		t.Fatal("blank dir")
	}
	if _, err := parseSum(nil); err == nil {
		t.Fatal("empty sum")
	}
	if _, err := parseSum([]byte("zz")); err == nil {
		t.Fatal("short sum")
	}
	fallbackDir := t.TempDir()
	fallback, err := Fetch(context.Background(), fallbackDir, Source{
		DatabaseURL: srv.URL + "/db",
		ReleaseURL:  srv.URL + "/empty-release",
		ChecksumURL: srv.URL + "/sum",
		Client:      srv.Client(),
	})
	if err != nil || !fallback.Updated || databaseHits != 3 {
		t.Fatalf("fallback %+v %v hits %d", fallback, err, databaseHits)
	}
}
