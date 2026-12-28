package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDocumentRoundTrip(t *testing.T) {
	def, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Document(def)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(doc, "listen = '127.0.0.1:8080'") || !strings.Contains(doc, "listen = '0.0.0.0:2055'") {
		t.Fatal(doc)
	}
	if !strings.Contains(doc, "public_host = ''") || !strings.Contains(doc, "token = ''") {
		t.Fatal(doc)
	}
	if !strings.Contains(doc, "template_idle_timeout = '30m'") || !strings.Contains(doc, "batch_interval = '500ms'") {
		t.Fatal(doc)
	}
	if strings.Contains(doc, "[enrich.geoip]") || strings.Contains(doc, "client_secret") {
		t.Fatal(doc)
	}
	if !strings.Contains(doc, "asn_database = ''") {
		t.Fatal(doc)
	}
	if !strings.Contains(doc, "geoip_database_ipv4 = ''") || !strings.Contains(doc, "geoip_database_ipv6 = ''") {
		t.Fatal(doc)
	}
	if !strings.Contains(doc, "database = ''") || !strings.Contains(doc, "retention = '168h'") {
		t.Fatal(doc)
	}
	path := filepath.Join(t.TempDir(), "vibecollector.toml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(Flags{ConfigPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, def) {
		t.Fatalf("loaded %#v\ndefault %#v", cfg, def)
	}
	again, err := Document(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if again != doc {
		t.Fatal("document is not stable")
	}
	nilDoc, err := Document(nil)
	if err != nil || nilDoc != "" {
		t.Fatal("nil document", err, nilDoc)
	}
}

func TestDefaultIgnoresWorkingDirTOML(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "vibecollector.toml"), []byte("[http]\nlisten = \"10.0.0.1:9999\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(old) }()
	cfg, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTP.Listen == "10.0.0.1:9999" {
		t.Fatalf("Default() read ./vibecollector.toml: %s", cfg.HTTP.Listen)
	}
}

func TestDNSRetentionZeroRejectedAndWildcardListenIssuer(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(p, []byte("[dns]\nretention = \"0s\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(Flags{ConfigPath: p}); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("expected ErrBadConfig for dns.retention=0s, got %v", err)
	}
	cfg, err := Load(Flags{HTTP: ":8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OAuth2.Issuer != "" {
		t.Fatalf("expected empty issuer for wildcard :8080, got %q", cfg.OAuth2.Issuer)
	}
}
