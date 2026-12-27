package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/majestrate/vibecollector/internal/version"
)

func TestPackagedVersion(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	for _, format := range []string{"deb", "rpm"} {
		info, _, err := packageInfo(format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if info.Version != version.Version {
			t.Fatalf("%s version = %q, want %q", format, info.Version, version.Version)
		}
	}
}

func TestNFPMConfigDoesNotHardcodeVersion(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(root, "nfpm.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if !strings.Contains(text, "version: ${VERSION}") && !strings.Contains(text, "version: $VERSION") {
		t.Fatal("nfpm.yaml must take the package version from VERSION")
	}
	if strings.Contains(text, version.Version) {
		t.Fatalf("nfpm.yaml still contains the version literal %q", version.Version)
	}
}
