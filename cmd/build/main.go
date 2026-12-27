// Command build writes the deb and rpm packages: go run ./cmd/build.
// The package version is internal/version.Version. nfpm.yaml describes
// the rest of the package and reads that version through VERSION.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/goreleaser/nfpm/v2"
	_ "github.com/goreleaser/nfpm/v2/deb"
	_ "github.com/goreleaser/nfpm/v2/rpm"
	"github.com/majestrate/vibecollector/internal/version"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := moduleRoot()
	if err != nil {
		return err
	}
	if err := os.Chdir(root); err != nil {
		return err
	}
	if err := os.MkdirAll("dist", 0o755); err != nil {
		return err
	}
	for _, format := range []string{"deb", "rpm"} {
		path, err := writePackage(format)
		if err != nil {
			return err
		}
		fmt.Println(path)
	}
	return nil
}

// writePackage builds one package format into dist and returns the path.
// The version on the package is version.Version.
func writePackage(format string) (string, error) {
	info, packager, err := packageInfo(format)
	if err != nil {
		return "", err
	}
	outPath := filepath.Join("dist", packager.ConventionalFileName(info))
	f, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if err := packager.Package(info, f); err != nil {
		_ = os.Remove(outPath)
		return "", err
	}
	return outPath, nil
}

// packageInfo loads nfpm.yaml for format and sets the package version
// from version.Version. A missing config, an unknown format, or an
// invalid package description is returned as an error.
func packageInfo(format string) (*nfpm.Info, nfpm.Packager, error) {
	cfg, err := nfpm.ParseFileWithEnvMapping("nfpm.yaml", expandVersion)
	if err != nil {
		return nil, nil, err
	}
	info, err := cfg.Get(format)
	if err != nil {
		return nil, nil, err
	}
	info.Version = version.Version
	packager, err := nfpm.Get(format)
	if err != nil {
		return nil, nil, err
	}
	return info, packager, nil
}

// expandVersion supplies VERSION from version.Version when nfpm.yaml
// expands that name. Other names come from the process environment.
func expandVersion(key string) string {
	if key == "VERSION" {
		return version.Version
	}
	return os.Getenv(key)
}

func moduleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("cannot locate cmd/build source")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found from %s", file)
		}
		dir = parent
	}
}
