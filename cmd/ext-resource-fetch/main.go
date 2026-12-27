// Command vibecollector-ext-resource-fetch downloads the IPtoASN MMDB and the
// GeoLite2 City IPv4 and IPv6 MMDBs into a local cache directory.
// It does not start the collector.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/majestrate/vibecollector/internal/enrich/fetch"
	"github.com/majestrate/vibecollector/internal/enrich/geoip"
	"github.com/majestrate/vibecollector/internal/enrich/iptoasn"
)

func main() {
	syscall.Umask(0o077)
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}

// execute downloads the databases into the cache directory named by -cache.
// An omitted -cache uses CacheDir: $XDG_CACHE_HOME/vibecollector, or
// $HOME/.cache/vibecollector when XDG_CACHE_HOME is unset, empty, or relative.
// args is the argument list after the program name.
// A successful refresh or an already current file prints one line per file to
// stdout. When a refresh fails and a readable database is already in the
// directory, execute prints that failure to stderr.
// execute returns 0 when every file is current, updated, or kept.
// When any file has no readable copy left, or the cache directory cannot be
// chosen, execute prints the error to stderr and returns 1.
// A bad argument list, including an explicit empty -cache, prints usage to stderr and returns 2.
func execute(args []string, stdout, stderr io.Writer) int {
	const exe = "vibecollector-ext-resource-fetch"
	usage := "usage: " + exe + " [-cache dir]\n"
	fs := flag.NewFlagSet(exe, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cache string
	fs.StringVar(&cache, "cache", "", "directory for "+iptoasn.FileName+", "+geoip.FileNameIPv4+", and "+geoip.FileNameIPv6)
	if err := fs.Parse(args); err != nil || len(fs.Args()) != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cacheSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "cache" {
			cacheSet = true
		}
	})
	if cacheSet && cache == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	dir, err := iptoasn.CacheDir(cache)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", exe, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	files := append([]fetch.File{iptoasn.CacheFile(iptoasn.Source{})}, geoip.CacheFiles(geoip.Source{})...)
	got, err := (&fetch.Fetcher{
		ReleaseURL: iptoasn.DefaultReleaseURL,
		Files:      files,
	}).Fetch(ctx, dir)
	exit := 0
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", exe, err)
		exit = 1
	}
	for _, file := range got {
		if file.Path == "" {
			continue
		}
		report(stdout, stderr, exe, file.Path, file.Updated, file.Stale, file.RefreshErr)
	}
	return exit
}

func report(stdout, stderr io.Writer, exe, path string, updated, stale bool, refreshErr error) {
	if stale {
		fmt.Fprintf(stderr, "%s: kept %s: %v\n", exe, path, refreshErr)
		return
	}
	if updated {
		fmt.Fprintf(stdout, "updated %s\n", path)
		return
	}
	fmt.Fprintf(stdout, "current %s\n", path)
}
