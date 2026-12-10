// Command vibecollector-ext-resource-fetch downloads the IPtoASN MMDB into a local cache directory.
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

	"github.com/majestrate/vibecollector/internal/enrich/iptoasn"
)

func main() {
	syscall.Umask(0o077)
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}

// execute downloads the database into the cache directory named by -cache.
// An omitted -cache uses CacheDir: $XDG_CACHE_HOME/vibecollector, or
// $HOME/.cache/vibecollector when XDG_CACHE_HOME is unset, empty, or relative.
// args is the argument list after the program name.
// A successful refresh or an already current file prints one line to stdout and returns 0.
// When the refresh fails and a readable database is already in the directory,
// execute prints that failure to stderr and returns 0.
// When no readable database is left, or the cache directory cannot be chosen,
// execute prints the error to stderr and returns 1.
// A bad argument list, including an explicit empty -cache, prints usage to stderr and returns 2.
func execute(args []string, stdout, stderr io.Writer) int {
	const exe = "vibecollector-ext-resource-fetch"
	usage := "usage: " + exe + " [-cache dir]\n"
	fs := flag.NewFlagSet(exe, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cache string
	fs.StringVar(&cache, "cache", "", "directory for "+iptoasn.FileName)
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	got, err := iptoasn.Fetch(ctx, dir, iptoasn.Source{})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", exe, err)
		return 1
	}
	if got.Stale {
		fmt.Fprintf(stderr, "%s: kept %s: %v\n", exe, got.Path, got.RefreshErr)
		return 0
	}
	if got.Updated {
		fmt.Fprintf(stdout, "updated %s\n", got.Path)
		return 0
	}
	fmt.Fprintf(stdout, "current %s\n", got.Path)
	return 0
}
