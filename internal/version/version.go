// Package version holds the project version.
// Version is the only copy of that number. cmd/build uses it for the
// deb and rpm packages. The daemon logs it at info on startup.
// The resource fetcher puts it in the HTTP User-Agent.
package version

// Version is the project version. The default is the release version.
var Version = "0.1.2"
