# End User Documentation

## Building

Requirements:

* go >= 1.27
* clang, llvm, and libbpf/Linux headers (for `make generate` / compiling the DNS eBPF socket filter)

The package version is `Version` in `internal/version/version.go`. `make package` builds the binaries and writes the deb and rpm with that version.

To make a deb and rpm package do the following:

    $ make package

To build the binaries without packaging:

    $ make compile

`make install` builds those binaries first, then copies them into `$(BINDIR)`.

## Installing

### Deb / RPM

If you used `make package` to build a deb and rpm install the package of your choice with your package manager.

### Manual

See `usage` section [here](#manual-setup-cite)

## Usage

### Deb / RPM

If you want a fully random clientId and clientSecret run the following:

    $ vibecollector-manage add -gen-id -gen-secret

If you want a specific clientId (in this case `username`) run the following:

    $ vibecolector-manage add -id username -gen-secret

The user running `vibecollector-manage` must be allowed to run `sudo -u _vibecollector /usr/libexec/vibecollector/_wrapper.sh`

Otherwise, the command needs root access as it assumes the user `_vibecollector` when doing any actions.

The webui is at http://127.0.0.1:8080/ by default.

Configuration is at `/etc/vibecollector.toml`.

Configuration changes require daemon restart (for now):

    $ sudo systemctl restart vibecollector

A restart logs the package version at info, then applies pending schema migrations before the collector listens. The journal records each migration stage at info, including the file currently being applied. A vacuum logs start and finish at info. While it runs, the journal logs an approximate phase when that phase changes, and every 10 seconds while the phase stays the same.

Use an oauth credential you created to authorize yourself access to it.

DNS history is off until `dns.database` names a SQLite file. That file is separate from `db.path`. With the path set, the daemon captures UDP and TCP port 53 on every up interface (skipping bridge and bond member interfaces whose master is up), filters traffic in the kernel with an eBPF socket filter, and stores each query and response. `db.vacuum_on_start` rebuilds that DNS history file as well as the flow database on startup, and `db.vacuum_interval` checks both sequentially and rebuilds each when at least 10% of its pages are free. Capture needs permission to open packet sockets and load the eBPF socket filter. The packaged unit grants `CAP_NET_RAW`, `CAP_NET_ADMIN`, and `CAP_BPF` for that. A `make install` binary gets the same capabilities from `$(SUDO) setcap`. `SUDO` defaults to `sudo`. The history routes are `GET /api/v1/dns/messages`, `/dns/messages/{id}`, `/dns/names`, `/dns/names/{name}`, `/dns/clients`, `/dns/sessions`, `/dns/failures`, and `/dns/addrs?cidr=`. They use the same bearer token as the other REST routes. `GET /api/v1/dns/addrs?cidr=192.0.2.0/24` returns A records in that prefix. An IPv6 prefix returns AAAA records. Message detail stores DS rdata as key tag, algorithm, digest type, and digest, and DNSKEY rdata as flags, protocol, algorithm, and public key. The `qtype` filter accepts `DS` and `DNSKEY`. `GET /api/v1/dns/messages`, `/dns/addrs`, and `/dns/failures` page with the same `cursor` and `next_cursor` fields as `GET /api/v1/flows`. Those cursors are ChaCha20-Poly1305 tokens. The daemon creates one API secret in the collector database on first open and reuses it after restart. The DNS page in the web UI reads those routes for the shared time range. Flow filters on the bar, including country, city, region, and coordinate bounds, are not applied to DNS. Address rows on those DNS routes carry a query-time GeoIP annotation from the local city databases.

`GET /api/v1/flows` returns the stored GeoIP outcome and, when that outcome is `value`, the country, region, city, and coordinates for each end. `country`, `city`, `region`, `min_lat`, `max_lat`, `min_lon`, and `max_lon` filter flows. City, region, and a coordinate bound are unsupported on the rollup routes, so those routes read raw flows while the range is inside raw retention. `GET /api/v1/talkers`, `/reputation`, `/exporters`, `/dns/clients`, `/dns/addrs`, `/dns/messages`, `/dns/messages/{id}`, `/dns/names/{name}`, and `/dns/failures` look up GeoIP for each address at query time. `GET /api/v1/geoip?ip=` reads one address from the local city databases. `POST /api/v1/geoip-backfill` writes missing GeoIP outcomes onto stored flows, one address page per call. `start` and `end` limit that write. `limit` defaults to 100 and cannot exceed 500. Pass `next_cursor` back as `cursor` until `next_cursor` is empty. The write does not rebuild `geo_country_5m` or `geo_path_5m`, so the map and globe for that past window stay as they were at ingest. The flow table can store missing GeoIP for the current range, and it follows that cursor until the range is done.

### Manual setup

<span id="manual-setup-cite" />

Install and set it up. `make install` builds the binaries, copies them into place, then runs `$(SUDO) setcap` on the installed `vibecollector` binary and grants `cap_net_raw`, `cap_net_admin`, and `cap_bpf` so DNS capture can open packet sockets and load its eBPF socket filter. `SUDO` defaults to `sudo` and can be overridden. An empty `SUDO` runs `setcap` directly. That step needs permission to set file capabilities.

    $ PREFIX=$HOME/.local/share/vibecollector make install
    $ cd $HOME/.local/share/vibecollector
    $ [ -f vibecollector.toml ] || ./bin/vibecollector-genconf > vibecollector.toml
    $ [ -n $EDITOR ] && $EDITOR vibecollector.toml
    $ [ -z $EDITOR ] && ( echo "open $PWD/vibecollector.toml in a text editor and make sure it looks right" ; exit 1 )

Then run the resource fetch. It downloads the IPtoASN database and the GeoLite2 City IPv4 and IPv6 databases into `$XDG_CACHE_HOME/vibecollector`, or `$HOME/.cache/vibecollector` when `XDG_CACHE_HOME` is unset, empty, or relative. An empty `enrich.asn_database`, `enrich.geoip_database_ipv4`, or `enrich.geoip_database_ipv6` uses those cache files. A missing GeoIP file leaves that address family without a city record. Both GeoIP files missing leaves GeoIP unconfigured.

    $ cd $HOME/.local/share/vibecollector
    $ ./bin/vibecollector-ext-resource-fetch

Finally run the daemon (defaults work out of the box) run:

    $ cd $HOME/.local/share/vibecollector
    $ ./bin/vibecollector

In another terminal, add an initial oauth user:

    $ ./bin/vibecollector-manage add -id username -secret password

You can generate a random user credential by running:

    $ ./bin/vibecollector-manage add -gen-id -gen-secret

The web ui is at http://127.0.0.1:8080/

Use the username and password you just created to log into the webui.

