# Overview

VibeCollector is a single-host NetFlow collector. It listens for NetFlow from routers, switches, and probes, stores the flows on disk, and shows them in a web UI.

Network devices already summarize conversations into flows: who talked to whom, on which ports, for how long, and how many packets and bytes moved. VibeCollector receives those summaries.

When `dns.database` is set, the daemon also captures DNS on port 53 on every up interface (skipping bridge and bond member interfaces whose master interface is also up), filters non-port-53 traffic in the kernel with an eBPF socket filter, stores each query and response in that separate SQLite file, and serves the history on the authenticated REST API. The packaged unit grants `CAP_NET_RAW`, `CAP_NET_ADMIN`, and `CAP_BPF` so that capture can open packet sockets, load the eBPF socket filter, and request promiscuous mode. `make install` runs `$(SUDO) setcap` and sets those same capabilities on the installed binary. `SUDO` defaults to `sudo`.

## What it accepts

The collector binds a UDP socket and speaks three export formats:

- NetFlow v5, the fixed IPv4 format used by older gear
- NetFlow v9, the template-based format described in RFC 3954
- IPFIX (RFC 7011), the IETF flow-export standard that current gear usually sends

The listen address and port are configurable. The default port is UDP 2055, which is the port most exporters already use. Point each exporter at the collector's address. The collector is the receiver; there is no separate relay process.

## What it stores

Flows are written to a SQLite database on the collector host. The database is the copy the UI reads. The UI shows stored flows and rollups, so a refresh does not depend on a device exporting at that moment.

On start the daemon logs the package version at info, then applies any pending schema migrations before it listens. It logs the current and target schema versions, then logs each pending migration before that file runs and again after it commits. It also logs the SQLite optimize pass that follows. A large database can spend several minutes in one of those stages, and the journal shows which stage is running.

Old flows and rollups are deleted on a retention schedule. Those deletes leave free pages in the file until SQLite rebuilds it. `db.vacuum_on_start` runs that rebuild once after the database opens and before the collector listens. `db.vacuum_interval` checks on a period while the process is up and rebuilds a database when at least 10% of its pages are on SQLite's freelist, logging `sqlite vacuum skipped` or `dns vacuum skipped` when fragmentation is below that threshold. `0s` leaves the timer off. The two settings are independent, and the timer's first pass waits one full interval. When `dns.database` is set, the same two settings also cover that DNS history file: once after it opens and before listen, and sequentially after the flow database on the periodic timer so the two databases never vacuum concurrently. A vacuum needs about as much free disk as the database file. Readers and writers wait until it finishes. A failed startup vacuum stops the process. A failed timer pass is logged and the collector keeps running. The shortest timer period is one minute. The journal logs each rebuild at info, as `sqlite vacuum starting` for the flow file and `dns vacuum starting` for the DNS history file. While a rebuild runs, the daemon samples the approximate phase every second and logs `sqlite vacuum progress` or `dns vacuum progress` when that phase changes, and every 10 seconds while the phase stays the same. The `phase` field is `copying` while the database and WAL sizes still match the start of the pass, `writing` after the WAL has grown, and `shrinking` after the main file is smaller than at the start. Those phases are approximate and come from the database file size, the WAL size, and process RSS when the host reports it. With `temp_store=FILE` SQLite stages the rebuild copy in temporary files on disk instead of process memory, so the WAL may grow late in the pass. Each progress line also records elapsed time and the current database and WAL sizes.

Each stored flow keeps the endpoints, ports, protocol, packet and byte counts, timing, the exporter that sent it, and sampling information when the exporter included it. Sampled flows are labeled as sampled. Byte and packet totals on a sampled export are the sampled counts, not a reconstructed full-traffic estimate.

## What it adds to a flow

VibeCollector can attach three kinds of context to an address:

- **GeoIP** — country and related location fields the provider supplies
- **ASN** — the autonomous system number and name for the address
- **Network reputation** — whether a provider considers the address abusive, scanned, or otherwise notable, plus the category it reports

Those lookups share one enrichment interface. Reputation ships as a stub that adds no annotation and makes no outbound request. GeoIP reads the local GeoLite2 City IPv4 and IPv6 databases when those files are present. A missing city file leaves that address family without a location. Both files missing leaves GeoIP unconfigured. ASN reads a local IPtoASN database when that file is present. A missing file leaves ASN unconfigured. A provider that has no answer, or that fails, leaves the flow in the database and records that outcome.

Addresses that are not globally routable — private, loopback, link-local, multicast, and Yggdrasil `200::/7` — are classified on the collector. They are not sent to providers. The flow table shows that classification next to the address, and it shows the stored GeoIP place when the outcome is `value`. Yggdrasil is scope `yggdrasil`. The flow table also labels an address inside `200::/7` as `yggdrasil` when the stored scope is still `global`. The global-unicast prefix `2000::/3` stays global.

ICMP and ICMPv6 have no transport ports. When the export carries the ICMP type and code, that pair is stored in the destination port. The flow table shows a non-zero value as type.code. A flow whose protocol is 0 stays protocol 0.

Lookup results are cached in memory. GeoIP and ASN change slowly. Reputation changes faster. Each provider keeps its own cache lifetime.

## What the UI is for

The web UI is a React application for exploring the collected data. Every view uses the same time range, so a day you select is the same day in every view. Flow views also share the same filters, including country, city, region, and latitude and longitude bounds. The DNS page uses that range and its own DNS filters. The range control includes a calendar day. Day boundaries default to UTC, and you can display another timezone.

The views are:

- a filterable table of flows
- traffic volume over time, summed by the server into an interval set on that page. Checkboxes on that page ask the server for the average of the native samples inside each interval, for octets per second and packets per second over the bucket length, or for the root mean square of the native samples inside each interval
- top talkers
- an ASN breakdown
- reputation hits
- a flat world map
- a spherical globe
- captured DNS queries and responses

The map and the globe draw the same geographic aggregate. World geometry ships with the UI. Neither view contacts a tile service. Flows, traffic, top talkers, ASN, and reputation read the database as well. The DNS page uses the same time range and reads the DNS history file. It lists messages, names, clients, parse failures, capture sessions, and A or AAAA records inside a CIDR. Address rows on that page show a query-time GeoIP annotation. Top talkers, reputation hits, and the exporter strip do the same. DS and DNSKEY records are stored with their presentation rdata: key tag, algorithm, digest type, and digest for DS, and flags, protocol, algorithm, and public key for DNSKEY. Message, address, and failure lists page with the same encrypted `cursor` and `next_cursor` fields as the flow table. Flow filters on the bar are not applied to DNS.

The daemon serves the API behind these views. A production install also serves the built UI from the daemon. During development the UI runs through pnpm and talks to that API.

## Protocol and service names

The collector reads the host protocol and service tables. A registered OAuth client can add names on top of those tables. The additions are stored in the database for that client only. They are applied after the host tables, and a name the host already has keeps the host value when a client looks one up. The API that reads and writes those additions is in the OpenAPI document. A client cannot store a file path there.

The flow table looks up each flow through that API. The protocol column shows the official name beside the protocol number. The ports column shows a known service name in parentheses after the port, as in `80 (http)→443 (https)`. A port with no service name is shown as the port number. ICMP and ICMPv6 keep type and code in that column.

## What stays on this machine

Flow records describe who communicated with whom. They stay in the local SQLite file. VibeCollector does not phone home.

GeoIP and ASN lookup read local databases and do not send addresses to a lookup service. Reputation stays on this host because that provider is a stub. The packaged service downloads the IPtoASN database and the GeoLite2 City IPv4 and IPv6 databases before the collector starts.
