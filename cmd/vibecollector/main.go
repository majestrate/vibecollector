package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/majestrate/vibecollector/internal/api"
	"github.com/majestrate/vibecollector/internal/config"
	"github.com/majestrate/vibecollector/internal/decode"
	_ "github.com/majestrate/vibecollector/internal/decode/ipfix"
	_ "github.com/majestrate/vibecollector/internal/decode/v5"
	_ "github.com/majestrate/vibecollector/internal/decode/v9"
	"github.com/majestrate/vibecollector/internal/dnshist"
	"github.com/majestrate/vibecollector/internal/enrich"
	"github.com/majestrate/vibecollector/internal/enrich/geoip"
	"github.com/majestrate/vibecollector/internal/enrich/iptoasn"
	"github.com/majestrate/vibecollector/internal/enrich/stub"
	"github.com/majestrate/vibecollector/internal/flow"
	"github.com/majestrate/vibecollector/internal/ingest"
	"github.com/majestrate/vibecollector/internal/obs"
	"github.com/majestrate/vibecollector/internal/sampling"
	"github.com/majestrate/vibecollector/internal/sequence"
	"github.com/majestrate/vibecollector/internal/store"
	"github.com/majestrate/vibecollector/internal/template"
	"github.com/majestrate/vibecollector/internal/utils"
	"github.com/majestrate/vibecollector/internal/version"
	"github.com/majestrate/vibecollector/ui"
)

func main() {
	// Database files created later must be mode 0600 even if the ambient umask is loose.
	syscall.Umask(0o077)

	var flags config.Flags
	flag.StringVar(&flags.ConfigPath, "config", "", "TOML config file (default ./vibecollector.toml if present)")
	flag.StringVar(&flags.HTTP, "http", "", "override http.listen")
	flag.StringVar(&flags.UDP, "udp", "", "override udp.listen")
	flag.StringVar(&flags.DB, "db", "", "override db.path")
	flag.Parse()

	cfg, err := config.Load(flags)
	if err != nil {
		slog.Error("config", "err", err)
		if errors.Is(err, config.ErrUnknownField) ||
			errors.Is(err, config.ErrBadConfig) {
			os.Exit(2)
		}
		os.Exit(1)
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.Log.Level)); err != nil {
		level = slog.LevelInfo
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})))
	logVersion()
	for _, name := range cfg.ReservedSeen {
		slog.Info("enrich." + name + ": reserved table, ignored")
	}
	if cfg.LooseFileMode {
		// Startup check: slog.Warn on the default handler is dropped at error.
		slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn})).Warn("config file mode is looser than 0600")
	}

	os.Exit(run(cfg))
}

// logVersion writes the package version at info.
// The number is internal/version.Version, the same value cmd/build puts on the packages.
func logVersion() {
	slog.Info("vibecollector", "version", version.Version)
}

func run(cfg *config.Config) int {
	counters := obs.NewCounters()
	db, err := store.Open(cfg.DB)
	if err != nil {
		slog.Error("db", "err", err)
		return 1
	}
	if cfg.DB.VacuumOnStart {
		vacCtx, vacStop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		err := db.Vacuum(vacCtx)
		vacStop()
		if err != nil {
			slog.Error("sqlite vacuum", "when", "startup", "err", err)
			return 1
		}
	}
	writer, err := store.NewWriter(db, cfg.DB, counters)
	if err != nil {
		slog.Error("writer", "err", err)
		return 1
	}
	sweeper, err := store.NewSweeper(db, cfg.DB, counters)
	if err != nil {
		slog.Error("sweeper", "err", err)
		return 1
	}
	session, err := newSession(cfg, counters)
	if err != nil {
		slog.Error("session", "err", err)
		return 1
	}
	reader, err := ingest.NewReader(cfg.UDP, counters)
	if err != nil {
		slog.Error("udp", "err", err)
		if errors.Is(err, ingest.ErrBadConfig) {
			return 2
		}
		return 1
	}
	query, err := store.NewQuery(db)
	if err != nil {
		slog.Error("query", "err", err)
		return 1
	}
	// The API and the enrich pipeline share one ASN database. Close the ASN
	// and GeoIP databases after HTTP has stopped so a lookup cannot race Close.
	pipe, asnDB, geoDB, err := newPipeline(cfg, counters)
	if err != nil {
		slog.Error("enrich", "err", err)
		return 1
	}
	var asnDir api.ASNDirectory
	if opened, ok := asnDB.(*iptoasn.DB); ok {
		asnDir = opened
	}
	var geoDir api.GeoIPDirectory
	if opened, ok := geoDB.(*geoip.DB); ok {
		geoDir = opened
	}
	httpSrv, err := api.NewServer(cfg.HTTP, cfg.OAuth2, query, db, counters, ui.Files, asnDir, geoDir)
	if err != nil {
		slog.Error("http", "err", err)
		closeEnrich(asnDB, geoDB)
		return 1
	}
	var dnsDB *dnshist.DB
	if cfg.DNS.Database != "" {
		dnsDB, err = dnshist.Open(cfg.DNS)
		if err != nil {
			slog.Error("dns database", "err", err)
			closeEnrich(asnDB, geoDB)
			return 1
		}
		dnsQuery, err := dnshist.NewQuery(dnsDB)
		if err != nil {
			slog.Error("dns query", "err", err)
			_ = dnsDB.Close()
			closeEnrich(asnDB, geoDB)
			return 1
		}
		httpSrv.SetDNS(dnsQuery)
		if cfg.DB.VacuumOnStart {
			vacCtx, vacStop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			err := dnsDB.Vacuum(vacCtx)
			vacStop()
			if err != nil {
				slog.Error("dns vacuum", "when", "startup", "err", err)
				_ = dnsDB.Close()
				closeEnrich(asnDB, geoDB)
				return 1
			}
		}
	}
	// Not a child of the pipeline context: canceling HTTP must not drop the drain.
	httpCtx, httpCancel := context.WithCancel(context.Background())
	defer httpCancel()

	// main owns the flow queue. Decode workers send on it and do not call Submit.
	// Pipeline.Run is the only Submit caller.
	datagrams := make(chan ingest.Datagram, cfg.UDP.DatagramQueue)
	flows := make(chan *flow.Flow, cfg.UDP.FlowQueue)

	// readerCtx closes the socket. pipeCtx stays live across the datagram
	// drain so decoded flows already in the queue are still enriched.
	readerCtx, readerCancel := context.WithCancel(context.Background())
	defer readerCancel()
	pipeCtx, pipeCancel := context.WithCancel(context.Background())
	defer pipeCancel()
	writerCtx, writerCancel := context.WithCancel(context.Background())
	defer writerCancel()
	sweeperCtx, sweeperCancel := context.WithCancel(context.Background())
	defer sweeperCancel()
	vacuumCtx, vacuumCancel := context.WithCancel(context.Background())
	defer vacuumCancel()
	dnsCtx, dnsCancel := context.WithCancel(context.Background())
	defer dnsCancel()

	// One ticket sequence per source IP. Dequeue order is Accept order for
	// that IP; a shared channel alone lets a later datagram win the race.
	order := newIPOrder()
	fatalc := make(chan error, 1)
	var drainWG sync.WaitGroup
	var pipeWG sync.WaitGroup
	var writerWG sync.WaitGroup
	var sweeperWG sync.WaitGroup
	var vacuumWG sync.WaitGroup
	var writerErr error
	var sweeperErr error
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		writerErr = writer.Run(writerCtx)
	}()
	sweeperWG.Add(1)
	go func() {
		defer sweeperWG.Done()
		sweeperErr = sweeper.Run(sweeperCtx)
	}()
	if cfg.DB.VacuumInterval > 0 {
		passes := []vacuumPass{
			{errMsg: "sqlite vacuum", run: db.VacuumIfNeeded},
		}
		if dnsDB != nil {
			passes = append(passes, vacuumPass{errMsg: "dns vacuum", run: dnsDB.VacuumIfNeeded})
		}
		vacuumWG.Add(1)
		go func() {
			defer vacuumWG.Done()
			_ = runScheduledVacuums(vacuumCtx, cfg.DB.VacuumInterval, passes)
		}()
	}
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		err := reader.Run(readerCtx, datagrams)
		close(datagrams)
		if err != nil {
			slog.Error("udp", "err", err)
			select {
			case fatalc <- err:
			default:
			}
		}
	}()
	if cfg.UDP.TemplateIdle > 0 {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			runTemplateReaper(readerCtx, session, cfg.UDP.TemplateIdle, counters)
		}()
	}
	for i := 0; i < 2; i++ {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			decodeWorker(session, datagrams, flows, writer, counters, order, nil)
		}()
	}
	pipeWG.Add(1)
	go func() {
		defer pipeWG.Done()
		// ErrQueueFull is counted inside Run, not here.
		_ = pipe.Run(pipeCtx, flows, writer)
	}()
	var httpWG sync.WaitGroup
	httpWG.Add(1)
	go func() {
		defer httpWG.Done()
		if err := httpSrv.ListenAndServe(httpCtx); err != nil {
			slog.Error("http", "err", err)
			select {
			case fatalc <- err:
			default:
			}
		}
	}()
	var dnsWG sync.WaitGroup
	if dnsDB != nil {
		dnsWG.Add(1)
		go func() {
			defer dnsWG.Done()
			dnsDB.RunSweeper(dnsCtx)
		}()
		cap, err := dnshist.StartCapture(dnsCtx, dnsDB)
		if err != nil {
			slog.Error("dns capture", "err", err)
		} else {
			dnsWG.Add(1)
			go func() {
				defer dnsWG.Done()
				if err := cap.Run(dnsCtx); err != nil && dnsCtx.Err() == nil {
					slog.Error("dns capture", "err", err)
				}
			}()
		}
	}

	exit := 0
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sig:
		if !shutdown(readerCancel, pipeCancel, flows, &drainWG, &pipeWG, sig) {
			return 1
		}
	case <-fatalc:
		if !shutdown(readerCancel, pipeCancel, flows, &drainWG, &pipeWG, sig) {
			return 1
		}
		exit = 1
	}
	// Pipeline.Run has returned. Stop deletes and vacuum before the writer
	// flush, so an in-progress VACUUM releases the database first.
	vacuumCancel()
	sweeperCancel()
	vacuumWG.Wait()
	sweeperWG.Wait()
	if sweeperErr != nil {
		slog.Error("sweeper", "err", sweeperErr)
		exit = 1
	}
	writerCancel()
	writerWG.Wait()
	if writerErr != nil {
		slog.Error("writer", "err", writerErr)
		exit = 1
	}
	httpCancel()
	httpDone := make(chan struct{})
	go func() {
		httpWG.Wait()
		close(httpDone)
	}()
	select {
	case <-httpDone:
	case <-time.After(5 * time.Second):
		slog.Error("http shutdown timed out")
	}
	if err := db.Checkpoint(); err != nil {
		slog.Error("checkpoint", "err", err)
		exit = 1
	}
	if err := db.Close(); err != nil {
		slog.Error("database", "err", err)
		exit = 1
	}
	if err := closeEnrichErr(asnDB, geoDB); err != nil {
		slog.Error("enrich database", "err", err)
		exit = 1
	}
	dnsCancel()
	dnsWG.Wait()
	if dnsDB != nil {
		if err := dnsDB.Checkpoint(); err != nil {
			slog.Error("dns checkpoint", "err", err)
			exit = 1
		}
		if err := dnsDB.Close(); err != nil {
			slog.Error("dns database", "err", err)
			exit = 1
		}
	}
	return exit
}

type vacuumPass struct {
	errMsg string
	run    func(context.Context) error
}

// runScheduledVacuums runs each pass sequentially on interval so the flow and
// DNS databases never execute VACUUM concurrently. An error from one pass is
// logged and does not prevent subsequent passes or future intervals from running.
func runScheduledVacuums(ctx context.Context, interval time.Duration, passes []vacuumPass) error {
	return utils.RunVacuumLoop(ctx, interval, func(ctx context.Context) error {
		for _, pass := range passes {
			if ctx.Err() != nil {
				return nil
			}
			if err := pass.run(ctx); err != nil && ctx.Err() == nil {
				slog.Error(pass.errMsg, "err", err)
			}
		}
		return nil
	}, "vacuum")
}

// newPipeline builds the GeoIP and ASN providers, the reputation stub, and their caches.
// GeoIP opens cfg.Enrich.GeoIPDatabaseIPv4 and GeoIPDatabaseIPv6 when those
// paths are set. An empty path opens the matching XDG cache file from
// geoip.DatabaseFiles. A missing file leaves that family closed. Both missing
// stays the stub. ASN opens cfg.Enrich.ASNDatabase when that path is set. An
// empty path opens the XDG cache file from iptoasn.DatabaseFile. A missing
// file stays the stub. A file that exists and is not a readable MMDB returns
// that error and does not start the pipeline. The first closer is the open
// ASN database, or nil when ASN is the stub. The HTTP server uses that same
// database. The second closer is the open GeoIP database, or nil when GeoIP
// is the stub. Close both after the pipeline workers have returned and HTTP
// has stopped. Each log line says whether addresses stay on this host.
func newPipeline(cfg *config.Config, counters *obs.Counters) (*enrich.Pipeline, io.Closer, io.Closer, error) {
	caches := map[enrich.ProviderName]*enrich.Cache{}
	var providers []enrich.Provider
	var asnDB, geoDB io.Closer
	for _, name := range []enrich.ProviderName{enrich.ProviderGeoIP, enrich.ProviderASN, enrich.ProviderReputation} {
		var p enrich.Provider
		var err error
		switch name {
		case enrich.ProviderGeoIP:
			p, geoDB, err = geoipProvider(cfg.Enrich.GeoIPDatabaseIPv4, cfg.Enrich.GeoIPDatabaseIPv6)
		case enrich.ProviderASN:
			p, asnDB, err = asnProvider(cfg.Enrich.ASNDatabase)
		default:
			p, err = stub.New(name)
			if err == nil {
				slog.Info(string(name) + " provider: not configured, no outbound lookups")
			}
		}
		if err != nil {
			closeEnrich(asnDB, geoDB)
			return nil, nil, nil, err
		}
		providers = append(providers, p)
		c, err := enrich.NewCache(cfg.Enrich.CacheEntries)
		if err != nil {
			closeEnrich(asnDB, geoDB)
			return nil, nil, nil, err
		}
		caches[name] = c
	}
	pipe, err := enrich.NewPipeline(providers, caches, cfg.Enrich, counters)
	if err != nil {
		closeEnrich(asnDB, geoDB)
		return nil, nil, nil, err
	}
	return pipe, asnDB, geoDB, nil
}

// geoipProvider selects the city database paths and opens them.
// ipv4 and ipv6 are enrich.geoip_database_ipv4 and enrich.geoip_database_ipv6.
// An empty path uses the XDG cache file, $XDG_CACHE_HOME/vibecollector or
// $HOME/.cache/vibecollector. When that location cannot be chosen and both
// paths are empty, geoipProvider returns the stub. The closer is non-nil
// only for an open database.
func geoipProvider(ipv4, ipv6 string) (enrich.Provider, io.Closer, error) {
	v4, v6 := ipv4, ipv6
	if v4 == "" || v6 == "" {
		def4, def6, err := geoip.DatabaseFiles()
		if err != nil {
			if v4 == "" && v6 == "" {
				p, serr := stub.New(enrich.ProviderGeoIP)
				if serr != nil {
					return nil, nil, serr
				}
				slog.Warn("geoip provider: not configured, " + err.Error())
				return p, nil, nil
			}
		} else {
			if v4 == "" {
				v4 = def4
			}
			if v6 == "" {
				v6 = def6
			}
		}
	}
	return openGeoIP(v4, v6)
}

// openGeoIP returns the local GeoLite2 City databases when a path names a
// readable city MMDB. A missing file leaves that family closed. Both missing
// returns the GeoIP stub. Any other open error is returned. The closer is
// non-nil only for an open database.
func openGeoIP(ipv4, ipv6 string) (enrich.Provider, io.Closer, error) {
	open4, err := cityPresent(ipv4)
	if err != nil {
		return nil, nil, err
	}
	open6, err := cityPresent(ipv6)
	if err != nil {
		return nil, nil, err
	}
	if !open4 && !open6 {
		p, serr := stub.New(enrich.ProviderGeoIP)
		if serr != nil {
			return nil, nil, serr
		}
		switch {
		case ipv4 == "" && ipv6 == "":
			slog.Info("geoip provider: not configured, no outbound lookups")
		default:
			slog.Warn("geoip provider: not configured, " + absentCity(ipv4, ipv6))
		}
		return p, nil, nil
	}
	path4, path6 := "", ""
	if open4 {
		path4 = ipv4
	}
	if open6 {
		path6 = ipv6
	}
	db, err := geoip.Open(path4, path6)
	if err != nil {
		return nil, nil, err
	}
	slog.Info("geoip provider enabled: local GeoLite2 City databases " + cityPaths(path4, path6))
	return db, db, nil
}

func cityPresent(path string) (bool, error) {
	if path == "" {
		return false, nil
	}
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func absentCity(ipv4, ipv6 string) string {
	switch {
	case ipv4 != "" && ipv6 != "":
		return ipv4 + " and " + ipv6 + " are absent"
	case ipv4 != "":
		return ipv4 + " is absent"
	default:
		return ipv6 + " is absent"
	}
}

func cityPaths(ipv4, ipv6 string) string {
	switch {
	case ipv4 != "" && ipv6 != "":
		return ipv4 + " " + ipv6
	case ipv4 != "":
		return ipv4
	default:
		return ipv6
	}
}

func closeEnrich(asnDB, geoDB io.Closer) {
	_ = closeEnrichErr(asnDB, geoDB)
}

func closeEnrichErr(asnDB, geoDB io.Closer) error {
	var err error
	if geoDB != nil {
		err = geoDB.Close()
	}
	if asnDB != nil {
		if cerr := asnDB.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

// asnProvider selects the ASN database path and opens it.
// configured is enrich.asn_database. An empty configured uses the XDG cache
// file, $XDG_CACHE_HOME/vibecollector/iptoasn-asn.mmdb or
// $HOME/.cache/vibecollector/iptoasn-asn.mmdb. When that location cannot be
// chosen, asnProvider returns the stub. The closer is non-nil only for an open database.
func asnProvider(configured string) (enrich.Provider, io.Closer, error) {
	path := configured
	if path == "" {
		resolved, err := iptoasn.DatabaseFile()
		if err != nil {
			p, serr := stub.New(enrich.ProviderASN)
			if serr != nil {
				return nil, nil, serr
			}
			slog.Warn("asn provider: not configured, " + err.Error())
			return p, nil, nil
		}
		path = resolved
	}
	return openASN(path)
}

// openASN returns the local IPtoASN database when path names a readable MMDB.
// An empty path returns the ASN stub and logs that no lookup is configured.
// A missing file returns the stub and logs that path is absent.
// Any other open error is returned. The closer is non-nil only for an open database.
func openASN(path string) (enrich.Provider, io.Closer, error) {
	if path == "" {
		p, err := stub.New(enrich.ProviderASN)
		if err != nil {
			return nil, nil, err
		}
		slog.Info("asn provider: not configured, no outbound lookups")
		return p, nil, nil
	}
	db, err := iptoasn.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			p, serr := stub.New(enrich.ProviderASN)
			if serr != nil {
				return nil, nil, serr
			}
			slog.Warn("asn provider: not configured, " + path + " is absent")
			return p, nil, nil
		}
		return nil, nil, err
	}
	slog.Info("asn provider enabled: local IPtoASN database " + path)
	return db, db, nil
}

func newSession(cfg *config.Config, counters *obs.Counters) (*decode.Session, error) {
	templates, err := template.NewCache(50000)
	if err != nil {
		return nil, err
	}
	hold, err := template.NewHold(cfg.UDP.HoldPerExporter, cfg.UDP.HoldGlobal)
	if err != nil {
		return nil, err
	}
	return decode.NewSession(templates, hold, sampling.NewCache(), sequence.NewTable(), counters, cfg.UDP.TimestampMaxAge, cfg.UDP.TimestampSkewSlack)
}

// decodeWorker reads until in is closed. It does not stop on context
// cancellation: a datagram already queued is still decoded. The reader
// closes in after the socket stops, and the process gives that drain 5 seconds.
// A full flows send increments dropped_enrich_queue and continues.
// The send is non-blocking so a stalled enrich queue cannot stall the socket.
// Submit is not called. SubmitDelta takes the packet delta and each gap.
// accept, when non-nil, replaces Session.Accept. Production passes nil.
func decodeWorker(session *decode.Session, in <-chan ingest.Datagram, flows chan<- *flow.Flow, sink flow.Sink, counters *obs.Counters, order *ipOrder, accept func(ingest.Datagram)) {
	if accept == nil {
		accept = func(d ingest.Datagram) {
			deliver(session, d, flows, sink, counters)
		}
	}
	for {
		d, release, ok := order.dequeue(in)
		if !ok {
			return
		}
		accept(d)
		release()
	}
}

// ipOrder is a per-source ticket taken at dequeue. Accept for one IP runs
// in arrival order. Different IPs do not wait on each other.
type ipOrder struct {
	mu   sync.Mutex
	cond *sync.Cond
	recv sync.Mutex
	next map[netip.Addr]uint64
	seq  map[netip.Addr]uint64
}

func newIPOrder() *ipOrder {
	o := &ipOrder{
		next: make(map[netip.Addr]uint64),
		seq:  make(map[netip.Addr]uint64),
	}
	o.cond = sync.NewCond(&o.mu)
	return o
}

// dequeue receives one datagram and blocks until earlier datagrams for that
// source have finished. The receive lock is not held across that wait.
func (o *ipOrder) dequeue(in <-chan ingest.Datagram) (ingest.Datagram, func(), bool) {
	o.recv.Lock()
	d, ok := <-in
	if !ok {
		o.recv.Unlock()
		return ingest.Datagram{}, nil, false
	}
	// Issue under the receive lock so the ticket matches dequeue order,
	// not whichever worker reaches Accept first.
	ticket := o.issue(d.Src)
	o.recv.Unlock()
	o.wait(d.Src, ticket)
	return d, func() { o.release(d.Src) }, true
}

func (o *ipOrder) issue(ip netip.Addr) uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := o.seq[ip]
	o.seq[ip] = n + 1
	return n
}

func (o *ipOrder) wait(ip netip.Addr, ticket uint64) {
	o.mu.Lock()
	for o.next[ip] != ticket {
		o.cond.Wait()
	}
	o.mu.Unlock()
}

func (o *ipOrder) release(ip netip.Addr) {
	o.mu.Lock()
	o.next[ip]++
	if o.next[ip] == o.seq[ip] {
		delete(o.next, ip)
		delete(o.seq, ip)
	}
	o.cond.Broadcast()
	o.mu.Unlock()
}

func deliver(session *decode.Session, d ingest.Datagram, flows chan<- *flow.Flow, sink flow.Sink, counters *obs.Counters) {
	decoded, delta, gaps := session.Accept(d)
	var dropped uint64
	for i := range decoded {
		f := decoded[i]
		select {
		case flows <- &f:
		default:
			dropped++
		}
	}
	if dropped > 0 {
		_ = counters.Add(obs.DroppedEnrichQueue, dropped)
	}
	// The packet was decoded even when every flow missed the queue.
	_ = counters.Add(obs.DecodedPackets, 1)
	if n := uint64(len(decoded)); n > 0 {
		_ = counters.Add(obs.DecodedFlows, n)
	}
	sink.SubmitDelta(delta)
	for _, g := range gaps {
		sink.SubmitDelta(g)
	}
}

// discardSink drops flows and deltas. Tests use it when the writer is not the subject.
type discardSink struct{}

func (discardSink) Submit([]flow.Flow) error { return nil }

func (discardSink) SubmitDelta(flow.ExporterDelta) {}

// shutdown stops the reader and waits for decode workers to finish the
// datagram queue. It then closes flows so Pipeline.Run can return.
// The pipeline context stays active until that close. Cancelling it while
// workers are still decoding drops flows sent after the queue is sampled.
// A second signal returns false and the process exits 1. When the 5s budget
// fires first, the pipeline is cancelled and shutdown still returns true so
// the writer can flush what was submitted.
func shutdown(readerCancel, pipeCancel context.CancelFunc, flows chan *flow.Flow, drain, pipe *sync.WaitGroup, sig <-chan os.Signal) bool {
	readerCancel()
	timedOut, signaled := waitStop(drain, sig)
	if signaled {
		return false
	}
	if !timedOut {
		close(flows)
	} else {
		pipeCancel()
	}
	timedOut, signaled = waitStop(pipe, sig)
	if signaled {
		return false
	}
	if timedOut {
		pipeCancel()
		_, signaled = waitStop(pipe, sig)
		if signaled {
			return false
		}
	}
	return true
}

// waitStop waits up to 5 seconds for wg.
// timedOut means the budget fired. signaled means a second signal.
func waitStop(wg *sync.WaitGroup, sig <-chan os.Signal) (timedOut, signaled bool) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
		return false, false
	case <-timer.C:
		slog.Error("shutdown timed out")
		return true, false
	case <-sig:
		slog.Error("shutdown signal")
		return false, true
	}
}

func runTemplateReaper(ctx context.Context, session *decode.Session, idle time.Duration, counters *obs.Counters) {
	if session == nil || idle <= 0 {
		return
	}
	interval := 30 * time.Second
	if idle < interval {
		interval = idle
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			expired, err := session.ExpireIdle(now.UTC(), idle)
			if err != nil {
				slog.Error("template reaper", "err", err)
				continue
			}
			if len(expired) > 0 && counters != nil {
				counters.Add(obs.TemplateIdleExpired, uint64(len(expired)))
			}
		}
	}
}
