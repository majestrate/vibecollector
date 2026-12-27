package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"strings"
)

//go:embed sql/*.sql
var sqlFS embed.FS

// stmts holds every flow-store statement prepared from the embedded SQL files.
type stmts struct {
	insertExporter *sql.Stmt
	insertFlow     *sql.Stmt
	insertTraffic  *sql.Stmt
	insertASN      *sql.Stmt
	insertASNName  *sql.Stmt
	insertGeo      *sql.Stmt

	loadTalker         *sql.Stmt
	loadRep            *sql.Stmt
	loadPathOther      *sql.Stmt
	loadPath           *sql.Stmt
	loadASN            *sql.Stmt
	countASNDistinct   *sql.Stmt
	countASNSentinel   *sql.Stmt
	countStoredASN     *sql.Stmt
	deleteTalker       *sql.Stmt
	insertTalker       *sql.Stmt
	deleteRep          *sql.Stmt
	insertRep          *sql.Stmt
	deleteGeoPath      *sql.Stmt
	deleteGeoPathOther *sql.Stmt
	insertGeoPath      *sql.Stmt
	insertGeoPathOther *sql.Stmt
	deleteASN          *sql.Stmt
	insertASNReplace   *sql.Stmt

	deleteFlows          *sql.Stmt
	deleteTraffic1m      *sql.Stmt
	deleteASN1m          *sql.Stmt
	deleteTalker1m       *sql.Stmt
	deleteRep1m          *sql.Stmt
	deleteGeoCountry5m   *sql.Stmt
	deleteGeoPath5m      *sql.Stmt
	deleteGeoPathOther5m *sql.Stmt

	countOAuthClient  *sql.Stmt
	putOAuthClient    *sql.Stmt
	deleteOAuthClient *sql.Stmt
	listOAuthClients  *sql.Stmt
	getOAuthSecret    *sql.Stmt
	getAPISecret      *sql.Stmt
	insertAPISecret   *sql.Stmt

	insertClientProtocol *sql.Stmt
	updateClientProtocol *sql.Stmt
	deleteClientProtocol *sql.Stmt
	getClientProtocol    *sql.Stmt
	listClientProtocols  *sql.Stmt
	insertClientService  *sql.Stmt
	updateClientService  *sql.Stmt
	deleteClientService  *sql.Stmt
	getClientService     *sql.Stmt
	listClientServices   *sql.Stmt

	asnBackfillAddrs         *sql.Stmt
	asnBackfillAddrsWindow   *sql.Stmt
	createASNFill            *sql.Stmt
	dropASNFill              *sql.Stmt
	insertASNFill            *sql.Stmt
	updateASNSrc             *sql.Stmt
	updateASNSrcWindow       *sql.Stmt
	updateASNDst             *sql.Stmt
	updateASNDstWindow       *sql.Stmt
	insertASNNamesFromFill   *sql.Stmt
	geoipBackfillAddrs       *sql.Stmt
	geoipBackfillAddrsWindow *sql.Stmt
	createGeoIPFill          *sql.Stmt
	dropGeoIPFill            *sql.Stmt
	insertGeoIPFill          *sql.Stmt
	updateGeoIPSrc           *sql.Stmt
	updateGeoIPSrcWindow     *sql.Stmt
	updateGeoIPDst           *sql.Stmt
	updateGeoIPDstWindow     *sql.Stmt

	listFlows          *sql.Stmt
	listExporters      *sql.Stmt
	timeseriesRollup1m *sql.Stmt
	timeseriesRollup1h *sql.Stmt
	timeseriesFlows    *sql.Stmt
	talkersRollup      *sql.Stmt
	talkersOther       *sql.Stmt
	talkersFlowsSrc    *sql.Stmt
	talkersFlowsDst    *sql.Stmt
	asnsRollup         *sql.Stmt
	asnsFlows          *sql.Stmt
	repRollup          *sql.Stmt
	repOther           *sql.Stmt
	repFlows           *sql.Stmt
	geoCountriesRollup *sql.Stmt
	geoPathsRollup     *sql.Stmt
	geoCountriesFlows  *sql.Stmt
	geoPathsFlows      *sql.Stmt
	geoPathOther       *sql.Stmt
	walCheckpoint      *sql.Stmt

	listFlowsReads         flowReadSet
	timeseriesFlowsReads   flowReadSet
	talkersFlowsSrcReads   flowReadSet
	talkersFlowsDstReads   flowReadSet
	asnsFlowsReads         flowReadSet
	repFlowsReads          flowReadSet
	geoCountriesFlowsReads flowReadSet
	geoPathsFlowsReads     flowReadSet
}

func loadSQL(name string) (string, error) {
	b, err := sqlFS.ReadFile("sql/" + name)
	if err != nil {
		return "", fmt.Errorf("store: read %s: %w", name, err)
	}
	text := strings.TrimSpace(string(b))
	if text == "" {
		return "", fmt.Errorf("store: %s is empty", name)
	}
	return text, nil
}

func deferredStatement(name string) bool {
	switch name {
	case "insert_asn_fill.sql",
		"update_asn_src.sql", "update_asn_src_window.sql",
		"update_asn_dst.sql", "update_asn_dst_window.sql",
		"insert_asn_names_from_fill.sql",
		"insert_geoip_fill.sql",
		"update_geoip_src.sql", "update_geoip_src_window.sql",
		"update_geoip_dst.sql", "update_geoip_dst_window.sql":
		return true
	default:
		return false
	}
}

func prepareAll(pool *sql.DB) (*stmts, map[*sql.Stmt]string, map[string]string, error) {
	s := &stmts{}
	texts := make(map[*sql.Stmt]string)
	deferred := make(map[string]string)
	var err error
	prep := func(dst **sql.Stmt, name string) {
		if err != nil {
			return
		}
		text, loadErr := loadSQL(name)
		if loadErr != nil {
			err = loadErr
			return
		}
		if deferredStatement(name) {
			deferred[name] = text
			return
		}
		*dst, err = pool.Prepare(text)
		if err != nil {
			err = fmt.Errorf("store: prepare %s: %w", name, err)
			return
		}
		texts[*dst] = text
	}
	prep(&s.insertExporter, "insert_exporter.sql")
	prep(&s.insertFlow, "insert_flow.sql")
	prep(&s.insertTraffic, "insert_traffic.sql")
	prep(&s.insertASN, "insert_asn.sql")
	prep(&s.insertASNName, "insert_asn_name.sql")
	prep(&s.insertGeo, "insert_geo.sql")
	prep(&s.loadTalker, "load_talker.sql")
	prep(&s.loadRep, "load_rep.sql")
	prep(&s.loadPathOther, "load_path_other.sql")
	prep(&s.loadPath, "load_path.sql")
	prep(&s.loadASN, "load_asn.sql")
	prep(&s.countASNDistinct, "count_asn_distinct.sql")
	prep(&s.countASNSentinel, "count_asn_sentinel.sql")
	prep(&s.countStoredASN, "count_stored_asn.sql")
	prep(&s.deleteTalker, "delete_talker.sql")
	prep(&s.insertTalker, "insert_talker.sql")
	prep(&s.deleteRep, "delete_rep.sql")
	prep(&s.insertRep, "insert_rep.sql")
	prep(&s.deleteGeoPath, "delete_geo_path.sql")
	prep(&s.deleteGeoPathOther, "delete_geo_path_other.sql")
	prep(&s.insertGeoPath, "insert_geo_path.sql")
	prep(&s.insertGeoPathOther, "insert_geo_path_other.sql")
	prep(&s.deleteASN, "delete_asn.sql")
	prep(&s.insertASNReplace, "insert_asn_replace.sql")
	prep(&s.deleteFlows, "delete_flows.sql")
	prep(&s.deleteTraffic1m, "delete_traffic_1m.sql")
	prep(&s.deleteASN1m, "delete_asn_1m.sql")
	prep(&s.deleteTalker1m, "delete_talker_1m.sql")
	prep(&s.deleteRep1m, "delete_rep_1m.sql")
	prep(&s.deleteGeoCountry5m, "delete_geo_country_5m.sql")
	prep(&s.deleteGeoPath5m, "delete_geo_path_5m.sql")
	prep(&s.deleteGeoPathOther5m, "delete_geo_path_other_5m.sql")
	prep(&s.countOAuthClient, "count_oauth_client.sql")
	prep(&s.putOAuthClient, "put_oauth_client.sql")
	prep(&s.deleteOAuthClient, "delete_oauth_client.sql")
	prep(&s.listOAuthClients, "list_oauth_clients.sql")
	prep(&s.getOAuthSecret, "get_oauth_secret.sql")
	prep(&s.getAPISecret, "get_api_secret.sql")
	prep(&s.insertAPISecret, "insert_api_secret.sql")
	prep(&s.insertClientProtocol, "insert_client_protocol.sql")
	prep(&s.updateClientProtocol, "update_client_protocol.sql")
	prep(&s.deleteClientProtocol, "delete_client_protocol.sql")
	prep(&s.getClientProtocol, "get_client_protocol.sql")
	prep(&s.listClientProtocols, "list_client_protocols.sql")
	prep(&s.insertClientService, "insert_client_service.sql")
	prep(&s.updateClientService, "update_client_service.sql")
	prep(&s.deleteClientService, "delete_client_service.sql")
	prep(&s.getClientService, "get_client_service.sql")
	prep(&s.listClientServices, "list_client_services.sql")
	prep(&s.asnBackfillAddrs, "asn_backfill_addrs.sql")
	prep(&s.asnBackfillAddrsWindow, "asn_backfill_addrs_window.sql")
	prep(&s.createASNFill, "create_asn_fill.sql")
	prep(&s.dropASNFill, "drop_asn_fill.sql")
	prep(&s.insertASNFill, "insert_asn_fill.sql")
	prep(&s.updateASNSrc, "update_asn_src.sql")
	prep(&s.updateASNSrcWindow, "update_asn_src_window.sql")
	prep(&s.updateASNDst, "update_asn_dst.sql")
	prep(&s.updateASNDstWindow, "update_asn_dst_window.sql")
	prep(&s.insertASNNamesFromFill, "insert_asn_names_from_fill.sql")
	prep(&s.geoipBackfillAddrs, "geoip_backfill_addrs.sql")
	prep(&s.geoipBackfillAddrsWindow, "geoip_backfill_addrs_window.sql")
	prep(&s.createGeoIPFill, "create_geoip_fill.sql")
	prep(&s.dropGeoIPFill, "drop_geoip_fill.sql")
	prep(&s.insertGeoIPFill, "insert_geoip_fill.sql")
	prep(&s.updateGeoIPSrc, "update_geoip_src.sql")
	prep(&s.updateGeoIPSrcWindow, "update_geoip_src_window.sql")
	prep(&s.updateGeoIPDst, "update_geoip_dst.sql")
	prep(&s.updateGeoIPDstWindow, "update_geoip_dst_window.sql")
	prep(&s.listExporters, "list_exporters.sql")
	prep(&s.timeseriesRollup1m, "timeseries_rollup_1m.sql")
	prep(&s.timeseriesRollup1h, "timeseries_rollup_1h.sql")
	prep(&s.talkersRollup, "talkers_rollup.sql")
	prep(&s.talkersOther, "talkers_other.sql")
	prep(&s.asnsRollup, "asns_rollup.sql")
	prep(&s.repRollup, "rep_rollup.sql")
	prep(&s.repOther, "rep_other.sql")
	prep(&s.geoCountriesRollup, "geo_countries_rollup.sql")
	prep(&s.geoPathsRollup, "geo_paths_rollup.sql")
	prep(&s.geoPathOther, "geo_path_other.sql")
	prep(&s.walCheckpoint, "wal_checkpoint.sql")
	prepReads := func(dst *flowReadSet, base string) {
		if err != nil {
			return
		}
		var textsRead map[*sql.Stmt]string
		*dst, textsRead, err = prepareFlowReads(pool, base)
		if err != nil {
			return
		}
		for stmt, text := range textsRead {
			texts[stmt] = text
		}
	}
	prepReads(&s.listFlowsReads, "list_flows")
	prepReads(&s.timeseriesFlowsReads, "timeseries_flows")
	prepReads(&s.talkersFlowsSrcReads, "talkers_flows_src")
	prepReads(&s.talkersFlowsDstReads, "talkers_flows_dst")
	prepReads(&s.asnsFlowsReads, "asns_flows")
	prepReads(&s.repFlowsReads, "rep_flows")
	prepReads(&s.geoCountriesFlowsReads, "geo_countries_flows")
	prepReads(&s.geoPathsFlowsReads, "geo_paths_flows")
	if err == nil {
		s.listFlows = s.listFlowsReads[""]
		s.timeseriesFlows = s.timeseriesFlowsReads[""]
		s.talkersFlowsSrc = s.talkersFlowsSrcReads[""]
		s.talkersFlowsDst = s.talkersFlowsDstReads[""]
		s.asnsFlows = s.asnsFlowsReads[""]
		s.repFlows = s.repFlowsReads[""]
		s.geoCountriesFlows = s.geoCountriesFlowsReads[""]
		s.geoPathsFlows = s.geoPathsFlowsReads[""]
	}
	if err != nil {
		s.close()
		return nil, nil, nil, err
	}
	return s, texts, deferred, nil
}

func (s *stmts) close() {
	if s == nil {
		return
	}
	for _, stmt := range []*sql.Stmt{
		s.insertExporter, s.insertFlow, s.insertTraffic, s.insertASN, s.insertASNName, s.insertGeo,
		s.loadTalker, s.loadRep, s.loadPathOther, s.loadPath, s.loadASN,
		s.countASNDistinct, s.countASNSentinel, s.countStoredASN,
		s.deleteTalker, s.insertTalker, s.deleteRep, s.insertRep,
		s.deleteGeoPath, s.deleteGeoPathOther, s.insertGeoPath, s.insertGeoPathOther,
		s.deleteASN, s.insertASNReplace,
		s.deleteFlows, s.deleteTraffic1m, s.deleteASN1m, s.deleteTalker1m, s.deleteRep1m,
		s.deleteGeoCountry5m, s.deleteGeoPath5m, s.deleteGeoPathOther5m,
		s.countOAuthClient, s.putOAuthClient, s.deleteOAuthClient, s.listOAuthClients, s.getOAuthSecret,
		s.getAPISecret, s.insertAPISecret,
		s.insertClientProtocol, s.updateClientProtocol, s.deleteClientProtocol, s.getClientProtocol, s.listClientProtocols,
		s.insertClientService, s.updateClientService, s.deleteClientService, s.getClientService, s.listClientServices,
		s.asnBackfillAddrs, s.asnBackfillAddrsWindow, s.createASNFill, s.dropASNFill, s.insertASNFill,
		s.updateASNSrc, s.updateASNSrcWindow, s.updateASNDst, s.updateASNDstWindow, s.insertASNNamesFromFill,
		s.geoipBackfillAddrs, s.geoipBackfillAddrsWindow, s.createGeoIPFill, s.dropGeoIPFill, s.insertGeoIPFill,
		s.updateGeoIPSrc, s.updateGeoIPSrcWindow, s.updateGeoIPDst, s.updateGeoIPDstWindow,
		s.listExporters, s.timeseriesRollup1m, s.timeseriesRollup1h,
		s.talkersRollup, s.talkersOther,
		s.asnsRollup, s.repRollup, s.repOther,
		s.geoCountriesRollup, s.geoPathsRollup, s.geoPathOther,
		s.walCheckpoint,
	} {
		if stmt != nil {
			_ = stmt.Close()
		}
	}
	closeFlowReads(s.listFlowsReads)
	closeFlowReads(s.timeseriesFlowsReads)
	closeFlowReads(s.talkersFlowsSrcReads)
	closeFlowReads(s.talkersFlowsDstReads)
	closeFlowReads(s.asnsFlowsReads)
	closeFlowReads(s.repFlowsReads)
	closeFlowReads(s.geoCountriesFlowsReads)
	closeFlowReads(s.geoPathsFlowsReads)
}

func (s *stmts) deleteRollup(table string) *sql.Stmt {
	switch table {
	case "traffic_1m":
		return s.deleteTraffic1m
	case "asn_1m":
		return s.deleteASN1m
	case "talker_1m":
		return s.deleteTalker1m
	case "rep_1m":
		return s.deleteRep1m
	case "geo_country_5m":
		return s.deleteGeoCountry5m
	case "geo_path_5m":
		return s.deleteGeoPath5m
	case "geo_path_other_5m":
		return s.deleteGeoPathOther5m
	default:
		return nil
	}
}

func (db *DB) connPrepare(ctx context.Context, conn *sql.Conn, stmt *sql.Stmt) (*sql.Stmt, error) {
	text, ok := db.stmtText[stmt]
	if !ok || text == "" {
		return nil, fmt.Errorf("store: statement was not prepared")
	}
	return conn.PrepareContext(ctx, text)
}

func (db *DB) connPrepareSQL(ctx context.Context, conn *sql.Conn, name string) (*sql.Stmt, error) {
	text, ok := db.deferredSQL[name]
	if !ok || text == "" {
		return nil, fmt.Errorf("store: %s was not loaded", name)
	}
	return conn.PrepareContext(ctx, text)
}

func (db *DB) connExecSQL(ctx context.Context, conn *sql.Conn, name string, args ...any) (sql.Result, error) {
	bound, err := db.connPrepareSQL(ctx, conn, name)
	if err != nil {
		return nil, err
	}
	defer bound.Close()
	return bound.ExecContext(ctx, args...)
}

func (db *DB) connExec(ctx context.Context, conn *sql.Conn, stmt *sql.Stmt, args ...any) (sql.Result, error) {
	bound, err := db.connPrepare(ctx, conn, stmt)
	if err != nil {
		return nil, err
	}
	defer bound.Close()
	return bound.ExecContext(ctx, args...)
}

func (db *DB) connQuery(ctx context.Context, conn *sql.Conn, stmt *sql.Stmt, args ...any) (*sql.Rows, func(), error) {
	bound, err := db.connPrepare(ctx, conn, stmt)
	if err != nil {
		return nil, nil, err
	}
	rows, err := bound.QueryContext(ctx, args...)
	if err != nil {
		_ = bound.Close()
		return nil, nil, err
	}
	return rows, func() {
		_ = rows.Close()
		_ = bound.Close()
	}, nil
}

func (db *DB) connQueryRow(ctx context.Context, conn *sql.Conn, stmt *sql.Stmt, args ...any) errorScanner {
	bound, err := db.connPrepare(ctx, conn, stmt)
	if err != nil {
		return errScan{err: err}
	}
	return stmtRow{row: bound.QueryRowContext(ctx, args...), close: bound.Close}
}

type errScan struct {
	err error
}

func (e errScan) Scan(dest ...any) error {
	return e.err
}

type errorScanner interface {
	Scan(dest ...any) error
}

type stmtRow struct {
	row   *sql.Row
	close func() error
}

func (r stmtRow) Scan(dest ...any) error {
	err := r.row.Scan(dest...)
	_ = r.close()
	return err
}
