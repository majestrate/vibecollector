package dnshist

import (
	"database/sql"
	"embed"
	"fmt"
	"strings"
)

//go:embed sql/*.sql
var sqlFS embed.FS

// stmts holds every DNS history statement prepared from the embedded SQL files.
type stmts struct {
	beginSession            *sql.Stmt
	endSession              *sql.Stmt
	insertFailure           *sql.Stmt
	insertMessage           *sql.Stmt
	insertQuestion          *sql.Stmt
	insertRecord            *sql.Stmt
	insertAddr              *sql.Stmt
	clearMessageLinksBefore *sql.Stmt
	deleteMessagesBefore    *sql.Stmt
	deleteFailuresBefore    *sql.Stmt
	listSessions            *sql.Stmt
	listMessages            *sql.Stmt
	listMessagesSrc         *sql.Stmt
	listMessagesDst         *sql.Stmt
	getMessage              *sql.Stmt
	listQuestions           *sql.Stmt
	listRecords             *sql.Stmt
	listNames               *sql.Stmt
	nameHistory             *sql.Stmt
	listClients             *sql.Stmt
	listClientsIface        *sql.Stmt
	listFailures            *sql.Stmt
	listAddrs               *sql.Stmt
	walCheckpoint           *sql.Stmt
}

func loadSQL(name string) (string, error) {
	b, err := sqlFS.ReadFile("sql/" + name)
	if err != nil {
		return "", fmt.Errorf("dnshist: read %s: %w", name, err)
	}
	text := strings.TrimSpace(string(b))
	if text == "" {
		return "", fmt.Errorf("dnshist: %s is empty", name)
	}
	return text, nil
}

func prepareAll(pool *sql.DB) (*stmts, error) {
	s := &stmts{}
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
		*dst, err = pool.Prepare(text)
		if err != nil {
			err = fmt.Errorf("dnshist: prepare %s: %w", name, err)
		}
	}
	prep(&s.beginSession, "begin_session.sql")
	prep(&s.endSession, "end_session.sql")
	prep(&s.insertFailure, "insert_failure.sql")
	prep(&s.insertMessage, "insert_message.sql")
	prep(&s.insertQuestion, "insert_question.sql")
	prep(&s.insertRecord, "insert_record.sql")
	prep(&s.insertAddr, "insert_addr.sql")
	prep(&s.clearMessageLinksBefore, "clear_message_links_before.sql")
	prep(&s.deleteMessagesBefore, "delete_messages_before.sql")
	prep(&s.deleteFailuresBefore, "delete_failures_before.sql")
	prep(&s.listSessions, "list_sessions.sql")
	prep(&s.listMessages, "list_messages.sql")
	prep(&s.listMessagesSrc, "list_messages_src.sql")
	prep(&s.listMessagesDst, "list_messages_dst.sql")
	prep(&s.getMessage, "get_message.sql")
	prep(&s.listQuestions, "list_questions.sql")
	prep(&s.listRecords, "list_records.sql")
	prep(&s.listNames, "list_names.sql")
	prep(&s.nameHistory, "name_history.sql")
	prep(&s.listClients, "list_clients.sql")
	prep(&s.listClientsIface, "list_clients_iface.sql")
	prep(&s.listFailures, "list_failures.sql")
	prep(&s.listAddrs, "list_addrs.sql")
	prep(&s.walCheckpoint, "wal_checkpoint.sql")
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *stmts) close() {
	if s == nil {
		return
	}
	for _, stmt := range []*sql.Stmt{
		s.beginSession, s.endSession, s.insertFailure, s.insertMessage, s.insertQuestion,
		s.insertRecord, s.insertAddr, s.clearMessageLinksBefore, s.deleteMessagesBefore, s.deleteFailuresBefore,
		s.listSessions, s.listMessages, s.listMessagesSrc, s.listMessagesDst, s.getMessage, s.listQuestions, s.listRecords,
		s.listNames, s.nameHistory, s.listClients, s.listClientsIface, s.listFailures, s.listAddrs, s.walCheckpoint,
	} {
		if stmt != nil {
			_ = stmt.Close()
		}
	}
}
