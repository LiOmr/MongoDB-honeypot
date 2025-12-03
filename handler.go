package main

import (
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
)

func securityTypeForCommand(cmd string) string {
	switch strings.ToLower(cmd) {
	case "hello", "ismaster":
		return "sec_handshake"
	case "listdatabases":
		return "sec_enum_databases"
	case "listcollections":
		return "sec_enum_collections"
	default:
		return "mongo_command"
	}
}

func isBulkFind(cmd string, cmdDoc bson.M) bool {
	if strings.ToLower(cmd) != "find" {
		return false
	}

	f, ok := cmdDoc["filter"]
	if !ok || f == nil {
		return true
	}

	switch t := f.(type) {
	case bson.M:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	default:
		return false
	}
}

func isEmptyFilter(v any) bool {
	if v == nil {
		return true
	}
	switch t := v.(type) {
	case bson.M:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	default:
		return false
	}
}

func destructiveType(cmd string, cmdDoc bson.M) (string, bool) {
	switch strings.ToLower(cmd) {
	case "dropdatabase":
		return "sec_destructive_drop_database", true

	case "drop":
		return "sec_destructive_drop_collection", true

	case "delete", "remove", "deletemany":
		if arr, ok := cmdDoc["deletes"].(bson.A); ok && len(arr) > 0 {
			if first, ok := arr[0].(bson.M); ok {
				if isEmptyFilter(first["q"]) {
					return "sec_destructive_delete_all", true
				}
			}
		}
		if isEmptyFilter(cmdDoc["q"]) || isEmptyFilter(cmdDoc["filter"]) {
			return "sec_destructive_delete_all", true
		}
		return "sec_destructive_delete", true

	case "update", "updatemany":
		if arr, ok := cmdDoc["updates"].(bson.A); ok && len(arr) > 0 {
			if first, ok := arr[0].(bson.M); ok {
				multi, _ := first["multi"].(bool)
				if multi && isEmptyFilter(first["q"]) {
					return "sec_destructive_update_all", true
				}
			}
		}
		return "sec_destructive_update", true
	}

	return "", false
}

func classifyEventType(cmd string, cmdDoc bson.M) string {
	if t, ok := destructiveType(cmd, cmdDoc); ok {
		return t
	}
	if isBulkFind(cmd, cmdDoc) {
		return "sec_bulk_read_find_all"
	}
	return securityTypeForCommand(cmd)
}

func handleConn(conn net.Conn, listenAddr string, logger *JsonlLogger, store *Store) {
	defer conn.Close()

	connID := randID()
	srcIP, srcPort := splitHostPort(conn.RemoteAddr().String())

	connEventType := "sec_connect_noauth"
	if strings.HasSuffix(listenAddr, ":27017") {
		connEventType = "sec_primary_conn_27017_noauth"
	}

	logger.Write(Event{
		TS:      time.Now().UTC().Format(time.RFC3339Nano),
		Type:    connEventType,
		ConnID:  connID,
		SrcIP:   srcIP,
		SrcPort: srcPort,
		Listen:  listenAddr,
	})

	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))

		hdr, body, err := readMongoMessage(conn)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			logger.Write(Event{
				TS:      time.Now().UTC().Format(time.RFC3339Nano),
				Type:    "conn_read_error",
				ConnID:  connID,
				SrcIP:   srcIP,
				SrcPort: srcPort,
				Listen:  listenAddr,
				Error:   err.Error(),
			})
			return
		}

		switch hdr.OpCode {

		case 2013:
			raw, err := parseOpMsg(body)
			if err != nil {
				logger.Write(Event{
					TS:      time.Now().UTC().Format(time.RFC3339Nano),
					Type:    "op_msg_parse_error",
					ConnID:  connID,
					SrcIP:   srcIP,
					SrcPort: srcPort,
					Listen:  listenAddr,
					Error:   err.Error(),
				})
				continue
			}

			cmd, db := extractCommand(raw)

			var cmdDoc bson.M
			if err := bson.Unmarshal(raw, &cmdDoc); err != nil {
				logger.Write(Event{
					TS:      time.Now().UTC().Format(time.RFC3339Nano),
					Type:    "bson_unmarshal_error",
					ConnID:  connID,
					SrcIP:   srcIP,
					SrcPort: srcPort,
					Listen:  listenAddr,
					Error:   err.Error(),
				})
				continue
			}

			cveHit := false
			if ok, indicators, sample := DetectCVE20131892(cmd, cmdDoc); ok {
				cveHit = true
				logger.Write(Event{
					TS:         time.Now().UTC().Format(time.RFC3339Nano),
					Type:       "sec_cve_2013_1892_attempt",
					ConnID:     connID,
					SrcIP:      srcIP,
					SrcPort:    srcPort,
					Listen:     listenAddr,
					OpCode:     hdr.OpCode,
					Command:    cmd,
					DB:         db,
					Indicators: indicators,
					Sample:     sample,
				})
			}

			rHit, rOk := DetectRansom(cmd, cmdDoc)
			eventType := classifyEventType(cmd, cmdDoc)
			if rOk {
				eventType = "sec_ransom_note"
			}

			ev := Event{
				TS:      time.Now().UTC().Format(time.RFC3339Nano),
				Type:    eventType,
				ConnID:  connID,
				SrcIP:   srcIP,
				SrcPort: srcPort,
				Listen:  listenAddr,
				OpCode:  hdr.OpCode,
				Command: cmd,
				DB:      db,
			}

			if rOk {
				ev.Coll = rHit.Coll
				ev.Indicators = rHit.Indicators
				ev.Sample = rHit.Sample
			}
			logger.Write(ev)
			if !cveHit {
				if hit, ok := DetectNoSQLi(cmd, cmdDoc); ok {
					logger.Write(Event{
						TS:         time.Now().UTC().Format(time.RFC3339Nano),
						Type:       "sec_nosql_injection",
						ConnID:     connID,
						SrcIP:      srcIP,
						SrcPort:    srcPort,
						Listen:     listenAddr,
						OpCode:     hdr.OpCode,
						Command:    cmd,
						DB:         db,
						Indicators: hit.Indicators,
						Sample:     hit.Sample,
					})
				}
			}

			reply := store.Apply(db, cmd, cmdDoc)
			_ = writeOpMsgReply(conn, hdr.RequestID, reply)

		case 2004:
			q, err := parseOpQuery(body)
			if err != nil {
				logger.Write(Event{
					TS:      time.Now().UTC().Format(time.RFC3339Nano),
					Type:    "op_query_parse_error",
					ConnID:  connID,
					SrcIP:   srcIP,
					SrcPort: srcPort,
					Listen:  listenAddr,
					Error:   err.Error(),
				})
				continue
			}

			cmd, _ := extractCommand(q.Query)

			var cmdDoc bson.M
			if err := bson.Unmarshal(q.Query, &cmdDoc); err != nil {
				logger.Write(Event{
					TS:      time.Now().UTC().Format(time.RFC3339Nano),
					Type:    "bson_unmarshal_error",
					ConnID:  connID,
					SrcIP:   srcIP,
					SrcPort: srcPort,
					Listen:  listenAddr,
					Error:   err.Error(),
				})
				continue
			}

			cveHit := false
			if ok, indicators, sample := DetectCVE20131892(cmd, cmdDoc); ok {
				cveHit = true
				logger.Write(Event{
					TS:         time.Now().UTC().Format(time.RFC3339Nano),
					Type:       "sec_cve_2013_1892_attempt",
					ConnID:     connID,
					SrcIP:      srcIP,
					SrcPort:    srcPort,
					Listen:     listenAddr,
					OpCode:     hdr.OpCode,
					Command:    cmd,
					DB:         q.DB,
					Indicators: indicators,
					Sample:     sample,
				})
			}

			rHit, rOk := DetectRansom(cmd, cmdDoc)
			eventType := classifyEventType(cmd, cmdDoc)
			if rOk {
				eventType = "sec_ransom_note"
			}

			ev := Event{
				TS:      time.Now().UTC().Format(time.RFC3339Nano),
				Type:    eventType,
				ConnID:  connID,
				SrcIP:   srcIP,
				SrcPort: srcPort,
				Listen:  listenAddr,
				OpCode:  hdr.OpCode,
				Command: cmd,
				DB:      q.DB,
			}

			if rOk {
				ev.Coll = rHit.Coll
				ev.Indicators = rHit.Indicators
				ev.Sample = rHit.Sample
			}
			logger.Write(ev)
			if !cveHit {
				if hit, ok := DetectNoSQLi(cmd, cmdDoc); ok {
					logger.Write(Event{
						TS:         time.Now().UTC().Format(time.RFC3339Nano),
						Type:       "sec_nosql_injection",
						ConnID:     connID,
						SrcIP:      srcIP,
						SrcPort:    srcPort,
						Listen:     listenAddr,
						OpCode:     hdr.OpCode,
						Command:    cmd,
						DB:         q.DB,
						Indicators: hit.Indicators,
						Sample:     hit.Sample,
					})
				}
			}

			reply := store.Apply(q.DB, cmd, cmdDoc)
			_ = writeOpReply(conn, hdr.RequestID, reply)

		default:
			logger.Write(Event{
				TS:      time.Now().UTC().Format(time.RFC3339Nano),
				Type:    "mongo_unknown_opcode",
				ConnID:  connID,
				SrcIP:   srcIP,
				SrcPort: srcPort,
				Listen:  listenAddr,
				OpCode:  hdr.OpCode,
			})
		}
	}
}
