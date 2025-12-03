package main

import (
	"crypto/rand"
	"fmt"
	"strings"
	"sync"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

type Store struct {
	mu  sync.RWMutex
	dbs map[string]*DB
}

type DB struct {
	colls map[string]*Collection
}

type Collection struct {
	docs []bson.M
	uuid primitive.Binary
}

func NewStore() *Store {
	return &Store{dbs: make(map[string]*DB)}
}

func (s *Store) getDBLocked(name string) *DB {
	db, ok := s.dbs[name]
	if !ok {
		db = &DB{colls: make(map[string]*Collection)}
		s.dbs[name] = db
	}
	return db
}

func newUUIDBinary() primitive.Binary {
	var b [16]byte
	_, _ = rand.Read(b[:])

	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	return primitive.Binary{
		Subtype: 4,
		Data:    b[:],
	}
}

func (db *DB) getCollLocked(name string) *Collection {
	c, ok := db.colls[name]
	if !ok {
		u := newUUIDBinary()
		c = &Collection{docs: make([]bson.M, 0), uuid: u}
		db.colls[name] = c
	}
	return c
}

func cloneDoc(m bson.M) bson.M {
	b, _ := bson.Marshal(m)
	var out bson.M
	_ = bson.Unmarshal(b, &out)
	return out
}

func asM(v any) (bson.M, bool) {
	switch t := v.(type) {
	case nil:
		return nil, false

	case bson.M:
		return t, true

	case map[string]any:
		return bson.M(t), true

	case bson.D:
		m := bson.M{}
		for _, e := range t {
			m[e.Key] = e.Value
		}
		return m, true

	case []bson.E:
		m := bson.M{}
		for _, e := range t {
			m[e.Key] = e.Value
		}
		return m, true

	case bson.Raw:
		var m bson.M
		if err := bson.Unmarshal(t, &m); err == nil {
			return m, true
		}
		return nil, false

	default:
		b, err := bson.Marshal(t)
		if err != nil {
			return nil, false
		}
		var m bson.M
		if err := bson.Unmarshal(b, &m); err != nil {
			return nil, false
		}
		return m, true
	}
}

func asA(v any) (bson.A, bool) {
	switch t := v.(type) {
	case nil:
		return nil, false
	case bson.A:
		return t, true
	case []any:
		return bson.A(t), true
	default:
		b, err := bson.Marshal(t)
		if err != nil {
			return nil, false
		}
		var a bson.A
		if err := bson.Unmarshal(b, &a); err == nil {
			return a, true
		}
		return nil, false
	}
}

func toInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	default:
		return 0, false
	}
}

func matchFilter(doc bson.M, filter bson.M) bool {
	if filter == nil || len(filter) == 0 {
		return true
	}
	for k, want := range filter {
		if opMap, ok := asM(want); ok && strings.HasPrefix(k, "$") {
			_ = opMap
			return false
		}

		if opMap, ok := asM(want); ok && !strings.HasPrefix(k, "$") {
			got := doc[k]
			for op, rhs := range opMap {
				switch op {
				case "$eq":
					if got != rhs {
						return false
					}
				case "$ne":
					if got == rhs {
						return false
					}
				case "$gt", "$gte", "$lt", "$lte":
					gl, gok := toInt64(got)
					rl, rok := toInt64(rhs)
					if !gok || !rok {
						return false
					}
					switch op {
					case "$gt":
						if !(gl > rl) {
							return false
						}
					case "$gte":
						if !(gl >= rl) {
							return false
						}
					case "$lt":
						if !(gl < rl) {
							return false
						}
					case "$lte":
						if !(gl <= rl) {
							return false
						}
					}
				case "$in":
					arr, ok := asA(rhs)
					if !ok {
						return false
					}
					found := false
					for _, it := range arr {
						if it == got {
							found = true
							break
						}
					}
					if !found {
						return false
					}
				default:
					return false
				}
			}
			continue
		}

		if doc[k] != want {
			return false
		}
	}
	return true
}

func applyUpdate(doc bson.M, upd bson.M) (modified bool) {
	isOperator := false
	for k := range upd {
		if strings.HasPrefix(k, "$") {
			isOperator = true
		}
		break
	}

	if !isOperator {
		id := doc["_id"]
		for k := range doc {
			delete(doc, k)
		}
		for k, v := range upd {
			doc[k] = v
		}
		if _, ok := doc["_id"]; !ok {
			doc["_id"] = id
		}
		return true
	}

	if setAny, ok := upd["$set"]; ok {
		if setMap, ok := asM(setAny); ok {
			for k, v := range setMap {
				doc[k] = v
				modified = true
			}
		}
	}
	if unsetAny, ok := upd["$unset"]; ok {
		if unsetMap, ok := asM(unsetAny); ok {
			for k := range unsetMap {
				if _, exists := doc[k]; exists {
					delete(doc, k)
					modified = true
				}
			}
		}
	}
	if incAny, ok := upd["$inc"]; ok {
		if incMap, ok := asM(incAny); ok {
			for k, v := range incMap {
				inc, ok := toInt64(v)
				if !ok {
					continue
				}
				cur, _ := toInt64(doc[k])
				doc[k] = cur + inc
				modified = true
			}
		}
	}

	return modified
}

func (s *Store) Apply(dbName string, cmd string, cmdDoc bson.M) bson.D {
	c := strings.ToLower(cmd)

	switch c {
	case "hello", "ismaster":
		return buildHelloReply()
	case "ping":
		return bson.D{{"ok", 1}}
	case "listdatabases":
		return s.replyListDatabases()
	case "listcollections":
		return s.replyListCollections(dbName)
	case "insert":
		return s.applyInsert(dbName, cmdDoc)
	case "find":
		return s.applyFind(dbName, cmdDoc)
	case "update":
		return s.applyUpdate(dbName, cmdDoc)
	case "delete":
		return s.applyDelete(dbName, cmdDoc)
	case "dropdatabase":
		return s.applyDropDatabase(dbName)
	case "drop":
		return s.applyDropCollection(dbName, cmdDoc)

	default:
		return bson.D{{"ok", 1}}
	}
}

func (s *Store) applyDropDatabase(dbName string) bson.D {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch dbName {
	case "admin", "config", "local":
		return bson.D{
			{"ok", 0},
			{"errmsg", "Dropping the 'admin' database is prohibited."},
			{"code", int32(20)},
		}
	}

	if _, ok := s.dbs[dbName]; ok {
		delete(s.dbs, dbName)
		return bson.D{{"ok", 1}, {"dropped", dbName}}
	}

	return bson.D{{"ok", 1}, {"dropped", dbName}}
}

func (s *Store) applyDropCollection(dbName string, cmdDoc bson.M) bson.D {
	collName, _ := cmdDoc["drop"].(string)
	if strings.TrimSpace(collName) == "" {
		return bson.D{{"ok", 0}, {"errmsg", "bad drop command"}}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	db, ok := s.dbs[dbName]
	if !ok {
		return bson.D{{"ok", 0}, {"errmsg", "ns not found"}}
	}

	if _, ok := db.colls[collName]; !ok {
		return bson.D{{"ok", 0}, {"errmsg", "ns not found"}}
	}

	delete(db.colls, collName)
	return bson.D{{"ok", 1}, {"ns", dbName + "." + collName}}
}

func (s *Store) replyListDatabases() bson.D {
	s.mu.RLock()
	defer s.mu.RUnlock()

	base := []bson.D{
		{{"name", "admin"}, {"sizeOnDisk", int64(40960)}, {"empty", false}},
		{{"name", "config"}, {"sizeOnDisk", int64(110592)}, {"empty", false}},
		{{"name", "local"}, {"sizeOnDisk", int64(40960)}, {"empty", false}},
	}

	dbs := make(bson.A, 0, len(base)+len(s.dbs))
	for _, d := range base {
		dbs = append(dbs, d)
	}

	total := int64(40960 + 110592 + 40960)

	skip := map[string]bool{"admin": true, "config": true, "local": true}

	for name, db := range s.dbs {
		if skip[name] {
			continue
		}

		var size int64
		for _, c := range db.colls {
			size += int64(len(c.docs)) * 2048
		}
		if size == 0 {
			size = 49152
		}

		total += size
		dbs = append(dbs, bson.D{
			{"name", name},
			{"sizeOnDisk", size},
			{"empty", false},
		})
	}

	return bson.D{
		{"databases", dbs},
		{"totalSize", total},
		{"totalSizeMb", int64(0)},
		{"ok", 1},
	}
}

func (s *Store) replyListCollections(dbName string) bson.D {
	s.mu.RLock()
	defer s.mu.RUnlock()

	db, ok := s.dbs[dbName]
	firstBatch := bson.A{}

	if ok {
		for collName, coll := range db.colls {
			u := coll.uuid
			if u.Subtype == 0 && len(u.Data) == 0 {
				u = newUUIDBinary()

			}

			firstBatch = append(firstBatch, bson.D{
				{"name", collName},
				{"type", "collection"},
				{"options", bson.D{}},
				{"info", bson.D{
					{"readOnly", false},
					{"uuid", u},
				}},
				{"idIndex", bson.D{
					{"v", int32(2)},
					{"key", bson.D{{"_id", int32(1)}}},
					{"name", "_id_"},
				}},
			})
		}
	}

	ns := fmt.Sprintf("%s.$cmd.listCollections", dbName)
	return bson.D{
		{"cursor", bson.D{
			{"id", int64(0)},
			{"ns", ns},
			{"firstBatch", firstBatch},
		}},
		{"ok", 1},
	}
}

func (s *Store) applyInsert(dbName string, cmdDoc bson.M) bson.D {
	coll, _ := cmdDoc["insert"].(string)
	docsAny := cmdDoc["documents"]
	arr, ok := asA(docsAny)
	if coll == "" || !ok {
		return bson.D{{"ok", 0}, {"errmsg", "bad insert command"}}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	db := s.getDBLocked(dbName)
	c := db.getCollLocked(coll)

	var n int32
	for _, v := range arr {
		d, ok := asM(v)
		if !ok {
			continue
		}
		doc := cloneDoc(d)
		if _, exists := doc["_id"]; !exists {
			doc["_id"] = primitive.NewObjectID()
		}
		c.docs = append(c.docs, doc)
		n++
	}

	return bson.D{
		{"n", n},
		{"ok", 1},
	}
}

func toOrderedD(m bson.M) bson.D {
	out := bson.D{}

	if id, ok := m["_id"]; ok {
		out = append(out, bson.E{Key: "_id", Value: id})
	}

	for k, v := range m {
		if k == "_id" {
			continue
		}
		out = append(out, bson.E{Key: k, Value: v})
	}
	return out
}

func (s *Store) applyFind(dbName string, cmdDoc bson.M) bson.D {
	coll, _ := cmdDoc["find"].(string)

	filter := bson.M{}
	if fAny, ok := cmdDoc["filter"]; ok {
		if fm, ok := asM(fAny); ok {
			filter = fm
		}
	}

	var limit int64 = 0
	if lAny, ok := cmdDoc["limit"]; ok {
		if l, ok := toInt64(lAny); ok {
			limit = l
		}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	db, ok := s.dbs[dbName]
	if !ok {
		return bson.D{
			{"cursor", bson.D{
				{"id", int64(0)},
				{"ns", fmt.Sprintf("%s.%s", dbName, coll)},
				{"firstBatch", bson.A{}},
			}},
			{"ok", 1},
		}
	}
	c, ok := db.colls[coll]
	if !ok {
		return bson.D{
			{"cursor", bson.D{
				{"id", int64(0)},
				{"ns", fmt.Sprintf("%s.%s", dbName, coll)},
				{"firstBatch", bson.A{}},
			}},
			{"ok", 1},
		}
	}

	firstBatch := bson.A{}
	for _, d := range c.docs {
		if matchFilter(d, filter) {
			firstBatch = append(firstBatch, toOrderedD(cloneDoc(d)))
			if limit > 0 && int64(len(firstBatch)) >= limit {
				break
			}
		}
	}

	return bson.D{
		{"cursor", bson.D{
			{"id", int64(0)},
			{"ns", fmt.Sprintf("%s.%s", dbName, coll)},
			{"firstBatch", firstBatch},
		}},
		{"ok", 1},
	}
}

func (s *Store) applyUpdate(dbName string, cmdDoc bson.M) bson.D {
	coll, _ := cmdDoc["update"].(string)
	updatesAny := cmdDoc["updates"]
	arr, ok := asA(updatesAny)
	if coll == "" || !ok {
		return bson.D{{"ok", 0}, {"errmsg", "bad update command"}}
	}

	var matched, modified int32

	s.mu.Lock()
	defer s.mu.Unlock()

	db := s.getDBLocked(dbName)
	c := db.getCollLocked(coll)

	for _, v := range arr {
		u, ok := asM(v)
		if !ok {
			continue
		}
		qAny := u["q"]
		uAny := u["u"]
		q, _ := asM(qAny)
		upd, ok := asM(uAny)
		if !ok {
			continue
		}

		multi := false
		if mAny, ok := u["multi"]; ok {
			if mb, ok := mAny.(bool); ok {
				multi = mb
			}
		}

		for i := range c.docs {
			if matchFilter(c.docs[i], q) {
				matched++
				if applyUpdate(c.docs[i], upd) {
					modified++
				}
				if !multi {
					break
				}
			}
		}
	}

	return bson.D{
		{"n", matched},
		{"nModified", modified},
		{"ok", 1},
	}
}

func (s *Store) applyDelete(dbName string, cmdDoc bson.M) bson.D {
	coll, _ := cmdDoc["delete"].(string)
	deletesAny := cmdDoc["deletes"]
	arr, ok := asA(deletesAny)
	if coll == "" || !ok {
		return bson.D{{"ok", 0}, {"errmsg", "bad delete command"}}
	}

	var deleted int32

	s.mu.Lock()
	defer s.mu.Unlock()

	db := s.getDBLocked(dbName)
	c := db.getCollLocked(coll)

	for _, v := range arr {
		dm, ok := asM(v)
		if !ok {
			continue
		}
		qAny := dm["q"]
		q, _ := asM(qAny)

		limit := int64(0)
		if lAny, ok := dm["limit"]; ok {
			if l, ok := toInt64(lAny); ok {
				limit = l
			}
		}

		newDocs := make([]bson.M, 0, len(c.docs))
		var removedThis int64

		for _, doc := range c.docs {
			if matchFilter(doc, q) && (limit == 0 || removedThis < limit) {
				deleted++
				removedThis++
				continue
			}
			newDocs = append(newDocs, doc)
		}

		c.docs = newDocs
	}

	return bson.D{
		{"n", deleted},
		{"ok", 1},
	}
}
