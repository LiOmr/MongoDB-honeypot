package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"go.mongodb.org/mongo-driver/bson"

	"go.mongodb.org/mongo-driver/bson/primitive"
)

type MsgHeader struct {
	Len        int32
	RequestID  int32
	ResponseTo int32
	OpCode     int32
}

func readMongoMessage(conn net.Conn) (MsgHeader, []byte, error) {
	var hdr MsgHeader

	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return hdr, nil, err
	}
	hdr.Len = int32(binary.LittleEndian.Uint32(lenBuf))

	if hdr.Len < 16 || hdr.Len > 48_000_000 {
		return hdr, nil, fmt.Errorf("invalid message length: %d", hdr.Len)
	}

	rest := make([]byte, hdr.Len-4)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return hdr, nil, err
	}

	full := append(lenBuf, rest...)

	hdr.RequestID = int32(binary.LittleEndian.Uint32(full[4:8]))
	hdr.ResponseTo = int32(binary.LittleEndian.Uint32(full[8:12]))
	hdr.OpCode = int32(binary.LittleEndian.Uint32(full[12:16]))

	return hdr, full[16:], nil
}

func parseOpMsg(body []byte) (bson.Raw, error) {
	if len(body) < 5 {
		return nil, fmt.Errorf("op_msg too short")
	}

	_ = binary.LittleEndian.Uint32(body[0:4])
	i := 4

	for i < len(body) {
		kind := body[i]
		i++

		switch kind {
		case 0:
			if i >= len(body) {
				return nil, fmt.Errorf("missing bson after kind=0")
			}
			if i+4 > len(body) {
				return nil, fmt.Errorf("bson length truncated")
			}
			docLen := int(binary.LittleEndian.Uint32(body[i : i+4]))
			if docLen <= 4 || i+docLen > len(body) {
				return nil, fmt.Errorf("invalid bson doc length: %d", docLen)
			}
			return bson.Raw(body[i : i+docLen]), nil

		case 1:
			if i+4 > len(body) {
				return nil, fmt.Errorf("sequence size truncated")
			}
			size := int(binary.LittleEndian.Uint32(body[i : i+4]))
			if size <= 4 || i-1+size > len(body) {
				return nil, fmt.Errorf("invalid sequence size: %d", size)
			}
			i = (i - 1) + size

		default:
			return nil, fmt.Errorf("unknown section kind: %d", kind)
		}
	}
	return nil, fmt.Errorf("no kind=0 command document found")
}

func extractCommand(raw bson.Raw) (cmd string, db string) {
	_ = raw.Lookup("$db").Unmarshal(&db)

	elems, _ := raw.Elements()
	for _, e := range elems {
		k := e.Key()
		if k == "$db" || k == "lsid" || k == "$clusterTime" {
			continue
		}
		return k, db
	}
	return "", db
}

var (
	topologyProcessID = primitive.NewObjectID()
	connectionIDSeq   int64
)

func buildHelloReply() bson.D {
	now := time.Now().UTC()
	connID := atomic.AddInt64(&connectionIDSeq, 1)

	return bson.D{
		{"isWritablePrimary", true},
		{"topologyVersion", bson.D{
			{"processId", topologyProcessID},
			{"counter", int64(0)},
		}},
		{"maxBsonObjectSize", int32(16777216)},
		{"maxMessageSizeBytes", int32(48000000)},
		{"maxWriteBatchSize", int32(100000)},
		{"localTime", now},
		{"logicalSessionTimeoutMinutes", int32(30)},
		{"connectionId", int32(connID)},
		{"minWireVersion", int32(0)},
		{"maxWireVersion", int32(21)},
		{"readOnly", false},
		{"ok", 1},
	}
}

func writeOpMsgReply(conn net.Conn, responseTo int32, doc bson.D) error {
	payload, err := bson.Marshal(doc)
	if err != nil {
		return err
	}

	var body bytes.Buffer
	_ = binary.Write(&body, binary.LittleEndian, int32(0))
	body.WriteByte(0)
	body.Write(payload)

	msgLen := int32(16 + body.Len())
	requestID := int32(time.Now().UnixNano() & 0x7fffffff)

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, msgLen)
	_ = binary.Write(&out, binary.LittleEndian, requestID)
	_ = binary.Write(&out, binary.LittleEndian, responseTo)
	_ = binary.Write(&out, binary.LittleEndian, int32(2013))
	_, _ = out.Write(body.Bytes())

	_, err = conn.Write(out.Bytes())
	return err
}

type OpQuery struct {
	FullCollection string
	DB             string
	Query          bson.Raw
}

func parseOpQuery(body []byte) (OpQuery, error) {
	var out OpQuery
	if len(body) < 4+1+4+4+5 {
		return out, fmt.Errorf("op_query too short")
	}

	i := 0
	_ = int32(binary.LittleEndian.Uint32(body[i : i+4]))
	i += 4

	z := bytes.IndexByte(body[i:], 0)
	if z < 0 {
		return out, fmt.Errorf("op_query fullCollectionName not terminated")
	}
	out.FullCollection = string(body[i : i+z])
	i += z + 1

	if i+8 > len(body) {
		return out, fmt.Errorf("op_query truncated after collection name")
	}
	_ = int32(binary.LittleEndian.Uint32(body[i : i+4]))
	i += 4
	_ = int32(binary.LittleEndian.Uint32(body[i : i+4]))
	i += 4

	if i+4 > len(body) {
		return out, fmt.Errorf("op_query missing bson length")
	}
	docLen := int(binary.LittleEndian.Uint32(body[i : i+4]))
	if docLen <= 4 || i+docLen > len(body) {
		return out, fmt.Errorf("op_query invalid bson doc length: %d", docLen)
	}
	out.Query = bson.Raw(body[i : i+docLen])

	if dot := strings.IndexByte(out.FullCollection, '.'); dot > 0 {
		out.DB = out.FullCollection[:dot]
	}
	return out, nil
}

func writeOpReply(conn net.Conn, responseTo int32, doc bson.D) error {
	payload, err := bson.Marshal(doc)
	if err != nil {
		return err
	}

	var body bytes.Buffer
	_ = binary.Write(&body, binary.LittleEndian, int32(0))
	_ = binary.Write(&body, binary.LittleEndian, int64(0))
	_ = binary.Write(&body, binary.LittleEndian, int32(0))
	_ = binary.Write(&body, binary.LittleEndian, int32(1))
	_, _ = body.Write(payload)

	msgLen := int32(16 + body.Len())
	requestID := int32(time.Now().UnixNano() & 0x7fffffff)

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, msgLen)
	_ = binary.Write(&out, binary.LittleEndian, requestID)
	_ = binary.Write(&out, binary.LittleEndian, responseTo)
	_ = binary.Write(&out, binary.LittleEndian, int32(1))
	_, _ = out.Write(body.Bytes())

	_, err = conn.Write(out.Bytes())
	return err
}
