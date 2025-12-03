package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
)

type Event struct {
	TS        string `json:"ts"`
	Type      string `json:"type"`
	ConnID    string `json:"conn_id"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	Listen    string `json:"listen"`
	BytesRead int    `json:"bytes_read,omitempty"`
	OpCode    int32  `json:"opcode,omitempty"`
	Preview   string `json:"preview_hex,omitempty"`
	Error     string `json:"error,omitempty"`

	Command string `json:"command,omitempty"`
	DB      string `json:"db,omitempty"`

	Coll       string   `json:"coll,omitempty"`
	Indicators []string `json:"indicators,omitempty"`
	Sample     string   `json:"sample,omitempty"`
}

type JsonlLogger struct {
	mu sync.Mutex
	w  *bufio.Writer
	f  *os.File
}

func NewJsonlLogger(path string) (*JsonlLogger, error) {
	if path == "" {
		return nil, errors.New("LOG_PATH is empty")
	}
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &JsonlLogger{w: bufio.NewWriterSize(f, 64*1024), f: f}, nil
}

func (l *JsonlLogger) Write(e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()

	enc := json.NewEncoder(l.w)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(e); err != nil {
		fmt.Fprintf(os.Stderr, "log encode error: %v\n", err)
		return
	}
	if err := l.w.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "log flush error: %v\n", err)
	}
}

func (l *JsonlLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.w.Flush()
	return l.f.Close()
}
