package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	listenAddr := getenv("LISTEN_ADDR", "0.0.0.0:27017")

	logPath := getenv("LOG_PATH", "/data/events.jsonl")

	logger, err := NewJsonlLogger(logPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "logger init: %v\n", err)
		os.Exit(1)
	}
	defer logger.Close()

	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("listening on %s, logging to %s\n", listenAddr, logPath)
	logger.Write(Event{
		TS:     time.Now().UTC().Format(time.RFC3339Nano),
		Type:   "startup",
		ConnID: "n/a",
		Listen: listenAddr,
	})
	store := NewStore()

	for {
		conn, err := ln.Accept()

		if err != nil {
			logger.Write(Event{
				TS:     time.Now().UTC().Format(time.RFC3339Nano),
				Type:   "accept_error",
				ConnID: "n/a",
				Listen: listenAddr,
				Error:  err.Error(),
			})
			continue
		}
		fmt.Printf("accepted from %s\n", conn.RemoteAddr().String())

		go handleConn(conn, listenAddr, logger, store)
	}
}
