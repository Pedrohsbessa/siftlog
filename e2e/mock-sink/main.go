package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type ChaosConfig struct {
	DelayMs          int `json:"delay_ms"`
	FailNextCount    int `json:"fail_next_count"`
	FailStatus       int `json:"fail_status"`
	AlwaysFailStatus int `json:"always_fail_status"`
}

type Store struct {
	mu             sync.Mutex
	intake         []map[string]any
	traces         []map[string]any
	webhooks       []map[string]any
	rehydrated     []map[string]any
	intakeReqs     int
	failedReqs     int
	gzippedReqs    int
	upstreamAuthOk int
	chaos          ChaosConfig
}

func (s *Store) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.intake = nil
	s.traces = nil
	s.webhooks = nil
	s.rehydrated = nil
	s.intakeReqs = 0
	s.failedReqs = 0
	s.gzippedReqs = 0
	s.upstreamAuthOk = 0
	s.chaos = ChaosConfig{}
}

func parseRecords(body []byte) []map[string]any {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	var out []map[string]any
	if trimmed[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(trimmed, &arr); err == nil {
			return arr
		}
		return nil
	}
	for _, line := range strings.Split(string(trimmed), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item map[string]any
		if err := json.Unmarshal([]byte(line), &item); err == nil {
			out = append(out, item)
		}
	}
	return out
}

func main() {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":9000"
	}
	store := &Store{}
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	mux.HandleFunc("/chaos", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var cfg ChaosConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		store.mu.Lock()
		store.chaos = cfg
		store.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(cfg)
	})

	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		store.reset()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"reset":true}`))
	})

	mux.HandleFunc("/intake", func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		isGzipped := strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip")
		body := rawBody
		if isGzipped {
			gz, err := gzip.NewReader(bytes.NewReader(rawBody))
			if err != nil {
				http.Error(w, "invalid gzip", http.StatusBadRequest)
				return
			}
			body, err = io.ReadAll(io.LimitReader(gz, 32*1024*1024))
			_ = gz.Close()
			if err != nil {
				http.Error(w, "gzip read error", http.StatusBadRequest)
				return
			}
		}

		expectedKey := os.Getenv("EXPECTED_UPSTREAM_API_KEY")
		authMatched := expectedKey != "" && r.Header.Get("DD-API-KEY") == expectedKey

		store.mu.Lock()
		delayMs := store.chaos.DelayMs
		failStatus := 0
		if store.chaos.AlwaysFailStatus > 0 {
			failStatus = store.chaos.AlwaysFailStatus
		} else if store.chaos.FailNextCount > 0 {
			store.chaos.FailNextCount--
			failStatus = store.chaos.FailStatus
			if failStatus == 0 {
				failStatus = http.StatusInternalServerError
			}
		}
		if failStatus > 0 {
			store.failedReqs++
		}
		store.mu.Unlock()

		if delayMs > 0 {
			time.Sleep(time.Duration(delayMs) * time.Millisecond)
		}
		if failStatus > 0 {
			http.Error(w, fmt.Sprintf("injected chaos %d", failStatus), failStatus)
			return
		}

		records := parseRecords(body)
		store.mu.Lock()
		store.intakeReqs++
		if isGzipped {
			store.gzippedReqs++
		}
		if authMatched {
			store.upstreamAuthOk++
		}
		store.intake = append(store.intake, records...)
		store.mu.Unlock()

		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"received":%d}`, len(records))
	})

	mux.HandleFunc("/webhook", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1024*1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var item map[string]any
		if err := json.Unmarshal(body, &item); err == nil {
			store.mu.Lock()
			store.webhooks = append(store.webhooks, item)
			store.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/rehydrate", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		records := parseRecords(body)
		store.mu.Lock()
		store.rehydrated = append(store.rehydrated, records...)
		store.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"rehydrated":%d}`, len(records))
	})

	mux.HandleFunc("/traces", func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		body := rawBody
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
			gz, err := gzip.NewReader(bytes.NewReader(rawBody))
			if err != nil {
				http.Error(w, "invalid gzip", http.StatusBadRequest)
				return
			}
			body, err = io.ReadAll(io.LimitReader(gz, 32*1024*1024))
			_ = gz.Close()
			if err != nil {
				http.Error(w, "gzip read error", http.StatusBadRequest)
				return
			}
		}
		spans := parseRecords(body)
		store.mu.Lock()
		store.traces = append(store.traces, spans...)
		store.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"spans":%d}`, len(spans))
	})

	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		store.mu.Lock()
		defer store.mu.Unlock()

		summaries := 0
		errors := 0
		warns := 0
		fatals := 0
		bloatedLeaks := 0
		var summaryTotalCount float64

		for _, rec := range store.intake {
			if isSum, ok := rec["siftlog_summary"].(bool); ok && isSum {
				summaries++
				if cnt, ok := rec["count"].(float64); ok {
					summaryTotalCount += cnt
				}
			}
			if lvl, ok := rec["level"].(string); ok {
				switch strings.ToUpper(lvl) {
				case "ERROR":
					errors++
				case "WARN":
					warns++
				case "FATAL":
					fatals++
				}
			}
			if _, has := rec["captured_headers"]; has {
				bloatedLeaks++
			}
			if _, has := rec["docker_labels"]; has {
				bloatedLeaks++
			}
		}

		traceErrorSpans := 0
		traceSlowSpans := 0
		uniqueTraces := map[string]struct{}{}
		for _, sp := range store.traces {
			if tid, ok := sp["trace_id"].(string); ok && tid != "" {
				uniqueTraces[tid] = struct{}{}
			}
			if isErr, ok := sp["is_error"].(bool); ok && isErr {
				traceErrorSpans++
			}
			if dur, ok := sp["duration_ms"].(float64); ok && dur >= 500 {
				traceSlowSpans++
			}
		}

		resp := map[string]any{
			"intake_requests":     store.intakeReqs,
			"failed_requests":     store.failedReqs,
			"gzipped_requests":    store.gzippedReqs,
			"upstream_auth_ok":    store.upstreamAuthOk,
			"intake_records":      len(store.intake),
			"summaries":           summaries,
			"summary_event_count": int64(summaryTotalCount),
			"error_records":       errors,
			"warn_records":        warns,
			"fatal_records":       fatals,
			"bloated_leaks":       bloatedLeaks,
			"webhook_alerts":      len(store.webhooks),
			"rehydrated_records":  len(store.rehydrated),
			"trace_spans":         len(store.traces),
			"trace_error_spans":   traceErrorSpans,
			"trace_slow_spans":    traceSlowSpans,
			"unique_trace_ids":    len(uniqueTraces),
			"last_webhooks":       tail(store.webhooks, 5),
			"sample_summaries":    sampleSummaries(store.intake, 5),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	log.Printf("mock-sink listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

func tail(items []map[string]any, n int) []map[string]any {
	if len(items) <= n {
		return items
	}
	return items[len(items)-n:]
}

func sampleSummaries(items []map[string]any, n int) []map[string]any {
	var out []map[string]any
	for _, rec := range items {
		if isSum, ok := rec["siftlog_summary"].(bool); ok && isSum {
			out = append(out, rec)
			if len(out) >= n {
				break
			}
		}
	}
	return out
}
