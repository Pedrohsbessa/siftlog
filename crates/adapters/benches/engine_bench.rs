//! Benchmark reprodutível em `--release` dos 5 hot paths do `siftlog`
//! (`Tokenizer`, `DrainEngine`, `LogReducer` + `PolicySet`, `TraceSampler` e OTLP Protobuf decode).

use std::error::Error;
use std::hint::black_box;
use std::time::Instant;

use prost::Message as _;
use siftlog_adapters::otlp::proto::{
    AnyValue, AnyValueKind, ExportLogsServiceRequest, ExportTraceServiceRequest, KeyValue,
    LogRecord, Resource, ResourceLogs, ResourceSpans, ScopeLogs, ScopeSpans, Span, Status,
};
use siftlog_adapters::otlp::{decode_otlp_logs_protobuf, decode_otlp_traces_protobuf};
use siftlog_core::drain::{DrainConfig, DrainEngine};
use siftlog_core::model::{LogEvent, Severity};
use siftlog_core::policy::{LowSignalMode, PolicySet, ServicePolicy};
use siftlog_core::ports::{ManualClock, NoopNotifier};
use siftlog_core::reducer::{LogReducer, ReducerConfig};
use siftlog_core::tokenizer::tokenize;
use siftlog_core::trace::{BufferedSpan, SpanSummary, TraceSampler, TraceSamplerConfig};

struct BenchSummary {
    name: &'static str,
    iterations: usize,
    total_ns: u128,
    bytes_processed: u64,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    p999_ns: u64,
}

impl BenchSummary {
    fn print(&self) {
        let secs = (self.total_ns as f64) / 1_000_000_000.0;
        let ops_per_sec = if secs > 0.0 {
            (self.iterations as f64) / secs
        } else {
            0.0
        };
        let mb_per_sec = if secs > 0.0 && self.bytes_processed > 0 {
            format!(
                "{:6.1} MB/s",
                (self.bytes_processed as f64) / (1024.0 * 1024.0) / secs
            )
        } else {
            "        - ".to_owned()
        };
        println!(
            "  {:<30} {:>10.0} op/s  {}  |  p50={:>5}ns  p95={:>5}ns  p99={:>6}ns  p99.9={:>6}ns",
            self.name, ops_per_sec, mb_per_sec, self.p50_ns, self.p95_ns, self.p99_ns, self.p999_ns
        );
    }
}

fn measure<F>(
    name: &'static str,
    warmup: usize,
    iterations: usize,
    bytes_per_iter: u64,
    mut f: F,
) -> BenchSummary
where
    F: FnMut(usize),
{
    for i in 0..warmup {
        f(i);
    }

    let mut samples_ns = Vec::with_capacity(iterations);
    let wall_start = Instant::now();
    for i in 0..iterations {
        let t0 = Instant::now();
        f(i);
        let dt = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
        samples_ns.push(dt);
    }
    let total_ns = wall_start.elapsed().as_nanos();

    samples_ns.sort_unstable();
    BenchSummary {
        name,
        iterations,
        total_ns,
        bytes_processed: bytes_per_iter.saturating_mul(iterations as u64),
        p50_ns: percentile(&samples_ns, 0.50),
        p95_ns: percentile(&samples_ns, 0.95),
        p99_ns: percentile(&samples_ns, 0.99),
        p999_ns: percentile(&samples_ns, 0.999),
    }
}

fn percentile(sorted: &[u64], q: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() -> Result<(), Box<dyn Error>> {
    println!(
        "=================================================================================================="
    );
    println!(
        "  siftlog — Suíte de Benchmarks (--release | Throughput & Latência p50/p95/p99/p99.9)"
    );
    println!(
        "=================================================================================================="
    );

    let start_ns = 1_700_000_000_000_000_000_u64;
    bench_logs_pipeline()?;
    bench_traces_and_otlp(start_ns)?;

    println!(
        "=================================================================================================="
    );
    Ok(())
}

fn bench_logs_pipeline() -> Result<(), Box<dyn Error>> {
    let messages = [
        "Proxy captured POST /api/items/550e8400-e29b-41d4-a716-446655440000 status=201 latency=14ms client=10.24.0.18",
        "GET /api/health status=200 latency=1.4ms region=sa-east-1 req_id=a1b2c3d4e5f60708",
        "Script pm.test passed suite=checkout-e2e assertions=42 elapsed=318ms",
        "Upstream timeout tx=550e8400-e29b-41d4-a716-446655449999 status=504 retry=3",
    ];
    let avg_msg_bytes = (messages.iter().map(|m| m.len()).sum::<usize>() / messages.len()) as u64;

    measure(
        "1. tokenizer (zero-copy)",
        5_000,
        100_000,
        avg_msg_bytes,
        |i| {
            let tokens = tokenize(black_box(messages[i % messages.len()]));
            black_box(tokens.len());
        },
    )
    .print();

    let mut drain = DrainEngine::new(DrainConfig::default())?;
    measure(
        "2. drain_engine (cluster)",
        5_000,
        100_000,
        avg_msg_bytes,
        |i| {
            let m = drain.ingest_message(black_box(messages[i % messages.len()]));
            black_box(m.template_id);
        },
    )
    .print();

    let mut policies = PolicySet::default();
    policies.services.insert(
        "noisy-cron".to_owned(),
        ServicePolicy {
            low_signal_mode: Some(LowSignalMode::Drop),
            ..Default::default()
        },
    );
    let mut reducer = LogReducer::with_policies(
        ReducerConfig::default(),
        policies,
        ManualClock::new(1_765_230_000_000),
    )?;
    let mut notifier = NoopNotifier;
    let sample_events: Vec<LogEvent> = (0..8)
        .map(|i| LogEvent {
            timestamp_ms: Some(1_765_230_000_000),
            service: if i == 7 {
                "noisy-cron".to_owned()
            } else {
                "saker-runner".to_owned()
            },
            severity: if i == 6 {
                Severity::Error
            } else {
                Severity::Info
            },
            message: messages[i % messages.len()].to_owned(),
            raw_bytes: 420,
            attributes: Vec::new(),
        })
        .collect();

    measure("3. log_reducer (hot path)", 5_000, 100_000, 420, |i| {
        if i.is_multiple_of(5_000) {
            reducer.clock().advance_by(1_000);
        }
        let (decision, flushed) = reducer.process(
            black_box(&sample_events[i % sample_events.len()]),
            &mut notifier,
        );
        black_box((decision, flushed.len()));
    })
    .print();

    Ok(())
}

fn bench_traces_and_otlp(start_ns: u64) -> Result<(), Box<dyn Error>> {
    let mut sampler = TraceSampler::<ManualClock, ()>::new(
        TraceSamplerConfig {
            decision_wait_ms: 5_000,
            slow_threshold_ms: 500,
            healthy_sample_rate: 0.05,
            max_buffered_traces: 4_096,
            max_spans_per_trace: 64,
        },
        ManualClock::new(1_000),
    )?;
    measure("4. trace_sampler (tail)", 2_000, 50_000, 220, |i| {
        let mut trace_id = [0_u8; 16];
        trace_id[8..16].copy_from_slice(&((i / 2) as u64).to_be_bytes());
        let span = BufferedSpan {
            meta: SpanSummary {
                trace_id,
                span_id: (i as u64).to_be_bytes(),
                service: "otel-checkout".to_owned(),
                name: "POST /orders".to_owned(),
                start_time_ns: start_ns,
                end_time_ns: start_ns
                    + if i.is_multiple_of(25) {
                        750_000_000
                    } else {
                        25_000_000
                    },
                is_error: i.is_multiple_of(40),
                raw_bytes: 220,
            },
            payload: (),
        };
        let evicted = sampler.ingest(black_box(span));
        black_box(evicted.len());
    })
    .print();

    let (proto_logs_wire, proto_traces_wire) = build_otlp_bench_batches(100, start_ns);
    measure(
        "5a. otlp_logs_pb (100/batch)",
        200,
        5_000,
        proto_logs_wire.len() as u64,
        |_| {
            let decoded = decode_otlp_logs_protobuf(black_box(&proto_logs_wire));
            black_box(decoded.map_or(0, |v| v.len()));
        },
    )
    .print();
    measure(
        "5b. otlp_traces_pb (100/batch)",
        200,
        5_000,
        proto_traces_wire.len() as u64,
        |_| {
            let decoded = decode_otlp_traces_protobuf(black_box(&proto_traces_wire));
            black_box(decoded.map_or(0, |v| v.len()));
        },
    )
    .print();

    Ok(())
}

fn build_otlp_bench_batches(batch_size: usize, start_ns: u64) -> (Vec<u8>, Vec<u8>) {
    let kv = |k: &str, v: &str| KeyValue {
        key: k.to_owned(),
        value: Some(AnyValue {
            value: Some(AnyValueKind::StringValue(v.to_owned())),
        }),
    };
    let log_records: Vec<LogRecord> = (0..batch_size)
        .map(|i| LogRecord {
            time_unix_nano: start_ns + (i as u64) * 1_000_000,
            severity_number: 9,
            severity_text: String::new(),
            body: Some(AnyValue {
                value: Some(AnyValueKind::StringValue(format!(
                    "GET /api/items/{i} status=200 latency=12ms"
                ))),
            }),
            attributes: vec![kv("http.method", "GET")],
            trace_id: vec![0xaa; 16],
            span_id: vec![0xbb; 8],
            observed_time_unix_nano: 0,
        })
        .collect();
    let logs_wire = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "bench-svc")],
            }),
            scope_logs: vec![ScopeLogs { log_records }],
        }],
    }
    .encode_to_vec();

    let spans: Vec<Span> = (0..batch_size)
        .map(|i| Span {
            trace_id: vec![0x11; 16],
            span_id: (i as u64).to_be_bytes().to_vec(),
            parent_span_id: Vec::new(),
            name: "GET /catalog".to_owned(),
            kind: 2,
            start_time_unix_nano: start_ns,
            end_time_unix_nano: start_ns + 25_000_000,
            attributes: vec![kv("http.route", "/catalog")],
            status: Some(Status {
                message: String::new(),
                code: 1,
            }),
        })
        .collect();
    let traces_wire = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "bench-svc")],
            }),
            scope_spans: vec![ScopeSpans { spans }],
        }],
    }
    .encode_to_vec();

    (logs_wire, traces_wire)
}
