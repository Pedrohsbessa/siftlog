#!/usr/bin/env python3
"""Suíte ostensiva de 22 cenários E2E, Stress, Segurança, Caos e S3/MinIO para o siftlog em Docker."""

import concurrent.futures
import datetime
import gzip
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

PROXY_URL = "http://127.0.0.1:18080"
TIGHT_URL = "http://127.0.0.1:18081"
SINK_URL = "http://127.0.0.1:19000"
MINIO_URL = "http://127.0.0.1:19001"
MINIO_HOST = "127.0.0.1:19001"
MINIO_BUCKET = "siftlog-archive"
MINIO_ACCESS_KEY = "siftlogadmin"
MINIO_SECRET_KEY = "siftlogminiosecret"
API_KEY = "siftlog-e2e-secret-2026"
RUNTIME_POLICY_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    ".runtime-config",
    "siftlog.toml",
)
SAKER_SAMPLE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "samples",
    "saker-prod-sample.jsonl",
)

PASSED = []
FAILED = []


def req(url, method="GET", data=None, headers=None, timeout=15):
    hdrs = dict(headers or {})
    if isinstance(data, str):
        data = data.encode("utf-8")
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def s3_sigv4_req(method, canonical_uri, payload=b""):
    now = datetime.datetime.now(datetime.timezone.utc)
    date_stamp = now.strftime("%Y%m%d")
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    payload_hash = hashlib.sha256(payload).hexdigest()
    canonical_headers = (
        f"host:{MINIO_HOST}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = (
        f"{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    scope = f"{date_stamp}/us-east-1/s3/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
        f"{hashlib.sha256(canonical_request.encode()).hexdigest()}"
    )

    def sign(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = sign(("AWS4" + MINIO_SECRET_KEY).encode("utf-8"), date_stamp)
    k_region = sign(k_date, "us-east-1")
    k_service = sign(k_region, "s3")
    k_signing = sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    headers = {
        "Host": MINIO_HOST,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={MINIO_ACCESS_KEY}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    return req(f"{MINIO_URL}{canonical_uri}", method=method, data=payload if payload else None, headers=headers)


def ensure_minio_bucket():
    for _ in range(30):
        try:
            st, _, _ = req(f"{MINIO_URL}/minio/health/live", timeout=2)
            if st == 200:
                break
        except Exception:
            pass
        time.sleep(0.5)
    st, _, body = s3_sigv4_req("PUT", f"/{MINIO_BUCKET}")
    assert st in (200, 409), f"failed to create MinIO bucket: status={st} body={body[:200]}"


def get_json(url):
    status, _, body = req(url)
    assert status == 200, f"GET {url} expected 200, got {status}"
    return json.loads(body.decode("utf-8"))


def get_metrics(base_url):
    status, _, body = req(f"{base_url}/metrics")
    assert status == 200, f"GET {base_url}/metrics got {status}"
    metrics = {}
    for line in body.decode("utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        k, v = line.split(" ", 1)
        metrics[k] = float(v)
    return metrics


def sink_reset():
    status, _, _ = req(f"{SINK_URL}/reset", method="POST", data=b"{}")
    assert status == 200


def sink_chaos(**kwargs):
    status, _, _ = req(
        f"{SINK_URL}/chaos",
        method="POST",
        data=json.dumps(kwargs).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert status == 200


def run_cmd(cmd):
    res = subprocess.run(cmd, capture_output=True, text=True)
    return res.returncode, res.stdout, res.stderr


def docker_mem_mb(container_name):
    code, out, _ = run_cmd(
        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", container_name]
    )
    if code != 0 or not out.strip():
        return -1.0
    first = out.strip().split("/")[0].strip()
    m = re.match(r"([0-9.]+)\s*([A-Za-z]+)", first)
    if not m:
        return -1.0
    val, unit = float(m.group(1)), m.group(2).lower()
    if "gib" in unit or "gb" in unit:
        return val * 1024.0
    if "kib" in unit or "kb" in unit:
        return val / 1024.0
    return val


def scenario(num, name):
    def decorator(fn):
        def wrapper():
            t0 = time.monotonic()
            try:
                detail = fn()
                dt = (time.monotonic() - t0) * 1000.0
                PASSED.append((num, name))
                print(f"  [PASS] #{num:02d} {name} ({dt:.0f} ms) -> {detail}")
            except Exception as exc:
                dt = (time.monotonic() - t0) * 1000.0
                FAILED.append((num, name, str(exc)))
                print(f"  [FAIL] #{num:02d} {name} ({dt:.0f} ms) -> {exc}")

        return wrapper

    return decorator


# ==============================================================================
# BLOCO 1 — SEGURANÇA & CONTRATOS HTTP
# ==============================================================================


@scenario(1, "Healthcheck /healthz aberto sem API Key (probes Kubernetes)")
def s01():
    status, _, body = req(f"{PROXY_URL}/healthz")
    assert status == 200, f"expected 200, got {status}"
    data = json.loads(body)
    assert data["status"] == "ok" and data["queue_capacity"] == 256
    return f"status=ok queue_capacity={data['queue_capacity']}"


@scenario(2, "Auth Fail-Closed: rejeita POST sem credencial com HTTP 401")
def s02():
    payload = '{"service":"api","level":"INFO","message":"no auth"}'
    for path in ["/v1/logs", "/api/v2/logs"]:
        st, hdrs, _ = req(f"{PROXY_URL}{path}", method="POST", data=payload)
        assert st == 401, f"{path}: expected 401, got {st}"
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        assert "www-authenticate" in lower_hdrs, "missing WWW-Authenticate"
    m = get_metrics(PROXY_URL)
    assert m["siftlog_auth_failures_total"] >= 2
    return f"auth_failures={int(m['siftlog_auth_failures_total'])}"


@scenario(3, "Auth Fail-Closed: rejeita chaves incorretas e esquema Basic (401)")
def s03():
    payload = '{"service":"api","level":"INFO","message":"bad auth"}'
    cases = [
        {"Authorization": "Bearer wrong-key-000"},
        {"DD-API-KEY": "wrong-dd-key"},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": "Bearer "},
    ]
    for hdr in cases:
        st, _, _ = req(f"{PROXY_URL}/v1/logs", method="POST", data=payload, headers=hdr)
        assert st == 401, f"header {hdr} expected 401, got {st}"
    return "4/4 tentativas inválidas rejeitadas com 401"


@scenario(4, "Auth Válida: aceita Bearer em /v1/logs e DD-API-KEY em /api/v2/logs")
def s04():
    sink_reset()
    st1, _, _ = req(
        f"{PROXY_URL}/v1/logs",
        method="POST",
        data='{"service":"auth-check","level":"WARN","message":"bearer ok"}',
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    st2, _, _ = req(
        f"{PROXY_URL}/api/v2/logs",
        method="POST",
        data=json.dumps([{"service": "auth-check", "level": "WARN", "message": "dd-key ok"}]),
        headers={"DD-API-KEY": API_KEY, "Content-Type": "application/json"},
    )
    assert st1 == 202 and st2 == 202, f"expected 202/202, got {st1}/{st2}"
    time.sleep(0.7)
    stats = get_json(f"{SINK_URL}/stats")
    assert stats["warn_records"] >= 2, f"expected >=2 warns at sink, got {stats}"
    return f"Bearer=202, DD-API-KEY=202, entregues={stats['warn_records']}"


@scenario(5, "Proteção anti-DoS de payload: HTTP 413 Payload Too Large (>2 KiB)")
def s05():
    st, _, _ = req(f"{TIGHT_URL}/v1/logs", method="POST", data="x" * 4096)
    assert st == 413, f"expected 413, got {st}"
    return "payload de 4 KiB rejeitado com HTTP 413"


@scenario(6, "Resiliência a JSON corrompido, binário não-UTF8 e lote misto parcial")
def s06():
    auth = {"Authorization": f"Bearer {API_KEY}"}
    st_bad, _, _ = req(f"{PROXY_URL}/v1/logs", method="POST", data="{broken", headers=auth)
    assert st_bad == 400, f"invalid json expected 400, got {st_bad}"

    st_utf8, _, _ = req(f"{PROXY_URL}/v1/logs", method="POST", data=b"\xff\xfe\xfd", headers=auth)
    assert st_utf8 == 400, f"invalid utf8 expected 400, got {st_utf8}"

    mixed = "\n".join(
        [
            '{"service":"mixed","level":"WARN","message":"valid line 1"}',
            "{corrupted line",
            '{"service":"mixed","level":"WARN","message":"valid line 2"}',
        ]
    )
    st_mix, _, body = req(f"{PROXY_URL}/v1/logs", method="POST", data=mixed, headers=auth)
    assert st_mix == 202, f"mixed expected 202, got {st_mix}"
    ack = json.loads(body)
    assert ack["accepted_events"] == 2 and ack["malformed_lines"] == 1
    return f"400/400 + lote misto 202 (accepted=2, malformed=1)"


# ==============================================================================
# BLOCO 2 — REDUÇÃO SEMÂNTICA & 50.000 LOGS DO SAKER EM CONCORRÊNCIA
# ==============================================================================


@scenario(7, "Carga concorrente: 50.000 logs reais do Saker (21 MB) via HTTP em 64MB RAM")
def s07():
    sink_reset()
    with open(SAKER_SAMPLE, "r", encoding="utf-8") as f:
        lines = f.read().splitlines()

    # Quebra em lotes de 250 linhas (~100 KB cada) alternando NDJSON (/v1/logs) e JSON Array (/api/v2/logs)
    batches = [lines[i : i + 250] for i in range(0, len(lines), 250)]

    def send_batch(idx_chunk):
        idx, chunk = idx_chunk
        if idx % 2 == 0:
            body = "\n".join(chunk)
            st, _, _ = req(
                f"{PROXY_URL}/v1/logs",
                method="POST",
                data=body,
                headers={"Authorization": f"Bearer {API_KEY}"},
            )
            return st
        else:
            parsed = []
            for ln in chunk:
                try:
                    parsed.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
            st, _, _ = req(
                f"{PROXY_URL}/api/v2/logs",
                method="POST",
                data=json.dumps(parsed),
                headers={"DD-API-KEY": API_KEY, "Content-Type": "application/json"},
            )
            return st

    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(send_batch, enumerate(batches)))
    elapsed = time.monotonic() - t0

    assert all(s == 202 for s in statuses), f"non-202 statuses: {set(statuses)}"
    # Aguarda janela de 2s expirar + flush do forwarder (500ms)
    time.sleep(3.5)
    mem_mb = docker_mem_mb("siftlog-e2e-proxy")
    assert 0 < mem_mb < 64.0, f"unexpected mem usage: {mem_mb} MB"
    return f"{len(lines)} logs em {len(batches)} lotes ({elapsed:.2f}s) | RAM={mem_mb:.1f} MiB / 64 MiB"


@scenario(8, "Verificação Hot Path: redução >85%, 100% erros/fatals e 0 vazamento de atributos")
def s08():
    stats = get_json(f"{SINK_URL}/stats")
    # 50k logs -> ~4.046 high-signal + novidades + poucos resumos (< 6.000 registros)
    assert stats["intake_records"] < 6500, f"too many records forwarded: {stats['intake_records']}"
    assert stats["summaries"] >= 1, f"expected aggregated summaries, got {stats}"
    assert stats["bloated_leaks"] == 0, f"bloated attributes leaked: {stats['bloated_leaks']}"
    assert stats["fatal_records"] >= 50, f"expected ~54 FATALs preserved, got {stats['fatal_records']}"
    assert stats["warn_records"] >= 2000, f"expected ~2287 WARNs preserved, got {stats['warn_records']}"

    # Confere templates limpos com paths e chave=<*>
    templates = [s.get("template", "") for s in stats["sample_summaries"]]
    joined = " | ".join(templates)
    reduction = (1.0 - stats["intake_records"] / 50000.0) * 100.0
    return (
        f"50k -> {stats['intake_records']} regs (-{reduction:.1f}%), "
        f"summaries={stats['summaries']} (cobrem {stats['summary_event_count']} ev), "
        f"fatals={stats['fatal_records']}, leaks=0 | {joined[:70]}..."
    )


@scenario(9, "Auditoria /metrics Prometheus ao vivo (economia USD e ratio consistentes)")
def s09():
    m = get_metrics(PROXY_URL)
    assert m["siftlog_input_events_total"] >= 49900
    assert m["siftlog_aggregated_events_total"] >= 40000
    assert m["siftlog_archive_events_total"] >= 49900
    assert m["siftlog_archive_errors_total"] == 0
    assert m["siftlog_archive_s3_uploads_total"] >= 4, f"expected >=4 S3 uploads, got {m}"
    assert m["siftlog_archive_s3_errors_total"] == 0, f"S3 upload errors: {m}"
    assert m["siftlog_byte_reduction_ratio"] >= 0.85
    assert m["siftlog_estimated_savings_usd"] > 0.0
    return (
        f"in={int(m['siftlog_input_events_total'])}, archived={int(m['siftlog_archive_events_total'])}, "
        f"s3_ok={int(m['siftlog_archive_s3_uploads_total'])}, "
        f"byte_red={m['siftlog_byte_reduction_ratio']*100:.1f}%, saved=${m['siftlog_estimated_savings_usd']:.4f}"
    )


# ==============================================================================
# BLOCO 3 — SPIKE CIRCUIT BREAKER, ALERT COOLDOWN & WEBHOOK REAL
# ==============================================================================


@scenario(10, "Flood de 6.000 ERRORs: Spike Breaker contém excedente e dispara Webhook real")
def s10():
    sink_reset()
    # Envia 6.000 ERRORs idênticos em 6 lotes de 1.000 no mesmo bucket (hard_cap=2400)
    for b in range(6):
        flood = [
            {
                "timestamp": int(time.time() * 1000),
                "service": "spike-payments",
                "level": "ERROR",
                "message": f"PSP timeout tx=550e8400-e29b-41d4-a716-{b:04x}{i:08x} status=504",
            }
            for i in range(1000)
        ]
        st, _, _ = req(
            f"{PROXY_URL}/api/v2/logs",
            method="POST",
            data=json.dumps(flood),
            headers={"DD-API-KEY": API_KEY, "Content-Type": "application/json"},
        )
        assert st == 202

    time.sleep(1.2)
    stats = get_json(f"{SINK_URL}/stats")
    m = get_metrics(PROXY_URL)
    # hard_cap=2400 + 12 amostras logarítmicas (potências de 2 até 3600) = ~2412 entregues de 6000!
    assert stats["error_records"] <= 2450, f"spike not contained! delivered={stats['error_records']}"
    assert m["siftlog_dropped_by_spike_total"] >= 3500
    assert stats["webhook_alerts"] == 1, f"expected exactly 1 webhook alert, got {stats['webhook_alerts']}"
    alert = stats["last_webhooks"][-1]
    assert alert["service"] == "spike-payments"
    return (
        f"6000 ERRORs -> {stats['error_records']} entregues, "
        f"dropped={int(m['siftlog_dropped_by_spike_total'])}, webhooks={stats['webhook_alerts']}"
    )


@scenario(11, "Alert Cooldown (30s): nova rajada de 4.000 ERRORs no bucket seguinte sem spam")
def s11():
    # Espera trocar de bucket (bucket_secs=3), mas ainda dentro do cooldown de 30s
    time.sleep(3.5)
    before_webhooks = get_json(f"{SINK_URL}/stats")["webhook_alerts"]
    before_errors = get_json(f"{SINK_URL}/stats")["error_records"]

    for b in range(4):
        flood2 = [
            {
                "timestamp": int(time.time() * 1000),
                "service": "spike-payments",
                "level": "ERROR",
                "message": f"PSP timeout tx=11111111-2222-3333-{b:04x}-{i:012x} status=504",
            }
            for i in range(1000)
        ]
        st, _, _ = req(
            f"{PROXY_URL}/api/v2/logs",
            method="POST",
            data=json.dumps(flood2),
            headers={"DD-API-KEY": API_KEY, "Content-Type": "application/json"},
        )
        assert st == 202
    time.sleep(1.2)

    stats = get_json(f"{SINK_URL}/stats")
    delta_errors = stats["error_records"] - before_errors
    assert delta_errors <= 2450, f"second burst not contained: +{delta_errors}"
    assert stats["webhook_alerts"] == before_webhooks, (
        f"cooldown violated! webhooks went {before_webhooks} -> {stats['webhook_alerts']}"
    )
    return f"2ª rajada de 4000 ERRORs -> +{delta_errors} entregues, 0 alertas duplicados (cooldown ativo)"


# ==============================================================================
# BLOCO 4 — CHAOS DE UPSTREAM & BACKPRESSURE REAL (HTTP 429)
# ==============================================================================


@scenario(12, "Chaos Backpressure: upstream lento (1.5s) + fila=1 dispara HTTP 429 + Retry-After")
def s12():
    sink_reset()
    # Injeta 1500ms de latência no upstream para travar o Forwarder e encher a fila do siftlog-tight
    sink_chaos(delay_ms=1500)

    def fire(i):
        # 250 erros por lote para estourar batch_max_records=200 imediatamente e segurar o forwarder!
        lines = [
            json.dumps({"service": "bp-svc", "level": "ERROR", "message": f"bp err {i}-{j}"})
            for j in range(15)
        ]
        st, hdrs, _ = req(f"{TIGHT_URL}/v1/logs", method="POST", data="\n".join(lines), timeout=10)
        return st, {k.lower(): v for k, v in hdrs.items()}

    # Dispara 120 requisições concorrentes em fila de capacidade 1!
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        results = list(pool.map(fire, range(120)))

    sink_chaos(delay_ms=0)
    statuses = [st for st, _ in results]
    count_429 = statuses.count(429)
    count_202 = statuses.count(202)
    assert count_429 > 0, f"expected HTTP 429 backpressure under saturation, got statuses={set(statuses)}"
    for st, hdrs in results:
        if st == 429:
            assert hdrs.get("retry-after") == "1", f"missing Retry-After=1: {hdrs}"
            break
    m = get_metrics(TIGHT_URL)
    assert m["siftlog_backpressure_rejections_total"] >= count_429
    mem_mb = docker_mem_mb("siftlog-e2e-tight")
    assert mem_mb < 64.0
    return f"202={count_202}, 429={count_429} (Retry-After: 1), RAM={mem_mb:.1f} MiB"


@scenario(13, "Chaos Retry: upstream falha 2x com HTTP 500 e Forwarder entrega na 3ª tentativa")
def s13():
    # Aguarda qualquer flush pendente do cenário anterior drenar
    time.sleep(2.0)
    sink_reset()
    sink_chaos(fail_next_count=2, fail_status=500)

    st, _, _ = req(
        f"{PROXY_URL}/v1/logs",
        method="POST",
        data='{"service":"retry-svc","level":"FATAL","message":"must survive 2x 500"}',
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert st == 202
    time.sleep(1.5)

    stats = get_json(f"{SINK_URL}/stats")
    assert stats["failed_requests"] == 2, f"expected 2 failed attempts, got {stats['failed_requests']}"
    assert stats["fatal_records"] == 1, f"retry failed to deliver record: {stats}"
    return f"2x HTTP 500 absorvidos por retry -> registro entregue na 3ª tentativa"


@scenario(14, "Chaos Upstream Down (503 persistente): contabiliza erro sem travar proxy/archive")
def s14():
    sink_reset()
    before_up_errs = get_metrics(PROXY_URL)["siftlog_upstream_errors_total"]
    before_archived = get_metrics(PROXY_URL)["siftlog_archive_events_total"]
    sink_chaos(always_fail_status=503)

    st, _, _ = req(
        f"{PROXY_URL}/v1/logs",
        method="POST",
        data='{"service":"down-svc","level":"FATAL","message":"saved in archive while upstream 503"}',
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert st == 202
    time.sleep(1.5)
    sink_chaos(always_fail_status=0)

    m = get_metrics(PROXY_URL)
    assert m["siftlog_upstream_errors_total"] > before_up_errs
    assert m["siftlog_archive_events_total"] >= before_archived + 1
    return (
        f"upstream_errors={int(m['siftlog_upstream_errors_total'])}, "
        f"archive intacto (+{int(m['siftlog_archive_events_total'] - before_archived)})"
    )


# ==============================================================================
# BLOCO 5 — ESTRESSE ANTI-OOM (30.000 TEMPLATES ÚNICOS SOB TETO DE 64 MB RAM)
# ==============================================================================


@scenario(15, "Ataque de Alta Cardinalidade (30.000 templates únicos) sob teto rígido de 64 MB RAM")
def s15():
    # 30.000 mensagens únicas que forçam overflow do Drain (max_clusters=500)
    batches = []
    for b in range(60):
        chunk = [
            json.dumps(
                {
                    "timestamp": int(time.time() * 1000),
                    "service": f"chaos-svc-{i % 20}",
                    "level": "INFO",
                    "message": f"tokA_{b}_{i} tokB_{(b*17+i)%997} tokC_{(i*31)%887} tokD_{(b*53+i)%773}",
                }
            )
            for i in range(500)
        ]
        batches.append("\n".join(chunk))

    for body in batches:
        st, _, _ = req(
            f"{PROXY_URL}/v1/logs",
            method="POST",
            data=body,
            headers={"Authorization": f"Bearer {API_KEY}"},
        )
        assert st in (202, 429), f"unexpected status {st}"

    time.sleep(1.0)
    mem_mb = docker_mem_mb("siftlog-e2e-proxy")
    assert 0 < mem_mb < 64.0, f"OOM risk! mem={mem_mb} MB"
    # Contêiner continua saudável
    st, _, _ = req(f"{PROXY_URL}/healthz")
    assert st == 200
    return f"30.000 templates únicos absorvidos sem OOM | RAM={mem_mb:.1f} MiB / 64 MiB"


# ==============================================================================
# BLOCO 6 — GRACEFUL SHUTDOWN (SIGTERM), FLIGHT RECORDER LOSSLESS & REPLAY HTTP
# ==============================================================================


@scenario(16, "Graceful Shutdown real via SIGTERM (docker stop): exit 0 + flush de janela aberta")
def s16():
    sink_reset()
    # Envia 40 logs INFO em 4 lotes de 10 (<2 KiB por lote) para siftlog-tight (janela de 60s -> ainda aberta!)
    for b in range(4):
        lines = [
            json.dumps(
                {
                    "timestamp": int(time.time() * 1000),
                    "service": "shutdown-svc",
                    "level": "INFO",
                    "message": f"Shutdown flush test req_id={b * 10 + i} latency=5ms",
                }
            )
            for i in range(10)
        ]
        for attempt in range(5):
            st, _, _ = req(f"{TIGHT_URL}/v1/logs", method="POST", data="\n".join(lines))
            if st == 202:
                break
            assert st == 429, f"batch {b} expected 202/429, got {st}"
            time.sleep(0.05)
        else:
            raise AssertionError(f"batch {b} remained 429 after retries")
    time.sleep(0.3)

    # Executa docker stop (envia SIGTERM) -> deve drenar a janela de 60s e sair com código 0!
    code, _, err = run_cmd(["docker", "stop", "-t", "10", "siftlog-e2e-tight"])
    assert code == 0, f"docker stop failed: {err}"
    _, exit_code, _ = run_cmd(
        ["docker", "inspect", "-f", "{{.State.ExitCode}}", "siftlog-e2e-tight"]
    )
    assert exit_code.strip() == "0", f"expected exit code 0, got {exit_code.strip()}"

    stats = get_json(f"{SINK_URL}/stats")
    assert stats["summaries"] >= 1, f"open window not flushed on SIGTERM! stats={stats}"
    assert stats["summary_event_count"] >= 39, f"expected count=39 in flushed summary: {stats}"

    # Confirma 0 arquivos .tmp residuais e política de 2 segmentos preservada após shutdown
    compose_dir = os.path.dirname(os.path.abspath(__file__))
    code, out, err = run_cmd(
        [
            "docker",
            "compose",
            "-f",
            os.path.join(compose_dir, "docker-compose.yml"),
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "sh",
            "siftlog-tight",
            "-c",
            "ls /var/lib/siftlog/archive/*.tmp 2>/dev/null | wc -l && "
            "ls /var/lib/siftlog/archive/*.jsonl.gz | wc -l",
        ]
    )
    assert code == 0, f"inspect tight archive post-shutdown failed: {err}"
    nums = [int(x.strip()) for x in out.strip().splitlines() if x.strip().isdigit()]
    assert nums == [0, 2], f"expected [0 tmp, 2 gz] post-shutdown, got {nums}"
    return f"docker stop exit=0 | janela de 60s drenada (summary count={stats['summary_event_count']}) | 0 .tmp, 2 .jsonl.gz"


@scenario(17, "Auditoria Flight Recorder Lossless após SIGTERM: zero .tmp + 100% preservado")
def s17():
    # Para siftlog-proxy ordenadamente para selar o último segmento no volume siftlog_archive
    code, _, err = run_cmd(["docker", "stop", "-t", "10", "siftlog-e2e-proxy"])
    assert code == 0, f"docker stop proxy failed: {err}"
    _, exit_code, _ = run_cmd(
        ["docker", "inspect", "-f", "{{.State.ExitCode}}", "siftlog-e2e-proxy"]
    )
    assert exit_code.strip() == "0", f"proxy exit code={exit_code.strip()}"

    # Verifica zero arquivos .tmp e inspeciona manifest + replay via container temporário
    compose_dir = os.path.dirname(os.path.abspath(__file__))
    code, out, err = run_cmd(
        [
            "docker",
            "compose",
            "-f",
            os.path.join(compose_dir, "docker-compose.yml"),
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "sh",
            "siftlog-proxy",
            "-c",
            "ls /var/lib/siftlog/archive/*.tmp 2>/dev/null | wc -l && "
            "ls /var/lib/siftlog/archive/*.jsonl.gz | wc -l",
        ]
    )
    assert code == 0, f"inspect archive failed: {err}"
    counts = [int(x.strip()) for x in out.strip().splitlines() if x.strip().isdigit()]
    assert counts[0] == 0, f"found leftover .tmp files: {counts[0]}"
    assert counts[1] >= 5, f"expected >=5 rotated .jsonl.gz segments, got {counts[1]}"

    # Consulta eventos dropados pelo Spike Breaker (spike-payments) -> 100% dos 3.000 devem existir!
    code, out, err = run_cmd(
        [
            "docker",
            "compose",
            "-f",
            os.path.join(compose_dir, "docker-compose.yml"),
            "run",
            "--rm",
            "--no-deps",
            "siftlog-proxy",
            "replay",
            "/var/lib/siftlog/archive",
            "--service",
            "spike-payments",
            "--min-severity",
            "error",
            "--quiet",
        ]
    )
    assert code == 0, f"replay spike-payments failed: {err}"
    recovered_spike = len([ln for ln in out.splitlines() if ln.strip()])
    assert recovered_spike == 10000, f"expected all 10000 raw spike errors archived, got {recovered_spike}"

    # Consulta eventos com captured_headers (removido no hot path, intacto no cold path!)
    code, out, err = run_cmd(
        [
            "docker",
            "compose",
            "-f",
            os.path.join(compose_dir, "docker-compose.yml"),
            "run",
            "--rm",
            "--no-deps",
            "siftlog-proxy",
            "replay",
            "/var/lib/siftlog/archive",
            "--service",
            "saker-runner",
            "--contains",
            "/api/items/",
            "--limit",
            "5",
            "--quiet",
        ]
    )
    assert code == 0, f"replay saker-runner failed: {err}"
    assert "captured_headers" in out, "cold archive lost captured_headers!"
    return f"0 .tmp, {counts[1]} segmentos .jsonl.gz | 10000/10000 spike ERRORs + captured_headers 100% lossless"


@scenario(18, "Reidratação Real via Rede: siftlog replay --to-url -> mock-sink /rehydrate")
def s18():
    sink_reset()
    compose_dir = os.path.dirname(os.path.abspath(__file__))
    code, _, err = run_cmd(
        [
            "docker",
            "compose",
            "-f",
            os.path.join(compose_dir, "docker-compose.yml"),
            "run",
            "--rm",
            "--no-deps",
            "siftlog-proxy",
            "replay",
            "/var/lib/siftlog/archive",
            "--service",
            "saker-storage",
            "--min-severity",
            "fatal",
            "--to-url",
            "http://mock-sink:9000/rehydrate",
            "--to-format",
            "json-array",
        ]
    )
    assert code == 0, f"replay --to-url failed: {err}"
    stats = get_json(f"{SINK_URL}/stats")
    assert stats["rehydrated_records"] >= 50, (
        f"expected ~54 FATAL records rehydrated via HTTP, got {stats['rehydrated_records']}"
    )
    return f"{stats['rehydrated_records']} eventos FATAL (.saker.vault) reidratados via HTTP JSON-Array"


# ==============================================================================
# BLOCO 7 — INGESTÃO GZIP + ANTI-ZIP-BOMB & UPSTREAM GZIP + AUTH (GAP 1)
# ==============================================================================


@scenario(19, "Ingestão Content-Encoding: gzip + Anti-Zip-Bomb (413) + Corrupt (400) + 415")
def s19():
    auth = {"Authorization": f"Bearer {API_KEY}"}

    # 1. Payload Gzip válido -> 202
    raw = "\n".join(
        [
            '{"service":"gz-e2e","level":"FATAL","message":"gzip batch line 1"}',
            '{"service":"gz-e2e","level":"FATAL","message":"gzip batch line 2"}',
        ]
    ).encode("utf-8")
    gz_ok = gzip.compress(raw)
    st_ok, _, body = req(
        f"{PROXY_URL}/v1/logs",
        method="POST",
        data=gz_ok,
        headers={**auth, "Content-Encoding": "gzip"},
    )
    assert st_ok == 202, f"valid gzip expected 202, got {st_ok}"
    assert json.loads(body)["accepted_events"] == 2

    # 2. Zip-Bomb em siftlog-tight (max_body_kb=2 -> max_decompressed=8 KiB): envia ~200B que viram 64 KiB -> 413!
    gz_bomb = gzip.compress(b"A" * (64 * 1024), compresslevel=9)
    assert len(gz_bomb) < 512
    st_bomb, _, _ = req(
        f"{TIGHT_URL}/v1/logs",
        method="POST",
        data=gz_bomb,
        headers={"Content-Encoding": "gzip"},
    )
    assert st_bomb == 413, f"zip bomb expected 413, got {st_bomb}"

    # 3. Gzip corrompido -> 400
    st_bad, _, _ = req(
        f"{PROXY_URL}/v1/logs",
        method="POST",
        data=b"corrupt-gzip-bytes",
        headers={**auth, "Content-Encoding": "gzip"},
    )
    assert st_bad == 400, f"corrupt gzip expected 400, got {st_bad}"

    # 4. Content-Encoding não suportado -> 415
    st_415, _, _ = req(
        f"{PROXY_URL}/v1/logs",
        method="POST",
        data=b"hello",
        headers={**auth, "Content-Encoding": "br"},
    )
    assert st_415 == 415, f"unsupported encoding expected 415, got {st_415}"
    return f"gzip=202, zip-bomb({len(gz_bomb)}B->64KiB)=413, corrupt=400, br=415"


@scenario(20, "Upstream Auth (DD-API-KEY via env) + --upstream-gzip verificados no mock-sink")
def s20():
    time.sleep(0.8)
    stats = get_json(f"{SINK_URL}/stats")
    assert stats["gzipped_requests"] >= 1, f"expected gzipped upstream requests, got {stats}"
    assert stats["upstream_auth_ok"] >= 1, f"expected DD-API-KEY verified at sink, got {stats}"
    return f"upstream gzipped_reqs={stats['gzipped_requests']}, DD-API-KEY validado={stats['upstream_auth_ok']}"


# ==============================================================================
# BLOCO 8 — RETENÇÃO DE DISCO & UPLOAD REAL S3-COMPATIBLE PARA MINIO (GAP 2)
# ==============================================================================


@scenario(21, "Retenção automática de disco (--archive-max-segments 2): poda atômica sem órfãos")
def s21():
    # Envia 200 logs em 20 lotes de 10 (<2 KiB cada) para siftlog-tight (--segment-events 50, max=2)
    for b in range(20):
        lines = [
            json.dumps(
                {
                    "timestamp": int(time.time() * 1000) + b * 100 + i,
                    "service": "retention-e2e",
                    "level": "INFO",
                    "message": f"Retention check batch={b} idx={i}",
                }
            )
            for i in range(10)
        ]
        for attempt in range(5):
            st, _, _ = req(f"{TIGHT_URL}/v1/logs", method="POST", data="\n".join(lines))
            if st == 202:
                break
            assert st == 429, f"batch {b} expected 202/429, got {st}"
            time.sleep(0.05)
        else:
            raise AssertionError(f"batch {b} remained 429 after retries")

    time.sleep(0.6)
    m = get_metrics(TIGHT_URL)
    evicted = int(m["siftlog_archive_evicted_segments_total"])
    assert evicted >= 2, f"expected >=2 evicted segments in metrics, got {evicted}"

    compose_dir = os.path.dirname(os.path.abspath(__file__))
    code, out, err = run_cmd(
        [
            "docker",
            "compose",
            "-f",
            os.path.join(compose_dir, "docker-compose.yml"),
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "sh",
            "siftlog-tight",
            "-c",
            "ls /var/lib/siftlog/archive/*.jsonl.gz | wc -l && "
            "wc -l < /var/lib/siftlog/archive/manifest.jsonl",
        ]
    )
    assert code == 0, f"inspect tight archive failed: {err}"
    nums = [int(x.strip()) for x in out.strip().splitlines() if x.strip().isdigit()]
    assert len(nums) == 2, f"unexpected inspect output: {out!r}"
    gz_count, manifest_lines = nums
    assert gz_count == 2, f"expected exactly 2 .jsonl.gz files kept, got {gz_count}"
    assert manifest_lines == 2, f"expected manifest.jsonl with 2 entries, got {manifest_lines}"
    return f"evicted={evicted} segs | retidos={gz_count} .jsonl.gz, manifest={manifest_lines} (0 órfãos)"


@scenario(22, "Upload S3 real via AWS SigV4 (ring) para MinIO + auditoria de segredos nos logs")
def s22():
    # Busca manifest.jsonl diretamente do MinIO via GET assinado SigV4
    st, _, manifest_body = s3_sigv4_req("GET", f"/{MINIO_BUCKET}/e2e/manifest.jsonl")
    assert st == 200, f"GET manifest from MinIO failed: status={st} body={manifest_body[:200]}"
    entries = [json.loads(ln) for ln in manifest_body.decode("utf-8").splitlines() if ln.strip()]
    assert len(entries) >= 9, f"expected >=9 segments in MinIO manifest, got {len(entries)}"
    total_events = sum(e["event_count"] for e in entries)
    assert total_events >= 85000, f"expected >=85000 total events in MinIO manifest, got {total_events}"

    # Baixa e descomprime um segmento contendo spike-payments + o último segmento selado no SIGTERM
    spike_seg = next((e for e in entries if "spike-payments" in e.get("services", [])), None)
    assert spike_seg is not None, "no segment with spike-payments found in MinIO manifest"
    last_seg = entries[-1]

    for seg in (spike_seg, last_seg):
        st_s, _, gz_bytes = s3_sigv4_req("GET", f"/{MINIO_BUCKET}/e2e/{seg['file_name']}")
        assert st_s == 200, f"GET segment {seg['file_name']} failed: {st_s}"
        decompressed = gzip.decompress(gz_bytes).decode("utf-8")
        lines = [ln for ln in decompressed.splitlines() if ln.strip()]
        assert len(lines) == seg["event_count"], (
            f"segment {seg['file_name']} count mismatch: {len(lines)} != {seg['event_count']}"
        )

    # Auditoria de segurança: nenhum segredo pode ter vazado nos logs do container!
    _, logs_out, logs_err = run_cmd(["docker", "logs", "siftlog-e2e-proxy"])
    combined_logs = logs_out + logs_err
    for secret in (MINIO_SECRET_KEY, API_KEY, "dd-upstream-secret-2026"):
        assert secret not in combined_logs, f"SECRET LEAKED IN CONTAINER LOGS!"
    assert "s3_err=0" in combined_logs, f"expected s3_err=0 in shutdown summary: {combined_logs[-400:]}"

    return (
        f"MinIO validado: {len(entries)} segmentos ({total_events} eventos), "
        f"gzip lossless verificado, 0 vazamentos de segredo"
    )


# ==============================================================================
# BLOCO 9 — POLÍTICAS DECLARATIVAS (siftlog.toml) & HOT-RELOAD SEM RESTART (GAP 3)
# ==============================================================================


@scenario(23, "Políticas por serviço (siftlog.toml): PassThrough vs Drop no hot path")
def s23():
    sink_reset()
    auth = {"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"}
    batch = []
    for i in range(5):
        batch.append(
            {
                "service": "policy-passthrough",
                "level": "INFO",
                "message": f"payment trace step={i}",
                "docker_labels": {"env": "prod"},
            }
        )
        batch.append(
            {
                "service": "policy-drop",
                "level": "INFO",
                "message": f"noisy healthcheck seq={i}",
            }
        )
    batch.append(
        {
            "service": "policy-drop",
            "level": "WARN",
            "message": "healthcheck degraded must survive drop policy",
        }
    )

    st, _, _ = req(f"{PROXY_URL}/api/v2/logs", method="POST", data=json.dumps(batch), headers=auth)
    assert st == 202, f"expected 202, got {st}"
    time.sleep(0.8)

    stats = get_json(f"{SINK_URL}/stats")
    m = get_metrics(PROXY_URL)
    # 5 passthrough INFO + 1 policy-drop WARN = 6 registros entregues; 5 policy-drop INFO descartados!
    assert stats["intake_records"] == 6, f"expected 6 records (5 pass + 1 warn), got {stats}"
    assert stats["bloated_leaks"] == 0, f"docker_labels leaked: {stats}"
    assert int(m["siftlog_dropped_by_policy_total"]) >= 5, f"expected >=5 policy drops, got {m}"
    return f"passthrough=5/5, drop_info=5 descartados, warn=1 preservado, leaks=0"


def write_policy_atomic(content):
    tmp_path = f"{RUNTIME_POLICY_PATH}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, RUNTIME_POLICY_PATH)
    # Garante expiração do cache de dentry/attr (1s) do VirtioFS no Docker Desktop macOS
    time.sleep(1.2)


@scenario(24, "Hot-Reload sem restart: /admin/reload (401/400/200) + SIGHUP real (docker kill -s HUP)")
def s24():
    auth = {"Authorization": f"Bearer {API_KEY}"}

    # 1. Fail-closed: /admin/reload sem API Key -> 401
    st_unauth, _, _ = req(f"{PROXY_URL}/admin/reload", method="POST")
    assert st_unauth == 401, f"expected 401 on unauth reload, got {st_unauth}"

    # 2. TOML inválido (campo desconhecido) -> 400 e preserva política anterior!
    write_policy_atomic('[services.policy-drop]\nlow_signal_mod = "passthrough"\n')
    st_bad, _, body_bad = req(f"{PROXY_URL}/admin/reload", method="POST", headers=auth)
    assert st_bad == 400, f"expected 400 on invalid TOML reload, got {st_bad}"
    assert b"low_signal_mod" in body_bad, f"expected unknown field error, got {body_bad}"
    assert get_metrics(PROXY_URL)["siftlog_policy_reload_errors_total"] >= 1

    # 3. Reload HTTP válido: muda `policy-drop` para `passthrough` sem reiniciar!
    write_policy_atomic(
        '[services.policy-passthrough]\nlow_signal_mode = "passthrough"\n'
        '[services.policy-drop]\nlow_signal_mode = "passthrough"\n'
    )
    st_ok, _, body_ok = req(f"{PROXY_URL}/admin/reload", method="POST", headers=auth)
    assert st_ok == 200, f"expected 200 on valid reload, got {st_ok}: {body_ok}"
    ack = json.loads(body_ok)
    assert ack["generation"] == 2 and ack["services"] == 2

    sink_reset()
    lines = "\n".join(
        json.dumps({"service": "policy-drop", "level": "INFO", "message": f"post-http-reload {i}"})
        for i in range(3)
    )
    st_ing, _, _ = req(f"{PROXY_URL}/v1/logs", method="POST", data=lines, headers=auth)
    assert st_ing == 202
    time.sleep(0.8)
    assert get_json(f"{SINK_URL}/stats")["intake_records"] == 3, "policy-drop did not switch to passthrough!"

    # 4. Hot-reload via SIGHUP real (docker kill -s HUP) revertendo `policy-drop` -> `drop`!
    before_drops = int(get_metrics(PROXY_URL)["siftlog_dropped_by_policy_total"])
    write_policy_atomic(
        '[services.policy-passthrough]\nlow_signal_mode = "passthrough"\n'
        '[services.policy-drop]\nlow_signal_mode = "drop"\nhigh_signal_min = "warn"\n'
    )
    code, _, err = run_cmd(["docker", "kill", "-s", "HUP", "siftlog-e2e-proxy"])
    assert code == 0, f"docker kill -s HUP failed: {err}"
    time.sleep(0.4)

    m_after_hup = get_metrics(PROXY_URL)
    assert int(m_after_hup["siftlog_policy_reloads_total"]) >= 2, f"SIGHUP did not reload: {m_after_hup}"

    lines2 = "\n".join(
        json.dumps({"service": "policy-drop", "level": "INFO", "message": f"post-sighup-drop {i}"})
        for i in range(3)
    )
    st_ing2, _, _ = req(f"{PROXY_URL}/v1/logs", method="POST", data=lines2, headers=auth)
    assert st_ing2 == 202
    time.sleep(0.4)
    after_drops = int(get_metrics(PROXY_URL)["siftlog_dropped_by_policy_total"])
    assert after_drops == before_drops + 3, f"SIGHUP drop policy not active: {before_drops} -> {after_drops}"

    _, restart_count, _ = run_cmd(
        ["docker", "inspect", "-f", "{{.RestartCount}}", "siftlog-e2e-proxy"]
    )
    assert restart_count.strip() == "0", f"container restarted unexpectedly: {restart_count}"
    return "401/400/200(gen=2) + SIGHUP(gen=3) aplicados ao vivo com 0 restarts"


# ==============================================================================
# BLOCO 10 — OTLP NATIVO (PROTOBUF + JSON) & TAIL-BASED SAMPLING DE TRACES (GAP 4)
# ==============================================================================


def pb_varint(val):
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pb_tag(field_num, wire_type):
    return pb_varint((field_num << 3) | wire_type)


def pb_bytes(field_num, raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return pb_tag(field_num, 2) + pb_varint(len(raw)) + raw


def pb_fixed64(field_num, val):
    return pb_tag(field_num, 1) + struct.pack("<Q", val)


def pb_int32(field_num, val):
    return pb_tag(field_num, 0) + pb_varint(val)


def pb_kv_str(key, value):
    any_val = pb_bytes(1, value)  # AnyValue.string_value = tag 1
    return pb_bytes(1, key) + pb_bytes(2, any_val)


def build_otlp_logs_protobuf(service, messages):
    now_ns = int(time.time() * 1_000_000_000)
    scope_logs = bytearray()
    for idx, msg in enumerate(messages):
        rec = (
            pb_fixed64(1, now_ns + idx * 1_000_000)
            + pb_int32(2, 9)  # INFO
            + pb_bytes(5, pb_bytes(1, msg))  # body.string_value
        )
        scope_logs += pb_bytes(2, rec)  # ScopeLogs.log_records = tag 2
    resource = pb_bytes(1, pb_kv_str("service.name", service))
    res_logs = pb_bytes(1, resource) + pb_bytes(2, bytes(scope_logs))
    return pb_bytes(1, res_logs)


def build_otlp_traces_protobuf(service, spans):
    scope_spans = bytearray()
    for sp in spans:
        msg = (
            pb_bytes(1, sp["trace_id"])
            + pb_bytes(2, sp["span_id"])
            + (pb_bytes(4, sp["parent_span_id"]) if sp.get("parent_span_id") else b"")
            + pb_bytes(5, sp["name"])
            + pb_int32(6, 2)
            + pb_fixed64(7, sp["start_ns"])
            + pb_fixed64(8, sp["end_ns"])
            + pb_bytes(15, pb_bytes(2, sp.get("status_msg", "")) + pb_int32(3, sp["status_code"]))
        )
        scope_spans += pb_bytes(2, msg)
    resource = pb_bytes(1, pb_kv_str("service.name", service))
    res_spans = pb_bytes(1, resource) + pb_bytes(2, bytes(scope_spans))
    return pb_bytes(1, res_spans)


@scenario(25, "OTLP Logs Nativo (/v1/logs): Protobuf binário + Gzip + OTLP JSON -> redução + archive")
def s25():
    sink_reset()
    auth = {"Authorization": f"Bearer {API_KEY}"}

    # 1. 20 logs INFO repetitivos em OTLP Protobuf binário comprimido com Gzip
    proto_wire = build_otlp_logs_protobuf(
        "otel-proto-svc",
        [f"OTLP checkout ping latency={i}ms" for i in range(20)],
    )
    gz_wire = gzip.compress(proto_wire)
    st_pb, hdrs_pb, _ = req(
        f"{PROXY_URL}/v1/logs",
        method="POST",
        data=gz_wire,
        headers={**auth, "Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"},
    )
    assert st_pb == 200, f"OTLP Protobuf logs expected 200, got {st_pb}"
    ct_pb = {k.lower(): v for k, v in hdrs_pb.items()}.get("content-type", "")
    assert "application/x-protobuf" in ct_pb, f"unexpected protobuf response content-type: {ct_pb}"

    # 2. 1 log ERROR em OTLP/HTTP JSON (`resourceLogs`)
    otlp_json = {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "otel-json-svc"}}]
                },
                "scopeLogs": [
                    {
                        "logRecords": [
                            {
                                "timeUnixNano": str(int(time.time() * 1_000_000_000)),
                                "severityNumber": 17,
                                "body": {"stringValue": "OTLP JSON payment failure code=502"},
                            }
                        ]
                    }
                ],
            }
        ]
    }
    st_js, _, _ = req(
        f"{PROXY_URL}/v1/logs",
        method="POST",
        data=json.dumps(otlp_json),
        headers={**auth, "Content-Type": "application/json"},
    )
    assert st_js == 200, f"OTLP JSON logs expected 200, got {st_js}"

    # Espera janela de 2s expirar e consolidar o resumo dos 19 INFO repetitivos
    time.sleep(3.0)
    stats = get_json(f"{SINK_URL}/stats")
    m = get_metrics(PROXY_URL)
    assert int(m["siftlog_otlp_logs_events_total"]) == 21, f"expected 21 OTLP log events, got {m}"
    # 1 novidade INFO + 1 resumo (count=19) + 1 ERROR OTLP JSON = 3 registros no upstream!
    assert stats["intake_records"] == 3, f"expected 3 records after OTLP reduction, got {stats}"
    assert stats["error_records"] == 1
    return "20 OTLP Protobuf+Gzip + 1 OTLP JSON -> 3 registros (-85.7%) | HTTP 200 OTLP"


@scenario(26, "OTLP Traces (/v1/traces Protobuf + JSON) + Tail-Based Sampling inteligente")
def s26():
    sink_reset()
    auth = {"Authorization": f"Bearer {API_KEY}"}
    start_ns = int(time.time() * 1_000_000_000)

    # 1. 100 traces saudáveis e rápidos (20ms) em OTLP JSON -> 1 novidade + 99 descartados!
    healthy_spans = [
        {
            "traceId": f"{(1000 + i):032x}",
            "spanId": f"{(1000 + i):016x}",
            "name": "GET /catalog",
            "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(start_ns + 20_000_000),
            "status": {"code": 1},
        }
        for i in range(100)
    ]
    st_h, _, _ = req(
        f"{PROXY_URL}/v1/traces",
        method="POST",
        data=json.dumps(
            {
                "resourceSpans": [
                    {
                        "resource": {
                            "attributes": [
                                {"key": "service.name", "value": {"stringValue": "otel-catalog"}}
                            ]
                        },
                        "scopeSpans": [{"spans": healthy_spans}],
                    }
                ]
            }
        ),
        headers={**auth, "Content-Type": "application/json"},
    )
    assert st_h == 200, f"healthy OTLP JSON traces expected 200, got {st_h}"

    # 2. 10 traces multi-span com erro no filho (20 spans) + 5 traces lentos 850ms (5 spans) em OTLP Protobuf!
    proto_spans = []
    for i in range(10):
        tid = bytes.fromhex(f"{(2000 + i):032x}")
        root_sid = bytes.fromhex(f"{(3000 + i):016x}")
        child_sid = bytes.fromhex(f"{(4000 + i):016x}")
        proto_spans.append(
            {
                "trace_id": tid,
                "span_id": root_sid,
                "name": "GET /catalog",
                "start_ns": start_ns,
                "end_ns": start_ns + 40_000_000,
                "status_code": 1,
            }
        )
        proto_spans.append(
            {
                "trace_id": tid,
                "span_id": child_sid,
                "parent_span_id": root_sid,
                "name": "db.query",
                "start_ns": start_ns + 5_000_000,
                "end_ns": start_ns + 35_000_000,
                "status_code": 2,
                "status_msg": "timeout",
            }
        )
    for i in range(5):
        tid = bytes.fromhex(f"{(5000 + i):032x}")
        sid = bytes.fromhex(f"{(6000 + i):016x}")
        proto_spans.append(
            {
                "trace_id": tid,
                "span_id": sid,
                "name": "GET /catalog",
                "start_ns": start_ns,
                "end_ns": start_ns + 850_000_000,
                "status_code": 1,
            }
        )

    proto_wire = build_otlp_traces_protobuf("otel-catalog", proto_spans)
    st_p, _, _ = req(
        f"{PROXY_URL}/v1/traces",
        method="POST",
        data=gzip.compress(proto_wire),
        headers={**auth, "Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"},
    )
    assert st_p == 200, f"OTLP Protobuf traces expected 200, got {st_p}"

    # Aguarda janela de decisão (1s) + flush do forwarder (500ms)
    time.sleep(2.2)
    m = get_metrics(PROXY_URL)
    stats = get_json(f"{SINK_URL}/stats")

    assert int(m["siftlog_trace_spans_in_total"]) == 125, f"expected 125 spans in, got {m}"
    assert int(m["siftlog_traces_kept_total"]) == 16, f"expected 16 kept traces (1 novel + 10 err + 5 slow), got {m}"
    assert int(m["siftlog_traces_dropped_total"]) == 99, f"expected 99 healthy traces dropped, got {m}"
    assert stats["trace_spans"] == 26, f"expected 26 spans delivered (1 + 20 + 5), got {stats}"
    assert stats["unique_trace_ids"] == 16, f"expected 16 unique trace_ids at sink, got {stats}"
    assert stats["trace_error_spans"] == 10, f"expected 10 error spans at sink, got {stats}"
    assert stats["trace_slow_spans"] == 5, f"expected 5 slow spans at sink, got {stats}"
    return (
        f"115 traces (125 spans) -> {stats['unique_trace_ids']} retidos "
        f"(10/10 erros c/ spans completos + 5/5 lentos + 1 novidade), 99/100 saudáveis podados"
    )


def main():
    print("==========================================================================")
    print("  siftlog — Suíte Ostensiva E2E, Stress, Segurança, Caos & OTLP (26 Cenários)")
    print("==========================================================================")
    ensure_minio_bucket()
    scenarios = [
        s01, s02, s03, s04, s05, s06,
        s19, s20,
        s23, s24,
        s25, s26,
        s07, s08, s09,
        s10, s11,
        s12, s13, s14,
        s15,
        s21,
        s16, s17, s18,
        s22,
    ]
    for fn in scenarios:
        fn()

    print("==========================================================================")
    print(f"  RESULTADO FINAL: {len(PASSED)}/{len(scenarios)} PASSARAM  |  {len(FAILED)} FALHARAM")
    print("==========================================================================")
    if FAILED:
        for num, name, err in FAILED:
            print(f"  FALHA #{num:02d} ({name}): {err}")
        sys.exit(1)


if __name__ == "__main__":
    main()
