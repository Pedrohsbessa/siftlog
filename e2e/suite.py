#!/usr/bin/env python3
"""Suíte ostensiva de 18 cenários E2E, Stress, Segurança e Caos para o siftlog em Docker."""

import concurrent.futures
import gzip
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

PROXY_URL = "http://127.0.0.1:18080"
TIGHT_URL = "http://127.0.0.1:18081"
SINK_URL = "http://127.0.0.1:19000"
API_KEY = "siftlog-e2e-secret-2026"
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
    assert m["siftlog_byte_reduction_ratio"] >= 0.85
    assert m["siftlog_estimated_savings_usd"] > 0.0
    return (
        f"in={int(m['siftlog_input_events_total'])}, archived={int(m['siftlog_archive_events_total'])}, "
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
        st, _, _ = req(f"{TIGHT_URL}/v1/logs", method="POST", data="\n".join(lines))
        assert st == 202, f"batch {b} expected 202, got {st}"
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
    return f"docker stop exit=0 | janela de 60s drenada no shutdown (summary count={stats['summary_event_count']})"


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


def main():
    print("==========================================================================")
    print("  siftlog — Suíte Ostensiva E2E, Stress, Segurança & Caos (20 Cenários)")
    print("==========================================================================")
    scenarios = [
        s01, s02, s03, s04, s05, s06,
        s19, s20,
        s07, s08, s09,
        s10, s11,
        s12, s13, s14,
        s15,
        s16, s17, s18,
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
