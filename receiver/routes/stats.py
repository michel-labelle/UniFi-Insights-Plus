"""Dashboard statistics endpoint."""

import csv
import io
import ipaddress
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Query, HTTPException
from fastapi.responses import StreamingResponse
from psycopg2.extras import RealDictCursor

from db import get_config, get_wan_ips_from_config
from deps import get_conn, put_conn, try_get_extra_conn, enricher_db
from ip_identity import load_identity_config, annotate_record, annotate_ip
from query_helpers import (parse_time_range, build_log_query, validate_time_params,
                          VALID_TIME_RANGES, device_name_client_lateral,
                          device_name_device_lateral, device_name_coalesce,
                          sanitize_csv_cell)

logger = logging.getLogger('api.stats')

router = APIRouter()


def _apply_ip_filters(where, params, src_ip, dst_ip, interface_in, interface_out) -> tuple[str, list]:
    """Validate and append IP/interface exact-match filters to a WHERE clause."""
    if src_ip:
        try:
            ipaddress.ip_address(src_ip)
        except ValueError as err:
            raise HTTPException(status_code=400, detail="Invalid src_ip") from err
        where += " AND src_ip = %s::inet"
        params.append(src_ip)
    if dst_ip:
        try:
            ipaddress.ip_address(dst_ip)
        except ValueError as err:
            raise HTTPException(status_code=400, detail="Invalid dst_ip") from err
        where += " AND dst_ip = %s::inet"
        params.append(dst_ip)
    if interface_in:
        where += " AND interface_in = %s"
        params.append(interface_in)
    if interface_out:
        where += " AND interface_out = %s"
        params.append(interface_out)
    return where, params


def _build_exclude_ips():
    """Build the WAN IP exclusion list used by top-N queries."""
    wan_ips = get_wan_ips_from_config(enricher_db)
    exclude_ips = ['0.0.0.0']
    for ip in wan_ips:
        if ip not in exclude_ips:
            exclude_ips.append(ip)
    return exclude_ips


def _annotate_internal_ips(*ip_lists):
    """Annotate internal IP lists with gateway/WAN/VPN device names."""
    cfg = load_identity_config(enricher_db)
    for ip_list in ip_lists:
        for item in ip_list:
            name, vlan, _ = annotate_ip(cfg, item['ip'], item.get('device_name'))
            if name and not item.get('device_name'):
                item['device_name'] = name
            if vlan is not None:
                item['vlan'] = vlan


def _query_top_blocked_ips(cur, cutoff, exclude_ips):
    """Top blocked external IPs (public src_ip, exclude WAN)."""
    cur.execute(
        "SELECT host(src_ip) as ip, COUNT(*) as count, "
        "MAX(geo_country) as country, MAX(asn_name) as asn, "
        "MAX(threat_score) as threat_score "
        "FROM logs "
        "WHERE timestamp >= %s AND rule_action = 'block' AND src_ip IS NOT NULL "
        "AND host(src_ip) != ALL(%s) "
        "AND is_public_inet(src_ip) "
        "GROUP BY src_ip ORDER BY count DESC LIMIT 10",
        [cutoff, exclude_ips]
    )
    return [dict(r) for r in cur.fetchall()]


def _query_top_blocked_internal_ips(cur, cutoff):
    """Top blocked internal IPs with device name enrichment."""
    cur.execute(
        "WITH top_ips AS ("
        "  SELECT src_ip, host(src_ip) as ip, COUNT(*) as count "
        "  FROM logs "
        "  WHERE timestamp >= %s AND rule_action = 'block' AND src_ip IS NOT NULL "
        "  AND NOT is_public_inet(src_ip) "
        "  GROUP BY src_ip ORDER BY count DESC LIMIT 10"
        ") SELECT t.ip, t.count, "
        + device_name_coalesce('c', column_alias='device_name') + " "
        "FROM top_ips t "
        + device_name_client_lateral('t.src_ip', 'c', recency_expr='%s') + " "
        "ORDER BY t.count DESC",
        [cutoff, cutoff]
    )
    return [dict(r) for r in cur.fetchall()]


def _query_top_threat_ips(cur, cutoff, exclude_ips):
    """Top threat IPs with categories from ip_threats and last_seen ISO format."""
    cur.execute(
        "SELECT host(l.src_ip) as ip, COUNT(*) as count, "
        "MAX(l.geo_country) as country, MAX(l.asn_name) as asn, "
        "MAX(l.geo_city) as city, MAX(l.rdns) as rdns, "
        "MAX(l.threat_score) as threat_score, "
        "COALESCE(MAX(l.threat_categories), MAX(t.threat_categories)) as threat_categories, "
        "MAX(l.timestamp) as last_seen "
        "FROM logs l "
        "LEFT JOIN ip_threats t ON l.src_ip = t.ip "
        "WHERE l.timestamp >= %s AND l.threat_score > 50 AND l.src_ip IS NOT NULL "
        "AND host(l.src_ip) != ALL(%s) "
        "GROUP BY l.src_ip ORDER BY max(l.threat_score) DESC, count DESC LIMIT 10",
        [cutoff, exclude_ips]
    )
    results = []
    for r in cur.fetchall():
        row = dict(r)
        if row.get('last_seen'):
            row['last_seen'] = row['last_seen'].isoformat()
        results.append(row)
    return results


def _query_top_allowed_destinations(cur, cutoff, exclude_ips):
    """Top allowed external destinations (public dst_ip, exclude WAN)."""
    cur.execute(
        "SELECT host(dst_ip) as ip, COUNT(*) as count, "
        "MAX(geo_country) as country, MAX(asn_name) as asn "
        "FROM logs "
        "WHERE timestamp >= %s AND rule_action = 'allow' AND dst_ip IS NOT NULL "
        "AND host(dst_ip) != ALL(%s) "
        "AND is_public_inet(dst_ip) "
        "GROUP BY dst_ip ORDER BY count DESC LIMIT 10",
        [cutoff, exclude_ips]
    )
    return [dict(r) for r in cur.fetchall()]


def _query_top_dns(cur, cutoff):
    """Top DNS queries."""
    cur.execute(
        "SELECT dns_query, COUNT(*) as count FROM logs "
        "WHERE timestamp >= %s AND log_type = 'dns' AND dns_query IS NOT NULL "
        "GROUP BY dns_query ORDER BY count DESC LIMIT 10",
        [cutoff]
    )
    return [dict(r) for r in cur.fetchall()]


def _query_top_active_internal_ips(cur, cutoff):
    """Top active internal IPs (most allowed traffic, exclude gateway IPs)."""
    gateway_ips = get_config(enricher_db, 'gateway_ips') or []
    gw_filter = "  AND host(src_ip) != ALL(%s) " if gateway_ips else ""
    params = [cutoff, gateway_ips, cutoff] if gateway_ips else [cutoff, cutoff]
    cur.execute(
        "WITH top_ips AS ("
        "  SELECT src_ip, host(src_ip) as ip, COUNT(*) as count "
        "  FROM logs "
        "  WHERE timestamp >= %s AND rule_action = 'allow' AND src_ip IS NOT NULL "
        "  AND NOT is_public_inet(src_ip) "
        + gw_filter +
        "  GROUP BY src_ip ORDER BY count DESC LIMIT 10"
        ") SELECT t.ip, t.count, "
        + device_name_coalesce('c', column_alias='device_name') + " "
        "FROM top_ips t "
        + device_name_client_lateral('t.src_ip', 'c', recency_expr='%s') + " "
        "ORDER BY t.count DESC",
        params
    )
    return [dict(r) for r in cur.fetchall()]


def _get_bucket(time_range):
    """Return the adaptive time bucket for a given time_range string."""
    bucket_map = {
        '1h': 'hour', '6h': 'hour', '24h': 'hour',
        '7d': 'day', '30d': 'day', '60d': 'day',
        '90d': 'week',
        '180d': 'month', '365d': 'month',
    }
    return bucket_map.get(time_range, 'day')


def _query_logs_over_time(cur, cutoff, bucket):
    """Logs over time with adaptive bucketing."""
    cur.execute(
        f"SELECT date_trunc('{bucket}', timestamp) as period, COUNT(*) as count "
        "FROM logs WHERE timestamp >= %s "
        "GROUP BY period ORDER BY period",
        [cutoff]
    )
    return [
        {'period': r['period'].isoformat(), 'count': r['count']}
        for r in cur.fetchall()
    ]


def _query_traffic_by_action(cur, cutoff, bucket):
    """Traffic by action over time (firewall logs only)."""
    cur.execute(
        f"SELECT date_trunc('{bucket}', timestamp) as period, "
        "rule_action, COUNT(*) as count "
        "FROM logs WHERE timestamp >= %s AND log_type = 'firewall' "
        "AND rule_action IS NOT NULL "
        "GROUP BY period, rule_action ORDER BY period",
        [cutoff]
    )
    action_map = {}
    for r in cur.fetchall():
        p = r['period'].isoformat()
        if p not in action_map:
            action_map[p] = {'period': p, 'allow': 0, 'block': 0, 'redirect': 0}
        action = r['rule_action']
        if action in ('allow', 'block', 'redirect'):
            action_map[p][action] = r['count']
    return sorted(action_map.values(), key=lambda x: x['period'])


def _run_queries(conn, tasks, max_parallel=4):
    """Run independent read-only queries, spread over extra pooled connections.

    ``tasks`` is a list of ``(key, fn)`` pairs where ``fn(cur)`` runs one query
    on a RealDictCursor and returns its result; list the slowest first.  The
    caller's ``conn`` always takes part.  Up to ``max_parallel - 1`` more
    connections are borrowed without waiting; when the pool is busy fewer are
    used, down to running every task on ``conn`` in order.  Returns a dict of
    results by key.  The first error is re-raised after all lanes stop.
    """
    extra = []
    for _ in range(min(max_parallel, len(tasks)) - 1):
        c = try_get_extra_conn()
        if c is None:
            break
        extra.append(c)

    results = {}
    pending = list(reversed(tasks))
    lock = threading.Lock()
    failed = threading.Event()

    def drain(c):
        with c.cursor(cursor_factory=RealDictCursor) as cur:
            while not failed.is_set():
                with lock:
                    if not pending:
                        return
                    key, fn = pending.pop()
                try:
                    results[key] = fn(cur)
                except Exception:
                    failed.set()
                    raise

    if not extra:
        drain(conn)
        return results

    errors = []
    try:
        with ThreadPoolExecutor(max_workers=len(extra)) as ex:
            futures = [ex.submit(drain, c) for c in extra]
            try:
                drain(conn)
            except Exception as e:
                errors.append(e)
            for f in futures:
                try:
                    f.result()
                except Exception as e:
                    errors.append(e)
    finally:
        for c in extra:
            try:
                c.commit() if not errors else c.rollback()
            except Exception:
                pass
            put_conn(c)
    if errors:
        raise errors[0]
    return results


def _cutoff_for(time_range):
    cutoff = parse_time_range(time_range)
    if not cutoff:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    return cutoff


# ── Overview tier ────────────────────────────────────────────────────────────

def _query_overview_counts(cur, cutoff):
    cur.execute("""
        SELECT
            COUNT(*) AS total,
            COUNT(*) FILTER (WHERE log_type = 'firewall' AND rule_action = 'allow') AS allowed,
            COUNT(*) FILTER (WHERE rule_action = 'block') AS blocked,
            COUNT(*) FILTER (WHERE threat_score > 50) AS threats
        FROM logs WHERE timestamp >= %s
    """, [cutoff])
    return dict(cur.fetchone())


def _query_by_direction(cur, cutoff):
    cur.execute("""
        SELECT direction, COUNT(*) AS count
        FROM logs
        WHERE timestamp >= %s AND direction IS NOT NULL
        GROUP BY direction ORDER BY count DESC
    """, [cutoff])
    return {r['direction']: r['count'] for r in cur.fetchall()}


def _query_by_type(cur, cutoff):
    cur.execute("""
        SELECT log_type, COUNT(*) AS count
        FROM logs
        WHERE timestamp >= %s
        GROUP BY log_type ORDER BY count DESC
    """, [cutoff])
    return {r['log_type']: r['count'] for r in cur.fetchall()}


def _overview_tasks(cutoff):
    return [
        ('counts', lambda cur: _query_overview_counts(cur, cutoff)),
        ('by_direction', lambda cur: _query_by_direction(cur, cutoff)),
        ('by_type', lambda cur: _query_by_type(cur, cutoff)),
    ]


def _overview_payload(r):
    counts = r['counts']
    return {
        'total': counts['total'],
        'allowed': counts['allowed'],
        'blocked': counts['blocked'],
        'threats': counts['threats'],
        'by_direction': r['by_direction'],
        'by_type': r['by_type'],
    }


# ── Tables tier ──────────────────────────────────────────────────────────────

def _split_top_by_action(rows, key):
    """Split rows of (key, rule_action, count) into top-10 blocked and allowed lists."""
    blocked, allowed = {}, {}
    for r in rows:
        entry = {key: r[key], 'count': r['count']}
        if r['rule_action'] == 'block':
            blocked[r[key]] = entry
        else:
            allowed[r[key]] = entry
    return (sorted(blocked.values(), key=lambda x: -x['count'])[:10],
            sorted(allowed.values(), key=lambda x: -x['count'])[:10])


def _query_countries_by_action(cur, cutoff):
    """Consolidated countries query (blocked + allowed outbound)."""
    cur.execute(
        "SELECT geo_country AS country, rule_action, COUNT(*) AS count FROM logs "
        "WHERE timestamp >= %s AND rule_action IN ('block', 'allow') "
        "AND geo_country IS NOT NULL "
        "AND (rule_action = 'block' OR direction = 'outbound') "
        "GROUP BY geo_country, rule_action ORDER BY count DESC",
        [cutoff]
    )
    return _split_top_by_action(cur.fetchall(), 'country')


def _query_services_by_action(cur, cutoff):
    """Consolidated services query (blocked + allowed)."""
    cur.execute(
        "SELECT service_name, rule_action, COUNT(*) AS count FROM logs "
        "WHERE timestamp >= %s AND rule_action IN ('block', 'allow') "
        "AND service_name IS NOT NULL "
        "GROUP BY service_name, rule_action ORDER BY count DESC",
        [cutoff]
    )
    return _split_top_by_action(cur.fetchall(), 'service_name')


def _tables_tasks(cutoff, exclude_ips):
    # Slowest first (measured on a 3M-row table) so lanes finish together.
    return [
        ('top_allowed_destinations', lambda cur: _query_top_allowed_destinations(cur, cutoff, exclude_ips)),
        ('top_threat_ips', lambda cur: _query_top_threat_ips(cur, cutoff, exclude_ips)),
        ('top_blocked_ips', lambda cur: _query_top_blocked_ips(cur, cutoff, exclude_ips)),
        ('top_active_internal_ips', lambda cur: _query_top_active_internal_ips(cur, cutoff)),
        ('top_dns', lambda cur: _query_top_dns(cur, cutoff)),
        ('countries', lambda cur: _query_countries_by_action(cur, cutoff)),
        ('services', lambda cur: _query_services_by_action(cur, cutoff)),
        ('top_blocked_internal_ips', lambda cur: _query_top_blocked_internal_ips(cur, cutoff)),
    ]


def _tables_payload(r):
    top_blocked_countries, top_allowed_countries = r['countries']
    top_blocked_services, top_allowed_services = r['services']
    _annotate_internal_ips(r['top_blocked_internal_ips'], r['top_active_internal_ips'])
    return {
        'top_blocked_countries': top_blocked_countries,
        'top_blocked_ips': r['top_blocked_ips'],
        'top_blocked_internal_ips': r['top_blocked_internal_ips'],
        'top_threat_ips': r['top_threat_ips'],
        'top_blocked_services': top_blocked_services,
        'top_allowed_destinations': r['top_allowed_destinations'],
        'top_allowed_countries': top_allowed_countries,
        'top_allowed_services': top_allowed_services,
        'top_active_internal_ips': r['top_active_internal_ips'],
        'top_dns': r['top_dns'],
    }


# ── Charts tier ──────────────────────────────────────────────────────────────

def _charts_tasks(cutoff, bucket):
    return [
        ('logs_over_time', lambda cur: _query_logs_over_time(cur, cutoff, bucket)),
        ('traffic_by_action', lambda cur: _query_traffic_by_action(cur, cutoff, bucket)),
    ]


def _charts_payload(r):
    return {
        'logs_over_time': r['logs_over_time'],
        'logs_per_hour': r['logs_over_time'],  # backward-compat alias
        'traffic_by_action': r['traffic_by_action'],
    }


def _run_stats_endpoint(label, build_tasks, build_payload):
    """Shared connection handling and error mapping for the stats endpoints."""
    conn = get_conn()
    try:
        results = _run_queries(conn, build_tasks())
        conn.commit()
        return build_payload(results)
    except Exception as e:
        conn.rollback()
        logger.exception("Error fetching %s", label)
        raise HTTPException(status_code=500, detail="Internal server error") from e
    finally:
        put_conn(conn)


@router.get("/api/stats")
def get_stats(
    time_range: str = Query("24h", description="1h,6h,24h,7d,30d,60d"),
):
    """Full dashboard payload: overview + charts + tables in one response.

    The web dashboard loads the three tiers from their own endpoints; this
    combined endpoint serves the MCP tools and API clients.  Its queries are
    the same as the tier endpoints and run in parallel lanes.
    """
    cutoff = _cutoff_for(time_range)
    bucket = _get_bucket(time_range)

    def tasks():
        exclude_ips = _build_exclude_ips()
        charts = _charts_tasks(cutoff, bucket)
        tables = _tables_tasks(cutoff, exclude_ips)
        # The two chart scans are the slowest; run them first.
        return charts + tables + _overview_tasks(cutoff)

    def payload(r):
        return {
            'time_range': time_range,
            **_overview_payload(r),
            **_tables_payload(r),
            **_charts_payload(r),
        }

    return _run_stats_endpoint("stats", tasks, payload)


@router.get("/api/stats/overview")
def get_stats_overview(
    time_range: str = Query("24h", description="1h,6h,24h,7d,30d,60d"),
):
    """Lightweight traffic overview: total, allowed, blocked, threats, direction breakdown.

    Designed for the browser extension popup and the dashboard's first paint.
    """
    cutoff = _cutoff_for(time_range)
    return _run_stats_endpoint(
        "stats overview",
        lambda: _overview_tasks(cutoff),
        lambda r: {'time_range': time_range, **_overview_payload(r)},
    )


@router.get("/api/stats/tables")
def get_stats_tables(
    time_range: str = Query("24h", description="1h,6h,24h,7d,30d,60d"),
):
    """Top-N table data: blocked/allowed countries, IPs, services, DNS, threats."""
    cutoff = _cutoff_for(time_range)
    return _run_stats_endpoint(
        "stats tables",
        lambda: _tables_tasks(cutoff, _build_exclude_ips()),
        _tables_payload,
    )


@router.get("/api/stats/charts")
def get_stats_charts(
    time_range: str = Query("24h", description="1h,6h,24h,7d,30d,60d"),
):
    """Time-series chart data: logs over time and traffic by action."""
    cutoff = _cutoff_for(time_range)
    bucket = _get_bucket(time_range)
    return _run_stats_endpoint(
        "stats charts",
        lambda: _charts_tasks(cutoff, bucket),
        _charts_payload,
    )


@router.get("/api/stats/ip-pairs")
def get_ip_pairs(
    time_range: Optional[str] = Query("24h"),
    time_from: Optional[str] = Query(None),
    time_to: Optional[str] = Query(None),
    log_type: Optional[str] = Query("firewall"),
    rule_action: Optional[str] = Query(None),
    direction: Optional[str] = Query(None),
    interface: Optional[str] = Query(None),
    service: Optional[str] = Query(None),
    src_ip: Optional[str] = Query(None),
    dst_ip: Optional[str] = Query(None),
    dst_port: Optional[str] = Query(None),
    protocol: Optional[str] = Query(None),
    interface_in: Optional[str] = Query(None),
    interface_out: Optional[str] = Query(None),
    limit: int = Query(25, ge=1, le=100),
):
    time_range, time_from, time_to = validate_time_params(time_range, time_from, time_to)

    # Pass dst_port and protocol through build_log_query (they use = matching)
    where, params = build_log_query(
        log_type=log_type, time_range=time_range, time_from=time_from, time_to=time_to,
        src_ip=None, dst_ip=None, ip=None, direction=direction,
        rule_action=rule_action, rule_name=None, country=None, threat_min=None,
        search=None, service=service, interface=interface,
        dst_port=dst_port, protocol=protocol,
    )

    # Exact-match filters for cross-filtering (NOT through build_log_query LIKE path)
    where, params = _apply_ip_filters(where, params, src_ip, dst_ip, interface_in, interface_out)

    sql = f"""
    WITH pair_counts AS (
        SELECT
            src_ip, dst_ip, dst_port, LOWER(protocol) AS protocol,
            MAX(service_name) AS service_name,
            COUNT(*) AS total_count,
            COUNT(*) FILTER (WHERE rule_action = 'allow') AS allow_count,
            COUNT(*) FILTER (WHERE rule_action = 'block') AS block_count,
            MAX(threat_score) AS max_threat_score,
            MAX(asn_name) AS asn_name,
            MAX(direction) AS direction
        FROM logs
        WHERE {where}
          AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
          AND dst_port IS NOT NULL AND protocol IS NOT NULL
        GROUP BY src_ip, dst_ip, dst_port, LOWER(protocol)
        ORDER BY total_count DESC
        LIMIT %s
    )
    SELECT
        host(p.src_ip) AS src_ip, host(p.dst_ip) AS dst_ip,
        p.dst_port, p.protocol, p.service_name,
        p.total_count, p.allow_count, p.block_count, p.max_threat_score, p.asn_name, p.direction,
        """ + device_name_coalesce('cs', 'ds', 'src_device_name') + """,
        """ + device_name_coalesce('cd', 'dd', 'dst_device_name') + """
    FROM pair_counts p
    """ + device_name_client_lateral('p.src_ip', 'cs') + """
    """ + device_name_device_lateral('p.src_ip', 'ds') + """
    """ + device_name_client_lateral('p.dst_ip', 'cd') + """
    """ + device_name_device_lateral('p.dst_ip', 'dd') + """
    ORDER BY p.total_count DESC
    """
    params.append(limit)

    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql, params)
            pairs = [dict(r) for r in cur.fetchall()]

        # Enrich with gateway + WAN + VPN device names
        cfg = load_identity_config(enricher_db)
        for pair in pairs:
            annotate_record(cfg, pair)

        conn.commit()
        return {"pairs": pairs}
    except Exception as e:
        conn.rollback()
        logger.exception("Error fetching IP pairs")
        raise HTTPException(status_code=500, detail="Internal server error") from e
    finally:
        put_conn(conn)


@router.get("/api/stats/ip-pairs/csv")
def get_ip_pairs_csv(
    time_range: Optional[str] = Query("24h"),
    time_from: Optional[str] = Query(None),
    time_to: Optional[str] = Query(None),
    log_type: Optional[str] = Query("firewall"),
    rule_action: Optional[str] = Query(None),
    direction: Optional[str] = Query(None),
    interface: Optional[str] = Query(None),
    service: Optional[str] = Query(None),
    src_ip: Optional[str] = Query(None),
    dst_ip: Optional[str] = Query(None),
    dst_port: Optional[str] = Query(None),
    protocol: Optional[str] = Query(None),
    interface_in: Optional[str] = Query(None),
    interface_out: Optional[str] = Query(None),
):
    """Stream all filtered IP pairs as CSV (hard cap 10,000 rows)."""
    time_range, time_from, time_to = validate_time_params(time_range, time_from, time_to)

    where, params = build_log_query(
        log_type=log_type, time_range=time_range, time_from=time_from, time_to=time_to,
        src_ip=None, dst_ip=None, ip=None, direction=direction,
        rule_action=rule_action, rule_name=None, country=None, threat_min=None,
        search=None, service=service, interface=interface,
        dst_port=dst_port, protocol=protocol,
    )

    where, params = _apply_ip_filters(where, params, src_ip, dst_ip, interface_in, interface_out)

    sql = f"""
    SELECT
        host(src_ip) AS source_ip, host(dst_ip) AS destination_ip,
        dst_port AS port, LOWER(protocol) AS protocol,
        MODE() WITHIN GROUP (ORDER BY service_name) AS service,
        COUNT(*) FILTER (WHERE rule_action = 'allow') AS allow_count,
        COUNT(*) FILTER (WHERE rule_action = 'block') AS block_count
    FROM logs
    WHERE {where}
      AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
      AND dst_port IS NOT NULL AND protocol IS NOT NULL
    GROUP BY src_ip, dst_ip, dst_port, LOWER(protocol)
    ORDER BY (COUNT(*)) DESC
    LIMIT 10000
    """

    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')

    def generate():
        conn = get_conn()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                cols = [desc[0] for desc in cur.description]
                buf = io.StringIO()
                writer = csv.writer(buf)
                # Header row
                writer.writerow(cols)
                yield buf.getvalue()
                # Data rows
                for row in cur:
                    buf.seek(0)
                    buf.truncate()
                    writer.writerow([sanitize_csv_cell(str(v)) if v is not None else '' for v in row])
                    yield buf.getvalue()
            conn.commit()
        except Exception:
            conn.rollback()
            logger.exception("Error streaming CSV export")
            raise
        finally:
            put_conn(conn)

    return StreamingResponse(
        generate(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=ip_pairs_{timestamp}.csv"},
    )
