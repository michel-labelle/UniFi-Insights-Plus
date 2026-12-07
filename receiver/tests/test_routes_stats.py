"""Tests for routes/stats.py — /api/stats/overview, /api/stats/charts, /api/stats/tables.

Critical: deps.py creates DB connections at import time.
We must mock the deps module BEFORE importing api.py.
"""

import sys
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def client(monkeypatch):
    """Create a FastAPI TestClient with mocked deps module."""
    for mod_name in list(sys.modules):
        if mod_name.startswith('routes'):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    mock_deps = MagicMock()
    mock_deps.get_conn = MagicMock()
    mock_deps.put_conn = MagicMock()
    # No spare pool connections by default: queries run in order on one
    # connection, so ordered mock results line up.  Parallel tests override.
    mock_deps.try_get_extra_conn = MagicMock(return_value=None)
    mock_deps.enricher_db = MagicMock()

    monkeypatch.setitem(sys.modules, 'deps', mock_deps)

    mock_db_module = MagicMock()
    mock_db_module.get_config = MagicMock(return_value=None)
    mock_db_module.get_wan_ips_from_config = MagicMock(return_value=[])
    monkeypatch.setitem(sys.modules, 'db', mock_db_module)

    mock_ip_identity = MagicMock()
    mock_ip_identity.load_identity_config = MagicMock(return_value={})
    mock_ip_identity.annotate_ip = MagicMock(return_value=(None, None, None))
    mock_ip_identity.annotate_record = MagicMock()
    monkeypatch.setitem(sys.modules, 'ip_identity', mock_ip_identity)

    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from routes.stats import router

    app = FastAPI()
    app.include_router(router)
    return TestClient(app), mock_deps, mock_db_module


def _mock_cursor_results(mock_deps, results_sequence):
    """Set up a mock connection/cursor that returns results_sequence in order.

    Each entry in results_sequence is either:
    - a dict (fetchone) → returned via fetchone()
    - a list of dicts (fetchall) → returned via fetchall()
    """
    mock_conn = MagicMock()
    mock_cursor = MagicMock()

    call_iter = iter(results_sequence)

    def fetchone_side_effect():
        try:
            val = next(call_iter)
        except StopIteration:
            raise AssertionError("_mock_cursor_results: iterator exhausted — not enough results provided")
        if not isinstance(val, dict):
            raise AssertionError(f"_mock_cursor_results: fetchone() expected dict, got {type(val).__name__}")
        return val

    def fetchall_side_effect():
        try:
            val = next(call_iter)
        except StopIteration:
            raise AssertionError("_mock_cursor_results: iterator exhausted — not enough results provided")
        if not isinstance(val, list):
            raise AssertionError(f"_mock_cursor_results: fetchall() expected list, got {type(val).__name__}")
        return val

    mock_cursor.fetchone = MagicMock(side_effect=fetchone_side_effect)
    mock_cursor.fetchall = MagicMock(side_effect=fetchall_side_effect)
    mock_cursor.execute = MagicMock()

    mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
    mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
    mock_deps.get_conn.return_value = mock_conn
    return mock_conn, mock_cursor


# ── SQL-keyed mocks (order-independent, safe for parallel lanes) ────────────

_TIME = datetime(2026, 3, 20, tzinfo=timezone.utc)

# (substring that identifies the query, result).  First match wins.
_SQL_RESULTS = [
    ('AS threats', {'total': 1000, 'allowed': 500, 'blocked': 300, 'threats': 10}),
    ('SELECT direction', [{'direction': 'inbound', 'count': 600}]),
    ('SELECT log_type', [{'log_type': 'firewall', 'count': 800}]),
    ('rule_action, COUNT(*) as count FROM logs WHERE timestamp >= %s AND log_type',
     [{'period': _TIME, 'rule_action': 'block', 'count': 7}]),
    ('date_trunc', [{'period': _TIME, 'count': 42}]),
    ('geo_country AS country, rule_action',
     [{'country': 'US', 'rule_action': 'block', 'count': 50},
      {'country': 'CN', 'rule_action': 'allow', 'count': 30}]),
    ('service_name, rule_action', [{'service_name': 'SSH', 'rule_action': 'block', 'count': 40}]),
    ('ip_threats', [{'ip': '5.6.7.8', 'count': 25, 'threat_score': 95, 'last_seen': _TIME}]),
    ('host(dst_ip)', [{'ip': '8.8.8.8', 'count': 200, 'country': 'US', 'asn': 'Google'}]),
    ("rule_action = 'block' AND src_ip IS NOT NULL   AND NOT is_public_inet",
     [{'ip': '192.168.1.10', 'count': 50, 'device_name': 'PC1'}]),
    ("rule_action = 'allow' AND src_ip IS NOT NULL   AND NOT is_public_inet",
     [{'ip': '192.168.1.20', 'count': 300, 'device_name': 'Server1'}]),
    ('host(src_ip) as ip', [{'ip': '1.2.3.4', 'count': 100, 'country': 'US', 'asn': 'AS1', 'threat_score': 90}]),
    ('dns_query', [{'dns_query': 'example.com', 'count': 150}]),
]


def _sql_keyed_conn(fail_on=None):
    """A mock connection whose cursor answers each query by its SQL text."""
    conn = MagicMock()
    cur = MagicMock()
    state = {}

    def execute(sql, params=None):
        flat = ' '.join(sql.split()) if '\n' in sql else sql
        if fail_on and fail_on in flat:
            raise Exception('DB error')
        for frag, result in _SQL_RESULTS:
            if frag in flat:
                state['result'] = result
                return
        raise AssertionError(f'unexpected SQL: {flat[:120]}')

    cur.execute = MagicMock(side_effect=execute)
    cur.fetchone = MagicMock(side_effect=lambda: state['result'])
    cur.fetchall = MagicMock(side_effect=lambda: list(state['result']))
    conn.cursor.return_value.__enter__ = MagicMock(return_value=cur)
    conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
    return conn, cur


def _use_lanes(mock_deps, n_extra, fail_on=None):
    """Main connection plus ``n_extra`` spare pool connections, all SQL-keyed."""
    main, main_cur = _sql_keyed_conn(fail_on)
    extras = [_sql_keyed_conn(fail_on) for _ in range(n_extra)]
    mock_deps.get_conn.return_value = main
    # routes.stats imported this function by name, so configure it in place.
    mock_deps.try_get_extra_conn.side_effect = [c for c, _ in extras] + [None] * 50
    return main, main_cur, extras


class TestStatsOverview:
    def test_overview_returns_expected_keys(self, client):
        test_client, mock_deps, _ = client

        # overview runs: 1) scalar counts (fetchone), 2) by_direction (fetchall), 3) by_type (fetchall)
        _mock_cursor_results(mock_deps, [
            {'total': 1000, 'allowed': 500, 'blocked': 300, 'threats': 10},  # fetchone
            [{'direction': 'inbound', 'count': 600}, {'direction': 'outbound', 'count': 400}],  # fetchall
            [{'log_type': 'firewall', 'count': 800}, {'log_type': 'dns', 'count': 200}],  # fetchall
        ])

        resp = test_client.get('/api/stats/overview?time_range=24h')
        assert resp.status_code == 200
        data = resp.json()
        assert data['total'] == 1000
        assert data['allowed'] == 500
        assert data['blocked'] == 300
        assert data['threats'] == 10
        assert data['by_direction'] == {'inbound': 600, 'outbound': 400}
        assert data['by_type'] == {'firewall': 800, 'dns': 200}
        assert data['time_range'] == '24h'

    def test_overview_default_time_range(self, client):
        test_client, mock_deps, _ = client
        _mock_cursor_results(mock_deps, [
            {'total': 0, 'allowed': 0, 'blocked': 0, 'threats': 0},
            [],
            [],
        ])

        resp = test_client.get('/api/stats/overview')
        assert resp.status_code == 200
        assert resp.json()['time_range'] == '24h'

    def test_overview_db_failure(self, client):
        test_client, mock_deps, _ = client

        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.execute.side_effect = Exception('DB error')
        mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
        mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
        mock_deps.get_conn.return_value = mock_conn

        resp = test_client.get('/api/stats/overview?time_range=24h')
        assert resp.status_code == 500
        assert 'detail' in resp.json()


class TestStatsCharts:
    def test_charts_returns_expected_keys(self, client):
        test_client, mock_deps, _ = client

        ts = datetime(2026, 3, 20, 12, 0, 0, tzinfo=timezone.utc)
        _mock_cursor_results(mock_deps, [
            # logs_over_time (fetchall)
            [{'period': ts, 'count': 100}],
            # traffic_by_action (fetchall)
            [{'period': ts, 'rule_action': 'allow', 'count': 80},
             {'period': ts, 'rule_action': 'block', 'count': 20}],
        ])

        resp = test_client.get('/api/stats/charts?time_range=24h')
        assert resp.status_code == 200
        data = resp.json()
        assert 'logs_over_time' in data
        assert 'logs_per_hour' in data  # backward-compat alias
        assert 'traffic_by_action' in data
        assert len(data['logs_over_time']) == 1
        assert data['logs_over_time'] == data['logs_per_hour']
        assert data['traffic_by_action'][0]['allow'] == 80
        assert data['traffic_by_action'][0]['block'] == 20

    def test_charts_db_failure(self, client):
        test_client, mock_deps, _ = client

        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.execute.side_effect = Exception('DB error')
        mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
        mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
        mock_deps.get_conn.return_value = mock_conn

        resp = test_client.get('/api/stats/charts?time_range=24h')
        assert resp.status_code == 500
        assert 'detail' in resp.json()


class TestStatsTables:
    def test_tables_returns_expected_keys(self, client):
        test_client, mock_deps, _ = client

        _use_lanes(mock_deps, 0)

        resp = test_client.get('/api/stats/tables?time_range=7d')
        assert resp.status_code == 200
        data = resp.json()

        expected_keys = [
            'top_blocked_countries', 'top_blocked_ips', 'top_blocked_internal_ips',
            'top_threat_ips', 'top_blocked_services', 'top_allowed_destinations',
            'top_allowed_countries', 'top_allowed_services', 'top_active_internal_ips',
            'top_dns',
        ]
        for key in expected_keys:
            assert key in data, f"Missing key: {key}"

        assert data['top_blocked_countries'] == [{'country': 'US', 'count': 50}]
        assert data['top_allowed_countries'] == [{'country': 'CN', 'count': 30}]
        assert data['top_blocked_ips'][0]['ip'] == '1.2.3.4'
        assert data['top_dns'][0]['dns_query'] == 'example.com'

    def test_tables_db_failure(self, client):
        test_client, mock_deps, _ = client

        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.execute.side_effect = Exception('DB error')
        mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
        mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
        mock_deps.get_conn.return_value = mock_conn

        resp = test_client.get('/api/stats/tables?time_range=24h')
        assert resp.status_code == 500
        body = resp.json()
        assert 'detail' in body


_ALL_KEYS = [
    'time_range', 'total', 'by_type', 'blocked', 'threats', 'allowed', 'by_direction',
    'top_blocked_countries', 'top_blocked_ips', 'top_blocked_internal_ips', 'top_threat_ips',
    'top_blocked_services', 'top_allowed_destinations', 'top_allowed_countries',
    'top_allowed_services', 'top_active_internal_ips', 'top_dns', 'logs_per_hour',
    'logs_over_time', 'traffic_by_action',
]


class TestStatsFull:
    @pytest.mark.parametrize('n_extra', [0, 1, 3])
    def test_full_payload_same_with_any_lane_count(self, client, n_extra):
        test_client, mock_deps, _ = client
        main, main_cur, extras = _use_lanes(mock_deps, n_extra)

        resp = test_client.get('/api/stats?time_range=7d')
        assert resp.status_code == 200
        data = resp.json()
        assert sorted(data) == sorted(_ALL_KEYS)
        assert data['total'] == 1000 and data['allowed'] == 500
        assert data['by_type'] == {'firewall': 800}
        assert data['top_blocked_countries'] == [{'country': 'US', 'count': 50}]
        assert data['top_allowed_countries'] == [{'country': 'CN', 'count': 30}]
        assert data['top_blocked_services'] == [{'service_name': 'SSH', 'count': 40}]
        assert data['top_blocked_internal_ips'][0]['device_name'] == 'PC1'
        assert data['top_active_internal_ips'][0]['device_name'] == 'Server1'
        assert data['traffic_by_action'][0]['block'] == 7
        assert data['logs_per_hour'] == data['logs_over_time']

        # 13 queries in total, spread over every lane
        total = main_cur.execute.call_count + sum(c.execute.call_count for _, c in extras)
        assert total == 13
        assert mock_deps.try_get_extra_conn.call_count >= n_extra
        for conn, _ in extras:
            conn.commit.assert_called_once()
            mock_deps.put_conn.assert_any_call(conn)
        mock_deps.put_conn.assert_any_call(main)

    def test_falls_back_to_one_connection_when_pool_busy(self, client):
        test_client, mock_deps, _ = client
        main, main_cur, _ = _use_lanes(mock_deps, 0)

        resp = test_client.get('/api/stats?time_range=24h')
        assert resp.status_code == 200
        assert main_cur.execute.call_count == 13
        mock_deps.put_conn.assert_called_once_with(main)

    def test_error_in_one_lane_returns_500_and_releases_connections(self, client):
        test_client, mock_deps, _ = client
        main, _, extras = _use_lanes(mock_deps, 3, fail_on='ip_threats')

        resp = test_client.get('/api/stats?time_range=24h')
        assert resp.status_code == 500
        main.rollback.assert_called()
        for conn, _ in extras:
            conn.rollback.assert_called_once()
            conn.commit.assert_not_called()
            mock_deps.put_conn.assert_any_call(conn)
        mock_deps.put_conn.assert_any_call(main)

    def test_tables_uses_spare_connections(self, client):
        test_client, mock_deps, _ = client
        _, main_cur, extras = _use_lanes(mock_deps, 3)

        resp = test_client.get('/api/stats/tables?time_range=24h')
        assert resp.status_code == 200
        assert resp.json()['top_threat_ips'][0]['last_seen'] == _TIME.isoformat()
        assert main_cur.execute.call_count + sum(c.execute.call_count for _, c in extras) == 8
