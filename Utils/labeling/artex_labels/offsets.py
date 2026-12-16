"""`labels offsets`: estimate clock offsets between sources from records that
must describe the same moment.

    AGW -> Zeek on web01     a gateway request and the gateway-to-web01 connection
                             (AGW UpstreamSourcePort = Zeek orig port)
    Defender -> Zeek         a host's network event and the flow it opened (same 4-tuple)
    proxy -> Zeek (egress01) a proxied connection's open time and the flow

Prints the median and spread of (second - first) per pair and host. Nothing is
changed: if an offset matters, put it in config.CLOCK_OFFSETS and re-ingest.
"""
from . import store


def run():
    con = store.connect()
    pairs = {
        "AGW -> Zeek (web01)": """
            SELECT 'web01' AS host, epoch(z.ts) - epoch(a.ts) AS dt
            FROM (SELECT * FROM records WHERE source = 'AGWAccessLogs' AND host = 'web01') a
            JOIN (SELECT * FROM records WHERE source = 'zeek-conn' AND dst_ip = '10.10.1.20') z
              ON z.src_port = try_cast(a.token_id AS INTEGER) AND abs(epoch(z.ts) - epoch(a.ts)) < 60
            QUALIFY row_number() OVER (PARTITION BY a.record_key ORDER BY abs(epoch(z.ts) - epoch(a.ts))) = 1""",
        "Defender -> Zeek": """
            SELECT n.host, epoch(z.ts) - epoch(n.ts) AS dt
            FROM (SELECT * FROM records WHERE source = 'DeviceNetworkEvents' AND src_port IS NOT NULL) n
            JOIN (SELECT * FROM records WHERE source = 'zeek-conn') z
              ON z.src_ip = n.src_ip AND z.src_port = n.src_port AND z.dst_ip = n.dst_ip AND z.dst_port = n.dst_port
             AND abs(epoch(z.ts) - epoch(n.ts)) < 30
            QUALIFY row_number() OVER (PARTITION BY n.record_key ORDER BY abs(epoch(z.ts) - epoch(n.ts))) = 1""",
        "proxy (open) -> Zeek (egress01)": """
            SELECT 'egress01' AS host,
                   epoch(z.ts) - (epoch(x.ts) - coalesce(x.dur_ms, 0) / 1000.0) AS dt
            FROM (SELECT * FROM records WHERE source = 'logs-mizan_egress.proxy') x
            JOIN (SELECT * FROM records WHERE source = 'zeek-conn' AND host = 'egress01') z
              ON z.src_ip = x.src_ip AND z.src_port = x.src_port
             AND abs(epoch(z.ts) - (epoch(x.ts) - coalesce(x.dur_ms, 0) / 1000.0)) < 30
            QUALIFY row_number() OVER (PARTITION BY x.record_key ORDER BY
                     abs(epoch(z.ts) - (epoch(x.ts) - coalesce(x.dur_ms, 0) / 1000.0))) = 1""",
    }
    print(f"{'pair':<34} {'host':<9} {'pairs':>8} {'median s':>9} {'p10':>8} {'p90':>8}")
    for name, q in pairs.items():
        rows = con.execute(f"""
            SELECT host, count(*), median(dt), quantile_cont(dt, 0.1), quantile_cont(dt, 0.9)
            FROM ({q}) GROUP BY 1 ORDER BY 1""").fetchall()
        if not rows:
            print(f"{name:<34} (no pairs)")
        for h, n, med, p10, p90 in rows:
            print(f"{name:<34} {h or '?':<9} {n:>8,} {med:>9.3f} {p10:>8.3f} {p90:>8.3f}")
    print("\nA positive median means the second source's clock (or its event time) runs later.")
