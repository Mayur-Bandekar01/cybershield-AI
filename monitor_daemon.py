import signal
import time

print("[INFO] Starting CyberShield AI daemon: loading ML libraries (a few seconds)...", flush=True)

from src.agents import CyberShieldOrchestrator
from src.config import (
    BLOCK_TTL_MINUTES,
    ENFORCE_REAL_FIREWALL,
    FLOW_WINDOW_SECONDS,
    NETWORK_INTERFACE,
)
from src.database import SecurityDB
from src.ml_engine import CyberShieldML
from src.notifier import AttackAlerter
from src.monitors import LivePacketMonitor, SystemLogMonitor

RUNNING = True


def _stop_handler(sig, frame):
    global RUNNING
    print("\n[INFO] Stopping CyberShield AI daemon...")
    RUNNING = False


def main():
    signal.signal(signal.SIGINT, _stop_handler)
    signal.signal(signal.SIGTERM, _stop_handler)

    db = SecurityDB()
    print("[INFO] Loading models and starting the packet sensor...", flush=True)
    ml = CyberShieldML()
    ml.load()
    orchestrator = CyberShieldOrchestrator(ml, db)

    net_monitor = LivePacketMonitor(iface=NETWORK_INTERFACE)
    log_monitor = SystemLogMonitor()
    alerter = AttackAlerter(db)
    sensor_mode = net_monitor.start()

    print("=" * 72)
    print("  CyberShield AI - LIVE MONITORING & AUTONOMOUS RESPONSE DAEMON")
    print(f"  Sensor Mode         : {sensor_mode}")
    print(f"  OS Firewall Enforce : {ENFORCE_REAL_FIREWALL} (Auto-Expire TTL: {BLOCK_TTL_MINUTES}m)")
    print(f"  Window Interval     : {FLOW_WINDOW_SECONDS}s")
    print("=" * 72, flush=True)

    flows_processed = 0

    def heartbeat():
        # Also beaten after every flow, so a slow window (Gemini, lookups) doesn't show as "offline" on the dashboard
        db.update_heartbeat(
            sensor_mode=sensor_mode,
            packets=net_monitor.packets_captured,
            flows=flows_processed,
            os_logs=log_monitor.checks_run,
        )

    heartbeat()
    try:
        while RUNNING:
            time.sleep(FLOW_WINDOW_SECONDS)

            # Auto-expire temporary OS firewall blocks to prevent permanent lockouts
            expired = orchestrator.response_engine.expire_stale_blocks()
            for ip in expired:
                print(f"[TTL-EXPIRED] Auto-removed OS firewall block rule for {ip}")

            live_flows = net_monitor.flush_flows()
            os_log_events = log_monitor.poll_security_events()

            for ev in live_flows + os_log_events:
                rec = orchestrator.process_flow(ev, auto_execute=ENFORCE_REAL_FIREWALL)
                flows_processed += 1
                heartbeat()
                alerter.maybe_alert(rec)
                if rec["severity"] in ("Medium", "High", "Critical"):
                    print(
                        f"[{rec['severity'].upper():8}] {rec['incident_id']} (Pass {rec['investigation_passes']}) | "
                        f"{rec['src_ip']} -> {rec['dst_ip']}:{rec['dst_port']} | "
                        f"{rec['predicted_category']} (Risk {rec['risk_score']}) | "
                        f"{rec['response_action']}"
                    )

            heartbeat()
    finally:
        net_monitor.stop()
        print("[INFO] Daemon stopped.")


if __name__ == "__main__":
    main()