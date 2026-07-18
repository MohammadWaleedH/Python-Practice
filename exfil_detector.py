#!/usr/bin/env python3
"""
exfil_detector.py
==================

A defensive monitoring tool that detects potential data exfiltration by
watching for UNUSUAL OUTBOUND TRAFFIC VOLUME.

It works on two levels at once:

1. SYSTEM-WIDE LEVEL (psutil)
   Every N seconds, it reads the total bytes sent by the machine's network
   interfaces (psutil.net_io_counters()), computes the outbound throughput
   (bytes/sec), and compares it against a rolling statistical baseline
   (mean + standard deviation) built from recent history. If the current
   throughput is a statistical outlier (z-score above a threshold) or
   crosses an absolute hard limit (e.g. 50 MB in one interval), it raises
   an alert. This catches "the whole machine is suddenly uploading a lot
   of data" style exfiltration.

2. PER-DESTINATION-IP LEVEL (scapy)
   Requires root/admin privileges because it sniffs raw packets. It tallies
   how many bytes are being sent to each destination IP address within a
   sliding time window. If one destination suddenly receives an outsized
   share of total traffic (e.g. a single unfamiliar IP absorbs 80% of your
   upload volume, or exceeds an absolute threshold), it raises an alert.
   This catches "someone/something is quietly streaming data to one
   specific external server" style exfiltration -- which the system-wide
   check alone would not localize.

Both detectors log to console and to a rotating log file, so this can run
as a background service.

-------------------------------------------------------------------------
WHY VOLUME-BASED DETECTION (AND ITS LIMITS)
-------------------------------------------------------------------------
This script does NOT decrypt or inspect packet contents (most traffic is
TLS-encrypted anyway, so content inspection usually isn't possible without
a TLS-terminating proxy). Instead it uses the one signal that is always
visible regardless of encryption: HOW MUCH data is going out, and WHERE.

This means:
  - It is good at catching large, unusual bulk transfers.
  - It will NOT catch low-and-slow exfiltration that stays within normal
    traffic patterns (e.g. a few KB every few hours blended into normal
    web browsing). That requires different techniques (DNS tunneling
    detection, protocol anomaly detection, DLP content inspection, etc.)
  - It is a detective control, not a preventive one -- it alerts, it does
    not block. Pair it with firewall egress rules for real prevention.

-------------------------------------------------------------------------
REQUIREMENTS
-------------------------------------------------------------------------
  pip install psutil scapy

  scapy sniffing requires elevated privileges:
    Linux/macOS: sudo python3 exfil_detector.py
    Windows: run terminal as Administrator, and have Npcap installed
             (https://npcap.com)

If you don't have/want root, run with --no-scapy to use only the
psutil-based system-wide detector (no special privileges needed).

-------------------------------------------------------------------------
USAGE EXAMPLES
-------------------------------------------------------------------------
  # Full monitoring (system-wide + per-IP), default settings
  sudo python3 exfil_detector.py

  # psutil only, check every 5 seconds, more sensitive z-score
  python3 exfil_detector.py --no-scapy --interval 5 --zscore 2.5

  # Custom absolute thresholds (in MB per interval)
  sudo python3 exfil_detector.py --hard-limit-mb 20 --ip-hard-limit-mb 10
"""

import argparse
import logging
import statistics
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

import psutil

# scapy is optional -- only imported if the user wants per-IP sniffing,
# since it requires root and an extra dependency.
try:
    from scapy.all import sniff, IP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


# =========================================================================
# LOGGING SETUP
# =========================================================================
def setup_logger(log_file: str) -> logging.Logger:
    logger = logging.getLogger("exfil_detector")
    logger.setLevel(logging.INFO)

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(fmt)
    logger.addHandler(console_handler)

    file_handler = logging.FileHandler(log_file)
    file_handler.setFormatter(fmt)
    logger.addHandler(file_handler)

    return logger


# =========================================================================
# DETECTOR 1: SYSTEM-WIDE OUTBOUND VOLUME (psutil)
# =========================================================================
class SystemWideDetector:
    """
    Tracks total bytes sent by the machine over time and flags samples
    that look statistically abnormal compared to recent history.

    How the baseline works:
      - We keep the last `window_size` throughput samples (bytes/sec) in
        a deque (a rolling window).
      - Each new sample's "z-score" = (sample - mean) / stdev of the
        window BEFORE this sample was added.
      - z-score tells us "how many standard deviations away from normal
        is this reading?" A z-score of 3, for example, means this sample
        is quite far outside the recently-typical range.
      - We only start flagging once we have enough history
        (`min_samples`) to compute a meaningful baseline -- otherwise
        early noise would trigger false alarms.
      - We ALSO check an absolute hard limit independent of the baseline,
        because a brand-new baseline could "normalize" an attacker who
        exfiltrates slowly and steadily from the very first sample.
    """

    def __init__(self, interval: float, window_size: int, zscore_threshold: float,
                 hard_limit_bytes: int, min_samples: int, logger: logging.Logger):
        self.interval = interval
        self.window_size = window_size
        self.zscore_threshold = zscore_threshold
        self.hard_limit_bytes = hard_limit_bytes
        self.min_samples = min_samples
        self.logger = logger

        self.history = deque(maxlen=window_size)
        self._last_bytes_sent = None
        self._stop_event = threading.Event()

    def _current_bytes_sent(self) -> int:
        # net_io_counters() returns cumulative totals since boot,
        # across all NICs combined (pernic=False).
        counters = psutil.net_io_counters(pernic=False)
        return counters.bytes_sent

    def _check_sample(self, throughput_bps: float):
        """Compare one throughput sample against the rolling baseline."""
        alert_reasons = []

        # --- Absolute hard-limit check (always active) ---
        bytes_this_interval = throughput_bps * self.interval
        if bytes_this_interval >= self.hard_limit_bytes:
            alert_reasons.append(
                f"absolute hard limit exceeded: "
                f"{bytes_this_interval / 1_048_576:.2f} MB in {self.interval:.0f}s "
                f"(limit {self.hard_limit_bytes / 1_048_576:.2f} MB)"
            )

        # --- Statistical baseline check (needs enough history) ---
        if len(self.history) >= self.min_samples:
            mean = statistics.mean(self.history)
            stdev = statistics.pstdev(self.history) or 1e-9  # avoid div-by-zero
            zscore = (throughput_bps - mean) / stdev

            if zscore >= self.zscore_threshold:
                alert_reasons.append(
                    f"statistical anomaly: z-score={zscore:.2f} "
                    f"(current={throughput_bps / 1024:.1f} KB/s, "
                    f"baseline mean={mean / 1024:.1f} KB/s, stdev={stdev / 1024:.1f} KB/s)"
                )

        if alert_reasons:
            self.logger.warning(
                "SYSTEM-WIDE ALERT: unusual outbound traffic volume detected -> "
                + "; ".join(alert_reasons)
            )

        # Add this sample to history AFTER checking, so the sample
        # doesn't skew the baseline it's being judged against.
        self.history.append(throughput_bps)

    def run(self):
        self.logger.info(
            f"[psutil] System-wide monitor started "
            f"(interval={self.interval}s, window={self.window_size} samples, "
            f"zscore_threshold={self.zscore_threshold}, "
            f"hard_limit={self.hard_limit_bytes / 1_048_576:.1f} MB/interval)"
        )
        self._last_bytes_sent = self._current_bytes_sent()

        while not self._stop_event.is_set():
            time.sleep(self.interval)
            current = self._current_bytes_sent()
            delta = current - self._last_bytes_sent
            self._last_bytes_sent = current

            # Handle counter resets (e.g. NIC reset, interface flap)
            if delta < 0:
                delta = 0

            throughput_bps = delta / self.interval  # bytes per second
            self._check_sample(throughput_bps)

    def stop(self):
        self._stop_event.set()


# =========================================================================
# DETECTOR 2: PER-DESTINATION-IP OUTBOUND VOLUME (scapy)
# =========================================================================
class PerIPDetector:
    """
    Sniffs outbound packets and tallies bytes sent to each destination IP
    within a sliding time window. Flags:
      (a) any single IP whose byte count crosses an absolute threshold, or
      (b) any single IP that accounts for an unusually large SHARE of all
          outbound traffic in the window (dominance check) -- useful when
          total volume looks "normal" but it's all going to one place.

    Requires root/admin privileges to open a raw socket for sniffing.
    """

    def __init__(self, window_seconds: int, ip_hard_limit_bytes: int,
                 dominance_ratio: float, min_total_bytes_for_dominance: int,
                 logger: logging.Logger, iface: str = None):
        self.window_seconds = window_seconds
        self.ip_hard_limit_bytes = ip_hard_limit_bytes
        self.dominance_ratio = dominance_ratio
        self.min_total_bytes_for_dominance = min_total_bytes_for_dominance
        self.logger = logger
        self.iface = iface

        # Each entry: list of (timestamp, byte_count) so we can expire old data
        self.ip_traffic = defaultdict(list)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._already_alerted = defaultdict(float)  # ip -> last alert time (avoid alert spam)

    def _packet_callback(self, pkt):
        if IP not in pkt:
            return
        dst_ip = pkt[IP].dst
        pkt_len = len(pkt)
        now = time.time()

        with self._lock:
            self.ip_traffic[dst_ip].append((now, pkt_len))

    def _prune_and_evaluate(self):
        """Drop data older than the window, then check thresholds."""
        now = time.time()
        cutoff = now - self.window_seconds

        with self._lock:
            total_bytes = 0
            per_ip_bytes = {}

            for ip, samples in list(self.ip_traffic.items()):
                # keep only samples within the window
                fresh = [(t, b) for (t, b) in samples if t >= cutoff]
                if fresh:
                    self.ip_traffic[ip] = fresh
                    byte_sum = sum(b for _, b in fresh)
                    per_ip_bytes[ip] = byte_sum
                    total_bytes += byte_sum
                else:
                    del self.ip_traffic[ip]

        for ip, byte_sum in per_ip_bytes.items():
            reasons = []

            if byte_sum >= self.ip_hard_limit_bytes:
                reasons.append(
                    f"{byte_sum / 1_048_576:.2f} MB sent to this single IP "
                    f"in the last {self.window_seconds}s "
                    f"(limit {self.ip_hard_limit_bytes / 1_048_576:.2f} MB)"
                )

            if (total_bytes >= self.min_total_bytes_for_dominance
                    and byte_sum / total_bytes >= self.dominance_ratio):
                reasons.append(
                    f"this IP accounts for {byte_sum / total_bytes * 100:.1f}% "
                    f"of all outbound traffic in the window "
                    f"(threshold {self.dominance_ratio * 100:.0f}%)"
                )

            if reasons:
                # avoid re-alerting on the same IP every single check interval
                if now - self._already_alerted[ip] > self.window_seconds:
                    self.logger.warning(
                        f"PER-IP ALERT: destination {ip} looks anomalous -> "
                        + "; ".join(reasons)
                    )
                    self._already_alerted[ip] = now

    def run(self):
        if not SCAPY_AVAILABLE:
            self.logger.error(
                "scapy is not installed or could not be imported. "
                "Install it with 'pip install scapy' or run with --no-scapy."
            )
            return

        self.logger.info(
            f"[scapy] Per-destination-IP monitor started "
            f"(window={self.window_seconds}s, "
            f"ip_hard_limit={self.ip_hard_limit_bytes / 1_048_576:.1f} MB, "
            f"dominance_ratio={self.dominance_ratio * 100:.0f}%)"
        )

        # Sniff in a background thread; evaluate on a separate timer thread.
        eval_thread = threading.Thread(target=self._eval_loop, daemon=True)
        eval_thread.start()

        try:
            sniff(
                filter="ip",           # only IPv4 packets, outbound + inbound
                prn=self._packet_callback,
                store=False,           # don't keep packets in memory
                stop_filter=lambda pkt: self._stop_event.is_set(),
                iface=self.iface,
            )
        except PermissionError:
            self.logger.error(
                "Permission denied opening raw socket. "
                "Run this script as root/Administrator to enable per-IP sniffing, "
                "or use --no-scapy to skip this detector."
            )

    def _eval_loop(self):
        while not self._stop_event.is_set():
            time.sleep(2)
            self._prune_and_evaluate()

    def stop(self):
        self._stop_event.set()


# =========================================================================
# MAIN
# =========================================================================
def parse_args():
    p = argparse.ArgumentParser(
        description="Detect data exfiltration via unusual outbound traffic volume."
    )
    p.add_argument("--interval", type=float, default=10.0,
                    help="Seconds between system-wide throughput samples (default: 10)")
    p.add_argument("--window", type=int, default=30,
                    help="Number of samples kept for the rolling baseline (default: 30)")
    p.add_argument("--min-samples", type=int, default=6,
                    help="Minimum samples before statistical alerts start (default: 6)")
    p.add_argument("--zscore", type=float, default=3.0,
                    help="Z-score threshold for system-wide anomaly alerts (default: 3.0)")
    p.add_argument("--hard-limit-mb", type=float, default=50.0,
                    help="Absolute MB-per-interval limit for system-wide alerts (default: 50)")

    p.add_argument("--no-scapy", action="store_true",
                    help="Disable per-destination-IP sniffing (no root required)")
    p.add_argument("--ip-window", type=int, default=60,
                    help="Sliding window in seconds for per-IP tracking (default: 60)")
    p.add_argument("--ip-hard-limit-mb", type=float, default=25.0,
                    help="Absolute MB limit per destination IP per window (default: 25)")
    p.add_argument("--dominance-ratio", type=float, default=0.7,
                    help="Flag an IP if it accounts for this fraction of total traffic (default: 0.7)")
    p.add_argument("--min-total-mb-for-dominance", type=float, default=5.0,
                    help="Minimum total MB in window before dominance check applies (default: 5)")
    p.add_argument("--iface", type=str, default=None,
                    help="Specific network interface for scapy to sniff (default: all)")

    p.add_argument("--log-file", type=str, default="exfil_detector.log",
                    help="Path to log file (default: exfil_detector.log)")
    return p.parse_args()


def main():
    args = parse_args()
    logger = setup_logger(args.log_file)

    logger.info("=" * 70)
    logger.info(f"Exfiltration detector starting at {datetime.now().isoformat()}")
    logger.info("=" * 70)

    sys_detector = SystemWideDetector(
        interval=args.interval,
        window_size=args.window,
        zscore_threshold=args.zscore,
        hard_limit_bytes=int(args.hard_limit_mb * 1_048_576),
        min_samples=args.min_samples,
        logger=logger,
    )

    threads = []
    sys_thread = threading.Thread(target=sys_detector.run, daemon=True)
    threads.append((sys_thread, sys_detector))
    sys_thread.start()

    ip_detector = None
    if not args.no_scapy:
        ip_detector = PerIPDetector(
            window_seconds=args.ip_window,
            ip_hard_limit_bytes=int(args.ip_hard_limit_mb * 1_048_576),
            dominance_ratio=args.dominance_ratio,
            min_total_bytes_for_dominance=int(args.min_total_mb_for_dominance * 1_048_576),
            logger=logger,
            iface=args.iface,
        )
        ip_thread = threading.Thread(target=ip_detector.run, daemon=True)
        threads.append((ip_thread, ip_detector))
        ip_thread.start()
    else:
        logger.info("Per-IP (scapy) monitoring disabled via --no-scapy")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Shutting down (Ctrl+C received)...")
        for thread, detector in threads:
            detector.stop()
        for thread, _ in threads:
            thread.join(timeout=2)
        logger.info("Stopped.")


if __name__ == "__main__":
    main()
