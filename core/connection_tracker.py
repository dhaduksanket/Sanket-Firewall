# ============================================================
# Sanket Firewall v1.0
# File: core/connection_tracker.py
# Section 1: Stateful Connection Tracking
# ============================================================

from datetime import datetime, timezone
from threading import Lock


class ConnectionTracker:
    """
    Tracks network flows so the firewall can distinguish:
        NEW connections
        ESTABLISHED connections
        RELATED reverse-direction traffic

    This module only tracks connection state.
    It does NOT capture, block, or modify packets itself.
    """

    # ========================================================
    # Section 2: Initialization
    # ========================================================

    def __init__(self, timeout_seconds=300):
        self.timeout_seconds = timeout_seconds
        self.connections = {}
        self._lock = Lock()

    # ========================================================
    # Section 3: Normalize IP Address
    # ========================================================

    @staticmethod
    def _normalize_ip(ip):
        if ip is None:
            return None

        return str(ip).strip().lower()

    # ========================================================
    # Section 4: Create Flow Key
    # ========================================================

    def _make_key(self, protocol, source_ip, source_port,
                  destination_ip, destination_port):

        return (
            str(protocol).upper(),
            self._normalize_ip(source_ip),
            source_port,
            self._normalize_ip(destination_ip),
            destination_port,
        )

    # ========================================================
    # Section 5: Create Reverse Flow Key
    # ========================================================

    def _make_reverse_key(self, protocol, source_ip, source_port,
                          destination_ip, destination_port):

        return self._make_key(
            protocol,
            destination_ip,
            destination_port,
            source_ip,
            source_port,
        )

    # ========================================================
    # Section 6: Timestamp
    # ========================================================

    @staticmethod
    def _now():
        return datetime.now(timezone.utc)

    # ========================================================
    # Section 7: Expired Connection Cleanup
    # ========================================================

    def _cleanup_expired(self, now=None):

        if now is None:
            now = self._now()

        expired = []

        for key, connection in self.connections.items():

            age = (now - connection["last_seen"]).total_seconds()

            if age > self.timeout_seconds:
                expired.append(key)

        for key in expired:
            del self.connections[key]

        return len(expired)

    # ========================================================
    # Section 8: Register New Connection
    # ========================================================

    def register_connection(self, packet):

        protocol = str(packet.get("protocol", "")).upper()
        source_ip = packet.get("source_ip")
        destination_ip = packet.get("destination_ip")
        source_port = packet.get("source_port")
        destination_port = packet.get("destination_port")

        key = self._make_key(
            protocol,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
        )

        now = self._now()

        with self._lock:

            self._cleanup_expired(now)

            self.connections[key] = {
                "protocol": protocol,
                "source_ip": self._normalize_ip(source_ip),
                "source_port": source_port,
                "destination_ip": self._normalize_ip(destination_ip),
                "destination_port": destination_port,
                "state": "ESTABLISHED",
                "created_at": now,
                "last_seen": now,
            }

        return key

    # ========================================================
    # Section 9: Check Existing Connection
    # ========================================================

    def is_established(self, packet):

        protocol = str(packet.get("protocol", "")).upper()
        source_ip = packet.get("source_ip")
        destination_ip = packet.get("destination_ip")
        source_port = packet.get("source_port")
        destination_port = packet.get("destination_port")

        key = self._make_key(
            protocol,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
        )

        reverse_key = self._make_reverse_key(
            protocol,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
        )

        now = self._now()

        with self._lock:

            self._cleanup_expired(now)

            # Exact direction already exists
            if key in self.connections:

                self.connections[key]["last_seen"] = now

                return True

            # Reverse direction exists
            if reverse_key in self.connections:

                self.connections[reverse_key]["last_seen"] = now

                return True

        return False

    # ========================================================
    # Section 10: Determine Connection State
    # ========================================================

    def get_state(self, packet):

        if self.is_established(packet):
            return "ESTABLISHED"

        return "NEW"

    # ========================================================
    # Section 11: Process Packet
    # ========================================================

    def process_packet(self, packet):

        state = self.get_state(packet)

        if state == "NEW":

            self.register_connection(packet)

            return {
                "state": "NEW",
                "tracked": True,
                "reason": "New connection registered",
            }

        return {
            "state": "ESTABLISHED",
            "tracked": True,
            "reason": "Existing connection matched",
        }

    # ========================================================
    # Section 12: Connection Count
    # ========================================================

    def get_connection_count(self):

        with self._lock:

            self._cleanup_expired()

            return len(self.connections)

    # ========================================================
    # Section 13: Clear Connections
    # ========================================================

    def clear(self):

        with self._lock:
            self.connections.clear()

    # ========================================================
    # Section 14: Get Active Connections
    # ========================================================

    def get_connections(self):

        with self._lock:

            self._cleanup_expired()

            result = []

            for connection in self.connections.values():

                item = connection.copy()

                item["created_at"] = item["created_at"].isoformat()
                item["last_seen"] = item["last_seen"].isoformat()

                result.append(item)

            return result