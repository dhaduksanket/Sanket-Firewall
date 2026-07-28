# ============================================================
# Sanket Firewall v1.0
# File: firewall.py
# Section 1: Firewall Controller / Orchestrator
# ============================================================

from core.packet_capture import PacketCapture
from core.connection_tracker import ConnectionTracker
from core.rule_engine import RuleEngine


class SanketFirewall:
    """
    Central firewall controller.

    Processing flow:

        Packet
           ↓
        PacketCapture
           ↓
        ConnectionTracker
           ↓
        RuleEngine
           ↓
        ALLOW / DENY

    Important:
        A NEW connection is registered only after the
        RuleEngine allows it.

        An ESTABLISHED connection is allowed because it
        already belongs to a previously accepted flow.
    """

    # ========================================================
    # Section 2: Initialization
    # ========================================================

    def __init__(self, connection_timeout=300):

        self.packet_capture = PacketCapture()

        self.connection_tracker = ConnectionTracker(
            timeout_seconds=connection_timeout
        )

        self.rule_engine = RuleEngine()

        self.rule_engine.load_rules()

    # ========================================================
    # Section 3: Process Packet
    # ========================================================

    def process_packet(self, packet):

        # ----------------------------------------------------
        # Step 1: Extract packet information
        # ----------------------------------------------------

        packet_info = self.packet_capture.extract_packet_info(packet)

        if not packet_info:
            return {
                "action": "DROP",
                "state": "UNKNOWN",
                "rule_id": None,
                "reason": "Unsupported or invalid packet"
            }

        # ----------------------------------------------------
        # Step 2: Check connection state
        # ----------------------------------------------------

        connection_state = self.connection_tracker.get_state(
            packet_info
        )

        # ----------------------------------------------------
        # Step 3: Existing connection
        # ----------------------------------------------------

        if connection_state == "ESTABLISHED":

            return {
                "action": "ALLOW",
                "state": "ESTABLISHED",
                "rule_id": "STATEFUL-CONNECTION",
                "reason": "Existing established connection"
            }

        # ----------------------------------------------------
        # Step 4: New connection
        # ----------------------------------------------------

        decision = self.rule_engine.evaluate_packet(
            packet_info
        )

        action = str(
            decision.get("action", "DENY")
        ).upper()

        # ----------------------------------------------------
        # Step 5: Register ONLY allowed new connections
        # ----------------------------------------------------

        if action == "ALLOW":

            self.connection_tracker.register_connection(
                packet_info
            )

        # ----------------------------------------------------
        # Step 6: Return complete firewall decision
        # ----------------------------------------------------

        return {
            "action": action,
            "state": "NEW",
            "rule_id": decision.get("rule_id"),
            "reason": decision.get("reason"),
            "packet": packet_info
        }

    # ========================================================
    # Section 4: Process Packet Information Directly
    # ========================================================

    def process_packet_info(self, packet_info):

        if not packet_info:
            return {
                "action": "DROP",
                "state": "UNKNOWN",
                "rule_id": None,
                "reason": "Invalid packet information"
            }

        # ----------------------------------------------------
        # Step 1: Check existing connection
        # ----------------------------------------------------

        connection_state = self.connection_tracker.get_state(
            packet_info
        )

        # ----------------------------------------------------
        # Step 2: Established traffic
        # ----------------------------------------------------

        if connection_state == "ESTABLISHED":

            return {
                "action": "ALLOW",
                "state": "ESTABLISHED",
                "rule_id": "STATEFUL-CONNECTION",
                "reason": "Existing established connection"
            }

        # ----------------------------------------------------
        # Step 3: New traffic → Rule Engine
        # ----------------------------------------------------

        decision = self.rule_engine.evaluate_packet(
            packet_info
        )

        action = str(
            decision.get("action", "DENY")
        ).upper()

        # ----------------------------------------------------
        # Step 4: Register only ALLOWED traffic
        # ----------------------------------------------------

        if action == "ALLOW":

            self.connection_tracker.register_connection(
                packet_info
            )

        # ----------------------------------------------------
        # Step 5: Return result
        # ----------------------------------------------------

        return {
            "action": action,
            "state": "NEW",
            "rule_id": decision.get("rule_id"),
            "reason": decision.get("reason"),
            "packet": packet_info
        }

    # ========================================================
    # Section 5: Firewall Statistics
    # ========================================================

    def get_connection_count(self):

        return self.connection_tracker.get_connection_count()

    # ========================================================
    # Section 6: Active Connections
    # ========================================================

    def get_active_connections(self):

        return self.connection_tracker.get_connections()

    # ========================================================
    # Section 7: Rule Count
    # ========================================================

    def get_rule_count(self):

        return self.rule_engine.get_rule_count()