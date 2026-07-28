# ============================================================
# Sanket Firewall v1.0
# File: core/test_connection_integration.py
# Section 1: Packet Capture + Connection Tracker + Rule Engine
# ============================================================

from scapy.all import IP, TCP, UDP

from core.packet_capture import PacketCapture
from core.connection_tracker import ConnectionTracker
from core.rule_engine import RuleEngine


# ============================================================
# Section 2: Initialize Modules
# ============================================================

capture = PacketCapture()
tracker = ConnectionTracker()
engine = RuleEngine()

engine.load_rules()

print("=" * 60)
print("SANKET FIREWALL - CONNECTION INTEGRATION TEST")
print("=" * 60)

print("Packet Capture: OK")
print("Connection Tracker: OK")
print("Rule Engine: OK")
print("Rules Loaded:", engine.get_rule_count())
print("")


# ============================================================
# Section 3: Create Outgoing HTTPS Packet
# ============================================================

outgoing_packet = (
    IP(
        src="192.168.1.10",
        dst="8.8.8.8"
    )
    / TCP(
        sport=62144,
        dport=443
    )
)


# ============================================================
# Section 4: Extract Packet Information
# ============================================================

outgoing_info = capture.extract_packet_info(outgoing_packet)

print("[TEST 1] Outgoing HTTPS Packet")
print("Packet:", outgoing_info)


# ============================================================
# Section 5: Track Connection
# ============================================================

outgoing_state = tracker.process_packet(outgoing_info)

print("Connection State:", outgoing_state)


# ============================================================
# Section 6: Evaluate Firewall Rule
# ============================================================

outgoing_decision = engine.evaluate_packet(outgoing_info)

print("Firewall Decision:", outgoing_decision)
print("")


# ============================================================
# Section 7: Create Reverse HTTPS Response
# ============================================================

response_packet = (
    IP(
        src="8.8.8.8",
        dst="192.168.1.10"
    )
    / TCP(
        sport=443,
        dport=62144
    )
)


# ============================================================
# Section 8: Extract Response Information
# ============================================================

response_info = capture.extract_packet_info(response_packet)

print("[TEST 2] Reverse HTTPS Response")
print("Packet:", response_info)


# ============================================================
# Section 9: Check Connection State
# ============================================================

response_state = tracker.process_packet(response_info)

print("Connection State:", response_state)


# ============================================================
# Section 10: Evaluate Response
# ============================================================

response_decision = engine.evaluate_packet(response_info)

print("Firewall Decision:", response_decision)
print("")


# ============================================================
# Section 11: Unrelated Traffic
# ============================================================

unrelated_packet = (
    IP(
        src="8.8.8.8",
        dst="192.168.1.10"
    )
    / TCP(
        sport=443,
        dport=62000
    )
)


# ============================================================
# Section 12: Extract Unrelated Packet
# ============================================================

unrelated_info = capture.extract_packet_info(unrelated_packet)

print("[TEST 3] Unrelated Traffic")
print("Packet:", unrelated_info)


# ============================================================
# Section 13: Check Unrelated Connection
# ============================================================

unrelated_state = tracker.get_state(unrelated_info)

print("Connection State:", unrelated_state)


# ============================================================
# Section 14: Firewall Evaluation
# ============================================================

unrelated_decision = engine.evaluate_packet(unrelated_info)

print("Firewall Decision:", unrelated_decision)
print("")


# ============================================================
# Section 15: Final Summary
# ============================================================

print("=" * 60)
print("INTEGRATION TEST SUMMARY")
print("=" * 60)

print("Tracked Connections:", tracker.get_connection_count())

print(
    "Outgoing HTTPS:",
    outgoing_state["state"],
    "=>",
    outgoing_decision["action"]
)

print(
    "Reverse HTTPS:",
    response_state["state"],
    "=>",
    response_decision["action"]
)

print(
    "Unrelated Traffic:",
    unrelated_state,
    "=>",
    unrelated_decision["action"]
)

print("=" * 60)