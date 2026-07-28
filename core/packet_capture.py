# ============================================================
# Sanket Firewall v1.0
# File: core/packet_capture.py
# Phase 3A - Packet Metadata Extraction
# ============================================================

from scapy.all import IP, IPv6, TCP, UDP, ICMP


class PacketCapture:
    """
    Packet capture and metadata extraction layer.

    Phase 3A:
    - Does NOT modify packets.
    - Does NOT drop packets.
    - Does NOT inject packets.
    - Only extracts metadata from packet objects.
    """

    def __init__(self):
        self.packet_count = 0

    # ========================================================
    # Section 1 - Extract Packet Metadata
    # ========================================================

    def extract_packet_info(self, packet):
        """
        Convert a Scapy packet into a dictionary that can
        be evaluated by the RuleEngine.
        """

        self.packet_count += 1

        packet_info = {
            "protocol": "UNKNOWN",
            "source_ip": None,
            "destination_ip": None,
            "source_port": None,
            "destination_port": None
        }

        # ----------------------------------------------------
        # IPv4
        # ----------------------------------------------------

        if packet.haslayer(IP):
            ip_layer = packet[IP]

            packet_info["source_ip"] = ip_layer.src
            packet_info["destination_ip"] = ip_layer.dst

        # ----------------------------------------------------
        # IPv6
        # ----------------------------------------------------

        elif packet.haslayer(IPv6):
            ip_layer = packet[IPv6]

            packet_info["source_ip"] = ip_layer.src
            packet_info["destination_ip"] = ip_layer.dst

        else:
            return packet_info

        # ----------------------------------------------------
        # TCP
        # ----------------------------------------------------

        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]

            packet_info["protocol"] = "TCP"
            packet_info["source_port"] = int(tcp_layer.sport)
            packet_info["destination_port"] = int(tcp_layer.dport)

        # ----------------------------------------------------
        # UDP
        # ----------------------------------------------------

        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]

            packet_info["protocol"] = "UDP"
            packet_info["source_port"] = int(udp_layer.sport)
            packet_info["destination_port"] = int(udp_layer.dport)

        # ----------------------------------------------------
        # ICMP
        # ----------------------------------------------------

        elif packet.haslayer(ICMP):
            packet_info["protocol"] = "ICMP"

        return packet_info

    # ========================================================
    # Section 2 - Packet Counter
    # ========================================================

    def get_packet_count(self):
        """Return number of packets processed."""

        return self.packet_count

    # ========================================================
    # Section 3 - Reset Counter
    # ========================================================

    def reset_counter(self):
        """Reset packet processing counter."""

        self.packet_count = 0