"""
====================================================
Sanket Firewall (SFW)
File: rule_engine.py
Purpose: Firewall Rule Loading, Validation & Matching
Version: 1.0.0
Developer: Sanket Dhaduk
====================================================
"""

import ipaddress
import json
from pathlib import Path

from config import RULES_FILE


class RuleEngine:
    """
    Firewall rule loader, validator and matcher.

    Supported:
    - TCP
    - UDP
    - ICMP
    - ANY protocol
    - IPv4 / IPv6
    - Single IP
    - CIDR network
    - Single ports
    - Port ranges
    - ANY port
    - Rule priority
    - Enabled/disabled rules
    - ALLOW / DENY / REJECT / LOG
    """

    SUPPORTED_ACTIONS = {"ALLOW", "DENY", "REJECT", "LOG"}
    SUPPORTED_PROTOCOLS = {"TCP", "UDP", "ICMP", "ANY"}

    def __init__(self, rules_file=RULES_FILE):
        self.rules_file = Path(rules_file)
        self.rules = []
        self.default_policy = "DENY"

    # ==================================================
    # SECTION 1: LOAD RULES
    # ==================================================

    def load_rules(self):
        """Load and validate firewall rules."""

        if not self.rules_file.exists():
            raise FileNotFoundError(
                f"Rules file not found: {self.rules_file}"
            )

        try:
            with self.rules_file.open("r", encoding="utf-8") as file:
                data = json.load(file)

        except json.JSONDecodeError as error:
            raise ValueError(
                f"Invalid JSON in rules file: {error}"
            ) from error

        if not isinstance(data, dict):
            raise ValueError(
                "Rules file must contain a JSON object."
            )

        if "rules" not in data:
            raise ValueError(
                "Missing 'rules' section in rules.json."
            )

        if not isinstance(data["rules"], list):
            raise ValueError(
                "'rules' must be a JSON array."
            )

        firewall_config = data.get("firewall", {})

        if isinstance(firewall_config, dict):
            policy = str(
                firewall_config.get(
                    "default_policy",
                    "DENY"
                )
            ).upper()

            if policy in {"ALLOW", "DENY"}:
                self.default_policy = policy

        self.rules = data["rules"]

        self.validate_rules()

        # Highest priority first.
        self.rules.sort(
            key=lambda rule: int(
                rule.get("priority", 1000)
            )
        )

        return self.rules

    # ==================================================
    # SECTION 2: VALIDATE RULES
    # ==================================================

    def validate_rules(self):
        """Validate all firewall rules."""

        for index, rule in enumerate(
            self.rules,
            start=1
        ):

            if not isinstance(rule, dict):
                raise ValueError(
                    f"Rule {index} must be a JSON object."
                )

            rule_id = rule.get(
                "id",
                f"RULE-{index}"
            )

            action = str(
                rule.get("action", "")
            ).upper()

            if action not in self.SUPPORTED_ACTIONS:
                raise ValueError(
                    f"{rule_id}: Invalid action '{action}'."
                )

            protocol = str(
                rule.get(
                    "protocol",
                    "ANY"
                )
            ).upper()

            if protocol not in self.SUPPORTED_PROTOCOLS:
                raise ValueError(
                    f"{rule_id}: Unsupported protocol "
                    f"'{protocol}'."
                )

            if "source_ip" in rule:
                self.validate_ip_or_network(
                    rule["source_ip"],
                    rule_id,
                    "source_ip"
                )

            if "destination_ip" in rule:
                self.validate_ip_or_network(
                    rule["destination_ip"],
                    rule_id,
                    "destination_ip"
                )

            if "ports" in rule:
                self.validate_ports(
                    rule["ports"],
                    rule_id
                )

            priority = rule.get(
                "priority",
                1000
            )

            if not isinstance(priority, int):
                raise ValueError(
                    f"{rule_id}: Priority must be an integer."
                )

    # ==================================================
    # SECTION 3: IP VALIDATION
    # ==================================================

    @staticmethod
    def validate_ip_or_network(
        value,
        rule_id,
        field_name
    ):
        """Validate IP addresses and CIDR networks."""

        if value in ("ANY", "*", None):
            return

        values = (
            value
            if isinstance(value, list)
            else [value]
        )

        for item in values:

            try:
                ipaddress.ip_network(
                    str(item),
                    strict=False
                )

            except ValueError:

                try:
                    ipaddress.ip_address(
                        str(item)
                    )

                except ValueError as error:
                    raise ValueError(
                        f"{rule_id}: Invalid "
                        f"{field_name}: {item}"
                    ) from error

    # ==================================================
    # SECTION 4: PORT VALIDATION
    # ==================================================

    @staticmethod
    def validate_ports(
        ports,
        rule_id
    ):
        """
        Validate:
        - 443
        - [22, 80, 443]
        - "80-443"
        - ["80-443", 8080]
        - "ANY"
        """

        if ports in ("ANY", "*", None):
            return

        values = (
            ports
            if isinstance(ports, list)
            else [ports]
        )

        for value in values:

            if isinstance(value, int):

                if not 1 <= value <= 65535:
                    raise ValueError(
                        f"{rule_id}: Invalid port {value}."
                    )

                continue

            if isinstance(value, str):

                if value.upper() == "ANY":
                    continue

                if "-" in value:

                    parts = value.split("-", 1)

                    if len(parts) != 2:
                        raise ValueError(
                            f"{rule_id}: Invalid port "
                            f"range '{value}'."
                        )

                    start, end = parts

                    if (
                        not start.isdigit()
                        or not end.isdigit()
                    ):
                        raise ValueError(
                            f"{rule_id}: Invalid port "
                            f"range '{value}'."
                        )

                    start = int(start)
                    end = int(end)

                    if (
                        not 1 <= start <= 65535
                        or not 1 <= end <= 65535
                        or start > end
                    ):
                        raise ValueError(
                            f"{rule_id}: Invalid port "
                            f"range '{value}'."
                        )

                elif value.isdigit():

                    port = int(value)

                    if not 1 <= port <= 65535:
                        raise ValueError(
                            f"{rule_id}: Invalid port {port}."
                        )

                else:
                    raise ValueError(
                        f"{rule_id}: Invalid port '{value}'."
                    )

            else:
                raise ValueError(
                    f"{rule_id}: Unsupported port format."
                )

    # ==================================================
    # SECTION 5: IP MATCHING
    # ==================================================

    @staticmethod
    def ip_matches(
        packet_ip,
        rule_value
    ):
        """Return True when packet IP matches rule."""

        if rule_value in (
            None,
            "ANY",
            "*"
        ):
            return True

        if packet_ip is None:
            return False

        try:
            packet_address = ipaddress.ip_address(
                str(packet_ip)
            )

        except ValueError:
            return False

        values = (
            rule_value
            if isinstance(rule_value, list)
            else [rule_value]
        )

        for value in values:

            try:
                network = ipaddress.ip_network(
                    str(value),
                    strict=False
                )

                if packet_address in network:
                    return True

            except ValueError:
                continue

        return False

    # ==================================================
    # SECTION 6: PROTOCOL MATCHING
    # ==================================================

    @staticmethod
    def protocol_matches(
        packet_protocol,
        rule_protocol
    ):
        """Return True when protocol matches."""

        if rule_protocol in (
            None,
            "ANY",
            "*"
        ):
            return True

        if packet_protocol is None:
            return False

        return (
            str(packet_protocol).upper()
            == str(rule_protocol).upper()
        )

    # ==================================================
    # SECTION 7: PORT MATCHING
    # ==================================================

    @staticmethod
    def port_matches(
        packet_port,
        rule_ports
    ):
        """Return True when destination port matches."""

        if rule_ports in (
            None,
            "ANY",
            "*"
        ):
            return True

        if packet_port is None:
            return False

        try:
            packet_port = int(packet_port)

        except (TypeError, ValueError):
            return False

        values = (
            rule_ports
            if isinstance(rule_ports, list)
            else [rule_ports]
        )

        for value in values:

            if isinstance(value, int):

                if packet_port == value:
                    return True

            elif isinstance(value, str):

                if value.upper() in {"ANY", "*"}:
                    return True

                if "-" in value:

                    start, end = value.split("-", 1)

                    try:
                        start = int(start)
                        end = int(end)

                    except ValueError:
                        continue

                    if start <= packet_port <= end:
                        return True

                else:

                    try:
                        if packet_port == int(value):
                            return True

                    except ValueError:
                        continue

        return False

    # ==================================================
    # SECTION 8: COMPLETE RULE MATCH
    # ==================================================

    def rule_matches(
        self,
        rule,
        packet
    ):
        """Check whether one complete rule matches a packet."""

        if not rule.get(
            "enabled",
            True
        ):
            return False

        if not self.protocol_matches(
            packet.get("protocol"),
            rule.get("protocol", "ANY")
        ):
            return False

        if not self.ip_matches(
            packet.get("source_ip"),
            rule.get("source_ip", "ANY")
        ):
            return False

        if not self.ip_matches(
            packet.get("destination_ip"),
            rule.get("destination_ip", "ANY")
        ):
            return False

        if not self.port_matches(
            packet.get("destination_port"),
            rule.get("ports", "ANY")
        ):
            return False

        return True

    # ==================================================
    # SECTION 9: DECISION ENGINE
    # ==================================================

    def evaluate_packet(
        self,
        packet
    ):
        """
        Evaluate packet against rules.

        Returns:
            {
                "action": "ALLOW",
                "rule_id": "RULE-001",
                "reason": "Rule matched"
            }
        """

        if not self.rules:
            return {
                "action": self.default_policy,
                "rule_id": None,
                "reason": "No rules configured"
            }

        for rule in self.rules:

            if self.rule_matches(
                rule,
                packet
            ):

                return {
                    "action": str(
                        rule.get(
                            "action",
                            self.default_policy
                        )
                    ).upper(),

                    "rule_id": rule.get(
                        "id"
                    ),

                    "reason": (
                        f"Matched rule "
                        f"{rule.get('id')}"
                    )
                }

        return {
            "action": self.default_policy,
            "rule_id": None,
            "reason": "No rule matched; default policy"
        }

    # ==================================================
    # SECTION 10: INFORMATION
    # ==================================================

    def get_rules(self):
        """Return loaded rules."""

        return self.rules

    def get_rule_count(self):
        """Return number of loaded rules."""

        return len(self.rules)