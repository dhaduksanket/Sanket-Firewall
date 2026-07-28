"""
====================================================
Sanket Firewall (SFW)
File: rule_engine.py
Purpose: Firewall Rule Loading and Validation
Version: 1.0.0
Developer: Sanket Dhaduk
====================================================
"""

import json
import ipaddress
from pathlib import Path

from config import RULES_FILE


class RuleEngine:
    """
    Loads, validates and manages firewall rules.

    The engine is designed to support:
    - TCP
    - UDP
    - ICMP
    - IPv4
    - IPv6
    - Single ports
    - Port ranges
    - All ports
    - Single IP addresses
    - CIDR networks
    - IP ranges
    - Country-based rules (future)
    - Allow / Deny actions
    """

    SUPPORTED_ACTIONS = {"ALLOW", "DENY", "REJECT", "LOG"}
    SUPPORTED_PROTOCOLS = {"TCP", "UDP", "ICMP", "ANY"}

    def __init__(self, rules_file=RULES_FILE):
        self.rules_file = Path(rules_file)
        self.rules = []

    # --------------------------------------------------
    # Load Rules
    # --------------------------------------------------

    def load_rules(self):
        """Load firewall rules from the JSON configuration file."""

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
            raise ValueError("Rules file must contain a JSON object.")

        if "rules" not in data:
            raise ValueError("Missing 'rules' section in rules.json.")

        if not isinstance(data["rules"], list):
            raise ValueError("'rules' must be a JSON array.")

        self.rules = data["rules"]

        self.validate_rules()

        return self.rules

    # --------------------------------------------------
    # Validate Rules
    # --------------------------------------------------

    def validate_rules(self):
        """Validate the structure and values of loaded rules."""

        for index, rule in enumerate(self.rules, start=1):

            if not isinstance(rule, dict):
                raise ValueError(
                    f"Rule {index} must be a JSON object."
                )

            rule_id = rule.get("id", f"RULE-{index}")

            action = str(
                rule.get("action", "")
            ).upper()

            if action not in self.SUPPORTED_ACTIONS:
                raise ValueError(
                    f"{rule_id}: Invalid action '{action}'."
                )

            protocol = str(
                rule.get("protocol", "ANY")
            ).upper()

            if protocol not in self.SUPPORTED_PROTOCOLS:
                raise ValueError(
                    f"{rule_id}: Unsupported protocol '{protocol}'."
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

    # --------------------------------------------------
    # IP / CIDR Validation
    # --------------------------------------------------

    @staticmethod
    def validate_ip_or_network(value, rule_id, field_name):
        """Validate IPv4, IPv6 or CIDR network values."""

        if value in ("ANY", "*", None):
            return

        values = value if isinstance(value, list) else [value]

        for item in values:
            try:
                ipaddress.ip_network(
                    str(item),
                    strict=False
                )
            except ValueError:
                try:
                    ipaddress.ip_address(str(item))
                except ValueError as error:
                    raise ValueError(
                        f"{rule_id}: Invalid {field_name}: {item}"
                    ) from error

    # --------------------------------------------------
    # Port Validation
    # --------------------------------------------------

    @staticmethod
    def validate_ports(ports, rule_id):
        """
        Validate ports.

        Supported formats:
        - 22
        - [22, 80, 443]
        - "80-443"
        - "ANY"
        """

        if ports in ("ANY", "*", None):
            return

        values = ports if isinstance(ports, list) else [ports]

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
                            f"{rule_id}: Invalid port range '{value}'."
                        )

                    start, end = parts

                    if not start.isdigit() or not end.isdigit():
                        raise ValueError(
                            f"{rule_id}: Invalid port range '{value}'."
                        )

                    start = int(start)
                    end = int(end)

                    if (
                        not 1 <= start <= 65535
                        or not 1 <= end <= 65535
                        or start > end
                    ):
                        raise ValueError(
                            f"{rule_id}: Invalid port range '{value}'."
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

    # --------------------------------------------------
    # Rule Information
    # --------------------------------------------------

    def get_rules(self):
        """Return currently loaded rules."""

        return self.rules

    def get_rule_count(self):
        """Return number of loaded firewall rules."""

        return len(self.rules)