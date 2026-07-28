"""
====================================================
Sanket Firewall (SFW)
Configuration File
Version : v1.0.0
Developer : Sanket Dhaduk
====================================================
"""

import os

# --------------------------------------------------
# Project Information
# --------------------------------------------------

PROJECT_NAME = "Sanket Firewall"
SHORT_NAME = "SFW"
VERSION = "1.0.0"

# --------------------------------------------------
# Flask Settings
# --------------------------------------------------

HOST = "127.0.0.1"
PORT = 5000
DEBUG = True

# --------------------------------------------------
# Paths
# --------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

RULES_FILE = os.path.join(BASE_DIR, "rules", "rules.json")
LOG_FILE = os.path.join(BASE_DIR, "logs", "firewall.log")

# --------------------------------------------------
# Default Firewall Policy
# --------------------------------------------------

DEFAULT_POLICY = "DENY"

# --------------------------------------------------
# Logging
# --------------------------------------------------

LOG_LEVEL = "INFO"

# --------------------------------------------------
# Dashboard
# --------------------------------------------------

DASHBOARD_TITLE = "Sanket Firewall Dashboard"

# --------------------------------------------------
# Packet Capture
# --------------------------------------------------

MAX_PACKET_SIZE = 65535

# --------------------------------------------------
# Future Features
# --------------------------------------------------

ENABLE_IDS = False
ENABLE_IPS = False
ENABLE_GEO_BLOCKING = False
ENABLE_AI_ENGINE = False