"""Application options, mirroring PingInfoView's Options and Advanced Options.

The dataclass itself is plain Python so the ping engine and the file writers can
use it without importing Qt; persistence pulls in QSettings lazily.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from enum import Enum

from .fileio.hostfile import MAX_RANGE_ADDRESSES as _MAX_RANGE_ADDRESSES
from .fileio.hostfile import MAX_RANGE_ADDRESSES_CEILING as _MAX_RANGE_CEILING
from .ping.port_scan import DEFAULT_PORTS_TEXT as _DEFAULT_PORT_SCAN_PORTS

#: Set once a 256 range limit saved before 1.40 has been raised to 1024.
_RANGE_UPGRADE_KEY = "max_range_default_1024"

#: Where settings and the vendor database are stored.
ORGANISATION = "NetInfoView"
APPLICATION = "NetInfoView"
#: Where releases up to 1.4 stored them, under the app's original name.
#: migrate_legacy_settings() and vendor_db.migrate_legacy_db() carry them over.
LEGACY_ORGANISATION = "pinginfoview"
LEGACY_APPLICATION = "PingInfoView"


class DisplayMode(str, Enum):
    """Which hosts the main grid shows."""

    ALL = "all"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class HistoryMode(str, Enum):
    """Which pings the lower pane records."""

    ALL = "all"
    STATUS_CHANGES = "changes"
    FAILED_ONLY = "failed"


@dataclass
class Settings:
    # -- ping ----------------------------------------------------------------
    ping_interval_seconds: float = 1.0
    ping_timeout_ms: int = 3000
    ping_size: int = 32
    ttl: int = 64
    dont_fragment: bool = False
    max_concurrent_pings: int = 500
    resolve_every_ping: bool = False
    #: 0 means keep pinging until stopped.
    stop_after_pings: int = 0
    start_ping_immediately: bool = True
    #: Comma/space-separated ports the device-info sweep probes on each
    #: successfully-pinged host, for a best-effort device-type guess
    #: (ping.port_scan.parse_ports does the parsing). Empty disables the
    #: scan entirely; defaults to the same list as port_scan.STATIC_PORTS.
    port_scan_ports: str = _DEFAULT_PORT_SCAN_PORTS
    #: Comma/space-separated routers whose ARP table is read over SNMP for
    #: the MAC of a host beyond the local link (ping.snmp_arp). Empty
    #: disables it: only the Mac's own ARP table is used.
    snmp_arp_routers: str = ""
    #: Also try the usual gateway addresses (.254 and .1) of each host's
    #: network, so no router has to be configured.
    snmp_arp_auto: bool = True
    snmp_community: str = "public"
    #: Switch Panel: the community each switch last answered to, one
    #: "<ip> <community>" per line, tried first the next time.
    switch_communities: str = ""
    #: Topology: the seed switches, limit and switches as last set there.
    topology_hosts: str = ""
    topology_limit: int = 100
    topology_follow: bool = True
    topology_groups: bool = True
    topology_extra_links: bool = False
    #: The core switches of the last discovery, comma-separated: whose ARP
    #: tables give the Switch Panel its IP addresses.
    topology_core: str = ""
    #: The user name last used for SSH from the right-click menu.
    ssh_username: str = ""
    #: Speed Test's server: a server's URL ("" for Cloudflare), or a custom URL.
    speed_test_server: str = ""
    #: Speed Test's length per direction, in seconds.
    speed_test_seconds: float = 14.0
    #: DNS Check: the domains checked (newest first, one per line), the DKIM
    #: selectors and the sending IP checked for PTR.
    dns_check_history: str = ""
    dns_check_selectors: str = ""
    dns_check_ip: str = ""
    #: DNS Check's DNS server ("" for the system's).
    dns_check_server: str = ""
    #: How it's asked: "auto", "DoT", "DoH" or "plain" (dns_check.PROTOCOLS).
    dns_check_protocol: str = "auto"

    # -- grid ----------------------------------------------------------------
    display_mode: DisplayMode = DisplayMode.ALL
    mark_odd_even_rows: bool = True
    dark_background: bool = False
    always_on_top: bool = False
    font_family: str = ""
    font_size: int = 0

    # -- route monitor colours ------------------------------------------------
    #: Latency (ms) and packet loss (%) from which a hop is Warning / Critical
    #: in Route Monitor: Net Path's thresholds (ping/netpath.py). Loss 0 is off.
    route_latency_warn_ms: float = 25.0
    route_latency_crit_ms: float = 100.0
    route_loss_warn_percent: float = 5.0
    route_loss_crit_percent: float = 10.0
    #: Route Monitor log files older than this many days are deleted.
    route_log_keep_days: int = 30

    # -- lower pane ----------------------------------------------------------
    history_mode: HistoryMode = HistoryMode.ALL
    max_accumulated_pings: int = 50000
    auto_scroll_history: bool = True
    show_history_pane: bool = True
    #: The navigation sidebar on the window's left.
    show_sidebar: bool = True
    #: The overview's host tabs, one name a line; a tab shows the hosts whose
    #: group is its name.
    host_tabs: str = ""
    #: Each tab's own All / Online / Offline filter, one "MODE<tab>name" a
    #: line; a tab not listed shows all its hosts. display_mode is All hosts'.
    tab_display_modes: str = ""

    # -- add hosts dialog ----------------------------------------------------
    #: What was last entered in Add Hosts, offered again next time it opens.
    last_added_hosts: str = ""
    add_hosts_skip_first: bool = False
    add_hosts_skip_last: bool = False
    #: Add Hosts replaces the current list rather than adding to it.
    add_hosts_replace: bool = True
    #: The largest range or CIDR block (in addresses) a host list or network
    #: scan may expand; 1024 is a /22.
    max_range_addresses: int = _MAX_RANGE_ADDRESSES

    def sanitised(self) -> "Settings":
        """Clamp values the dialogs or a config file could put out of range."""
        self.ping_interval_seconds = max(0.1, float(self.ping_interval_seconds))
        self.ping_timeout_ms = max(1, int(self.ping_timeout_ms))
        self.ping_size = min(65500, max(0, int(self.ping_size)))
        self.ttl = min(255, max(1, int(self.ttl)))
        self.max_concurrent_pings = max(1, int(self.max_concurrent_pings))
        self.stop_after_pings = max(0, int(self.stop_after_pings))
        self.max_accumulated_pings = max(100, int(self.max_accumulated_pings))
        self.max_range_addresses = min(
            _MAX_RANGE_CEILING, max(1, int(self.max_range_addresses))
        )
        self.route_log_keep_days = min(3650, max(1, int(self.route_log_keep_days)))
        self.route_latency_warn_ms = max(1.0, float(self.route_latency_warn_ms))
        self.route_latency_crit_ms = max(self.route_latency_warn_ms + 1,
                                         float(self.route_latency_crit_ms))
        self.route_loss_warn_percent = min(100.0, max(0.0, float(self.route_loss_warn_percent)))
        self.route_loss_crit_percent = min(100.0, max(0.0, float(self.route_loss_crit_percent)))
        if self.route_loss_crit_percent and self.route_loss_crit_percent < self.route_loss_warn_percent:
            self.route_loss_crit_percent = self.route_loss_warn_percent
        return self

    # -- persistence ---------------------------------------------------------

    def save(self) -> None:
        from PyQt6.QtCore import QSettings

        store = QSettings(ORGANISATION, APPLICATION)
        for key, value in asdict(self).items():
            store.setValue(key, value.value if isinstance(value, Enum) else value)

    @classmethod
    def load(cls) -> "Settings":
        from PyQt6.QtCore import QSettings

        store = QSettings(ORGANISATION, APPLICATION)
        loaded = cls()
        for field in fields(cls):
            stored = store.value(field.name, None)
            if stored is None:
                continue
            try:
                setattr(loaded, field.name, _coerce(field.type, stored))
            except (TypeError, ValueError):
                pass  # keep the default rather than fail to start
        # 1.40 raised the default range limit from 256 to 1024: a 256 saved
        # by an earlier release was that default, not a choice. Once only.
        if store.value(_RANGE_UPGRADE_KEY, None) is None:
            if loaded.max_range_addresses == 256:
                loaded.max_range_addresses = _MAX_RANGE_ADDRESSES
            store.setValue(_RANGE_UPGRADE_KEY, True)
        return loaded.sanitised()



def migrate_legacy_settings(store=None, legacy=None) -> bool:
    """Copy settings saved under the old PingInfoView name into the new
    store, once: only when the new one is still empty. The old store is
    left alone so an older build still finds its settings. Returns True
    if anything was copied."""
    from PyQt6.QtCore import QSettings

    store = store if store is not None else QSettings(ORGANISATION, APPLICATION)
    legacy = legacy if legacy is not None else QSettings(LEGACY_ORGANISATION, LEGACY_APPLICATION)
    if store.allKeys() or not legacy.allKeys():
        return False
    for key in legacy.allKeys():
        store.setValue(key, legacy.value(key))
    store.sync()
    return True

def _coerce(field_type: object, value: object):
    """QSettings hands everything back as a string; put it back in its type."""
    name = field_type if isinstance(field_type, str) else getattr(field_type, "__name__", "")
    if name == "bool":
        return value if isinstance(value, bool) else str(value).lower() in ("true", "1")
    if name == "int":
        return int(value)
    if name == "float":
        return float(value)
    if name == "DisplayMode":
        return DisplayMode(value)
    if name == "HistoryMode":
        return HistoryMode(value)
    return value
