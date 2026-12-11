"""The host list kept between runs: every host with what was learned about
it (names, MAC, vendor, counters), so closing the app loses nothing until
the hosts are deleted."""

from __future__ import annotations

import json
import os
from dataclasses import fields
from pathlib import Path
from typing import Callable, Iterable

from ..model.host import HostEntry
from ..ping.result import PingStatus
from ..settings import APPLICATION
from .vendor_db import _app_data_dir

VERSION = 1


def default_path() -> Path:
    """``~/Library/Application Support/NetInfoView/hosts.json`` on macOS,
    ``%APPDATA%\\NetInfoView\\hosts.json`` on Windows."""
    return _app_data_dir() / APPLICATION / "hosts.json"


#: Every HostEntry field but the key, which is handed out afresh each run.
_SAVED = tuple(f.name for f in fields(HostEntry) if f.name != "key")


def _row(entry: HostEntry) -> dict:
    row = {name: getattr(entry, name) for name in _SAVED}
    row["last_status"] = entry.last_status.value if entry.last_status else None
    return row


def save(entries: Iterable[HostEntry], path: Path | None = None) -> None:
    """Write the hosts to `path` atomically: a crash mid-write keeps the
    previous file."""
    path = path or default_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"version": VERSION, "hosts": [_row(e) for e in entries]}
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, path)


def load(next_key: Callable[[], int], path: Path | None = None) -> list[HostEntry]:
    """The saved hosts, or none when there is no file or it can't be read.
    Fields a later version added or dropped are skipped."""
    path = path or default_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        rows = data["hosts"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    entries = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("host"), str):
            continue
        values = {name: row[name] for name in _SAVED if name in row}
        try:
            values["last_status"] = PingStatus(values["last_status"]) if values.get("last_status") else None
        except ValueError:
            values["last_status"] = None
        try:
            entries.append(HostEntry(key=next_key(), **values))
        except TypeError:
            continue
    return entries
