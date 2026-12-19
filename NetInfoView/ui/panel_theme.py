"""The look the Topology and Switch Panel windows share."""

from __future__ import annotations

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPixmap

from . import glyphs
from .dashboard import theme_colors


def palette(dark: bool) -> dict[str, str]:
    """The windows' colours: the app's, and those only they have."""
    c = theme_colors(dark)
    if dark:
        return c | dict(canvas="#0f151d", field="#3a475a", accent="#3b82f6", core="#475569",
                        line="#64748b", dots="#263140", segment="#121821", strong="#3b82f6")
    return c | dict(bg="#f4f6f9", surface="#ffffff", canvas="#fafbfd", ink="#0f172a", muted="#64748b",
                    border="#e2e8f0", field="#cbd5e1", hover="#f1f5f9", select="#eff4ff",
                    fill="#eff4ff", accent="#2563eb", core="#0f172a", line="#94a3b8",
                    dots="#d8dee8", segment="#f1f3f7", strong="#0f172a")


def logo_tile(glyph: str, c: dict[str, str], ratio: float) -> QPixmap:
    """A window's glyph in white on a dark tile."""
    logo = QPixmap(round(38 * ratio), round(38 * ratio))
    logo.setDevicePixelRatio(ratio)
    logo.fill(Qt.GlobalColor.transparent)
    painter = QPainter(logo)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(c["strong"]))
    painter.drawRoundedRect(QRectF(0, 0, 38, 38), 9, 9)
    painter.drawPixmap(QPointF(8, 8), glyphs.pixmap(glyph, "#ffffff", 22))
    painter.end()
    return logo
