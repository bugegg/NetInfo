"""The Switch Panel window's own small widgets: the switches' field with
its chips, the tables' tabs, the card that floats over the page, and the
marks and tags drawn in them."""

from __future__ import annotations

import math

from PyQt6.QtCore import QEvent, QRectF, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QFontMetricsF, QGuiApplication, QPainter, QPen, QPixmap, QTextOption
from PyQt6.QtWidgets import (
    QAbstractButton,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSizePolicy,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionToolButton,
    QStyleOptionViewItem,
    QStylePainter,
    QTextEdit,
    QToolButton,
    QWidget,
)

from . import glyphs


def square(color: str, size: int, hollow: bool = False) -> QPixmap:
    """A state's mark: a small rounded square, an outline when `hollow`."""
    screen = QGuiApplication.primaryScreen()
    ratio = screen.devicePixelRatio() if screen else 1.0
    mark = QPixmap(round(size * ratio), round(size * ratio))
    mark.setDevicePixelRatio(ratio)
    mark.fill(Qt.GlobalColor.transparent)
    painter = QPainter(mark)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    if hollow:
        painter.setPen(QPen(QColor("#64748b"), 1.5))
        painter.drawRoundedRect(QRectF(1, 1, size - 2, size - 2), 2, 2)
    else:
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(color))
        painter.drawRoundedRect(QRectF(0, 0, size, size), 2.5, 2.5)
    painter.end()
    return mark


class ChipField(QFrame):
    """Where switches are typed: those shown are chips in it, a click on
    one takes it off. Past SHOWN of them, the rest are only counted."""

    removed = pyqtSignal(str)  # ip
    SHOWN = 3

    def __init__(self, text: str = "") -> None:
        super().__init__()
        self.setObjectName("chipField")
        self._color = "#2563eb"
        self._chips: list[QToolButton] = []
        self.edit = QLineEdit(text)
        self.edit.setObjectName("chipEdit")
        self.more = QLabel()
        self.more.setObjectName("muted")
        self.more.hide()
        self.setFocusProxy(self.edit)
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(8, 0, 8, 0)
        self._layout.setSpacing(6)
        self._layout.addWidget(self.more)
        self._layout.addWidget(self.edit, 1)

    def set_chips(self, hosts: list[str]) -> None:
        for chip in self._chips:
            self._layout.removeWidget(chip)
            chip.hide()
            chip.deleteLater()
        self._chips = []
        for n, ip in enumerate(hosts[:self.SHOWN]):
            chip = QToolButton()
            chip.setObjectName("hostChip")
            chip.setText(ip)
            chip.setToolTip(f"Take {ip} off the panel")
            chip.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            chip.setLayoutDirection(Qt.LayoutDirection.RightToLeft)  # the × after the text
            chip.setIconSize(QSize(10, 10))
            chip.setIcon(glyphs.icon("close", self._color, 10))
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.clicked.connect(lambda _, host=ip: self.removed.emit(host))
            self._layout.insertWidget(n, chip)
            self._chips.append(chip)
        rest = hosts[self.SHOWN:]
        self.more.setText(f"+{len(rest)}")
        self.more.setToolTip("\n".join(rest))
        self.more.setVisible(bool(rest))

    def set_colors(self, colors: dict[str, str]) -> None:
        self._color = colors["accent"]
        for chip in self._chips:
            chip.setIcon(glyphs.icon("close", self._color, 10))


class PortChip(QToolButton):
    """The port a table is narrowed to. Without room for all of its text the
    start goes ("…SW01 Gi1/5/0/29"), rather than widening the page."""

    LEAST = 60

    def __init__(self) -> None:
        super().__init__()
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)

    def minimumSizeHint(self) -> QSize:
        hint = self.sizeHint()
        return QSize(min(self.LEAST, hint.width()), hint.height())

    def paintEvent(self, event) -> None:
        option = QStyleOptionToolButton()
        self.initStyleOption(option)
        short = self.sizeHint().width() - self.width()
        if short > 0:
            metrics = self.fontMetrics()
            option.text = metrics.elidedText(option.text, Qt.TextElideMode.ElideLeft,
                                             metrics.horizontalAdvance(option.text) - short)
        QStylePainter(self).drawComplexControl(QStyle.ComplexControl.CC_ToolButton, option)


class WrapText(QTextEdit):
    """Text to read and copy, as tall as it takes. Unlike a QLabel it also
    breaks a word wider than itself: a description or a VLAN list without a
    space in it."""

    def __init__(self, text: str = "") -> None:
        super().__init__()
        self.setReadOnly(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.document().setDocumentMargin(0)
        policy = QSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)
        self.setText(text)

    def text(self) -> str:
        return self.toPlainText()

    def setText(self, text: str) -> None:
        if text != self.text():
            self.setPlainText(text)
            self.updateGeometry()

    def wheelEvent(self, event) -> None:
        event.ignore()  # the page's: nothing scrolls here, and Ctrl would zoom the text

    def heightForWidth(self, width: int) -> int:
        self.ensurePolished()
        around = self.contentsMargins()
        document = self.document()
        shown = document.textWidth()
        document.setTextWidth(max(1, width - around.left() - around.right()))
        height = math.ceil(document.size().height())
        document.setTextWidth(shown)
        return height + around.top() + around.bottom()

    def sizeHint(self) -> QSize:
        return QSize(100, self.heightForWidth(max(self.width(), 100)))

    def minimumSizeHint(self) -> QSize:
        return QSize(1, 1)


class CardShadow(QWidget):
    """A floating card's soft shadow, painted by a plain widget behind it: a
    QGraphicsDropShadowEffect blurs the whole card again at every change."""

    SPREAD, DROP = 18, 4

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.strength = 60

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        n = self.SPREAD
        card = QRectF(self.rect()).adjusted(n, n, -n, -n)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(0, 0, 0, self.strength))
        painter.drawRoundedRect(card, 10, 10)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for i in range(n):  # fading out, a ring at a time
            painter.setPen(QPen(QColor(0, 0, 0, round(self.strength * (1 - (i + 1) / n) ** 2)), 1))
            painter.drawRoundedRect(card.adjusted(-i - .5, -i - .5, i + .5, i + .5), 10.5 + i, 10.5 + i)


class FloatingCard(QFrame):
    """A card laid over the rest of its parent, in no layout: it's moved and
    sized by whoever shows it, its shadow going along."""

    #: What's in it changed in a way that may change its height.
    reshaped = pyqtSignal()

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.shadow = CardShadow(parent)
        self.shadow.hide()
        self.hide()

    def set_dark(self, dark: bool) -> None:
        self.shadow.strength = 130 if dark else 60
        self.shadow.update()

    def fitting_height(self, width: int) -> int:
        """The height its contents take at `width`."""
        self.layout().activate()
        return max(self.heightForWidth(width), self.minimumSizeHint().height())

    def setVisible(self, visible: bool) -> None:
        super().setVisible(visible)
        self.shadow.setVisible(visible)
        self.shadow.raise_()
        self.raise_()

    def event(self, event) -> bool:
        handled = super().event(event)
        kind = event.type()
        if kind in (QEvent.Type.Move, QEvent.Type.Resize):
            n = CardShadow.SPREAD
            self.shadow.setGeometry(self.geometry().adjusted(-n, -n, n, n).translated(0, CardShadow.DROP))
        elif kind == QEvent.Type.LayoutRequest:
            self.reshaped.emit()
        return handled


class Tab(QAbstractButton):
    """A table's name and how many rows it has; the one shown is
    underlined."""

    def __init__(self, title: str) -> None:
        super().__init__()
        self.accent = "#2563eb"
        self.setCheckable(True)
        self.setAccessibleName(title)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(48)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.name = QLabel(title)
        self.name.setObjectName("tabName")
        self.badge = QLabel("0")
        self.badge.setObjectName("countBadge")
        self._row = QHBoxLayout(self)
        self._row.setContentsMargins(0, 0, 0, 0)
        self._row.setSpacing(8)
        for label in (self.name, self.badge):
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            self._row.addWidget(label, 0, Qt.AlignmentFlag.AlignVCenter)
        self.toggled.connect(self._restyle)

    def _restyle(self, on: bool) -> None:
        self.name.setProperty("on", on)
        self.name.style().unpolish(self.name)
        self.name.style().polish(self.name)
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(self._row.sizeHint().width(), 48)

    def minimumSizeHint(self) -> QSize:
        return self.sizeHint()

    def paintEvent(self, event) -> None:
        if self.isChecked() or self.hasFocus():
            color = QColor(self.accent)
            color.setAlpha(255 if self.isChecked() else 90)
            QPainter(self).fillRect(0, self.height() - 2, self.width(), 2, color)


class TagDelegate(QStyledItemDelegate):
    """A cell's text on a rounded tag ("CDP")."""

    def __init__(self, parent) -> None:
        super().__init__(parent)
        self.colors = {"hover": "#f1f5f9", "ink": "#0f172a"}

    def paint(self, painter, option, index) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text, opt.text = opt.text, ""
        super_style = opt.widget.style()
        super_style.drawControl(super_style.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        if not text:
            return
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(option.font)
        font.setPixelSize(11)
        font.setWeight(QFont.Weight.DemiBold)
        tag = QRectF(option.rect.left() + 20, option.rect.center().y() - 9,
                     QFontMetricsF(font).horizontalAdvance(text) + 16, 19)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(self.colors["hover"]))
        painter.drawRoundedRect(tag, 9, 9)
        painter.setFont(font)
        painter.setPen(QColor(self.colors["ink"]))
        painter.drawText(tag, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()
