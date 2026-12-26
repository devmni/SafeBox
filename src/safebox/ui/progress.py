"""Monotonic progress throughput, ETA estimator, and Vista/7-style animated operation progress dialog."""

from __future__ import annotations

import math
import time
from typing import Callable

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPolygonF,
    QRadialGradient,
)
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from safebox.i18n import tr
from safebox.ui.icons import get_app_icon

_MIB = 1024.0 * 1024.0

_ACCENT_COLORS: dict[str, QColor] = {
    "encrypt": QColor(92, 184, 246),    # Soft cyan-blue
    "export": QColor(77, 208, 225),     # Soft sky-teal
    "integrity": QColor(102, 198, 128), # Soft emerald
    "delete": QColor(235, 130, 120),    # Soft coral
    "rotate": QColor(246, 201, 69),     # Soft gold
}


def format_eta(seconds: float | None) -> str:
    """Format an estimated remaining duration safely in the active UI language."""
    if seconds is None or not math.isfinite(seconds) or seconds < 0:
        return tr("progress.calculating")
    total_sec = max(0, int(round(seconds)))
    if total_sec < 60:
        return tr("progress.eta_sec", sec=total_sec)
    minutes, sec = divmod(total_sec, 60)
    if minutes < 60:
        return tr("progress.eta_min", min=minutes, sec=sec)
    hours, minutes = divmod(minutes, 60)
    return tr("progress.eta_hour", hour=hours, min=minutes, sec=sec)


class ProgressEtaTracker:
    """Tracks files/s, MB/s, remaining items, and conservative ETA using time.monotonic()."""

    def __init__(
        self,
        total_files: int = 0,
        total_bytes: int = 0,
        *,
        warmup_seconds: float = 0.4,
        throttle_seconds: float = 0.08,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._clock = clock or time.monotonic
        self._start_time = self._clock()
        self._last_emit_time = 0.0
        self._total_files = max(0, int(total_files))
        self._total_bytes = max(0, int(total_bytes))
        self._warmup = max(0.0, float(warmup_seconds))
        self._throttle = max(0.0, float(throttle_seconds))
        self._ema_eta: float | None = None

    def set_totals(self, total_files: int, total_bytes: int) -> None:
        self._total_files = max(0, int(total_files))
        self._total_bytes = max(0, int(total_bytes))

    def should_emit(self, *, force: bool = False) -> bool:
        """Throttle high-frequency progress UI updates so fast SSDs don't flood Qt events."""
        now = self._clock()
        if force or self._last_emit_time == 0.0 or (now - self._last_emit_time) >= self._throttle:
            self._last_emit_time = now
            return True
        return False

    def compute(
        self,
        done_files: int,
        done_bytes: int,
        *,
        total_files: int | None = None,
        total_bytes: int | None = None,
    ) -> tuple[float, float, float | None]:
        """Return (files_per_sec, mb_per_sec, eta_seconds_or_None)."""
        t_files = self._total_files if total_files is None else max(0, int(total_files))
        t_bytes = self._total_bytes if total_bytes is None else max(0, int(total_bytes))
        d_files = max(0, min(done_files, t_files)) if t_files > 0 else max(0, done_files)
        d_bytes = max(0, min(done_bytes, t_bytes)) if t_bytes > 0 else max(0, done_bytes)

        elapsed = self._clock() - self._start_time
        if elapsed <= 1e-6:
            return 0.0, 0.0, None

        files_per_sec = d_files / elapsed
        mb_per_sec = (d_bytes / _MIB) / elapsed

        if (t_files == 0 or d_files >= t_files) and (t_bytes == 0 or d_bytes >= t_bytes):
            self._ema_eta = 0.0
            return files_per_sec, mb_per_sec, 0.0

        if elapsed < self._warmup or (d_files == 0 and d_bytes == 0):
            return files_per_sec, mb_per_sec, None

        candidates: list[float] = []
        if t_files > 0 and d_files > 0 and files_per_sec > 0:
            rem_files = max(0, t_files - d_files)
            candidates.append(rem_files / files_per_sec)
        if t_bytes > 0 and d_bytes > 0 and (d_bytes / elapsed) > 0:
            rem_bytes = max(0, t_bytes - d_bytes)
            candidates.append(rem_bytes / (d_bytes / elapsed))

        if not candidates:
            return files_per_sec, mb_per_sec, None

        raw_eta = max(candidates)
        if not math.isfinite(raw_eta):
            return files_per_sec, mb_per_sec, None

        if self._ema_eta is None:
            self._ema_eta = raw_eta
        else:
            alpha = 0.35
            self._ema_eta = alpha * raw_eta + (1.0 - alpha) * self._ema_eta
        return files_per_sec, mb_per_sec, max(0.0, self._ema_eta)

    def format_stats_line(
        self,
        done_files: int,
        done_bytes: int,
        *,
        total_files: int | None = None,
        total_bytes: int | None = None,
    ) -> str:
        """Build a localized PlainText throughput & ETA line."""
        fps, mbps, eta = self.compute(
            done_files, done_bytes, total_files=total_files, total_bytes=total_bytes
        )
        return tr("progress.stats", fps=fps, mbps=mbps, eta=format_eta(eta))

    def format_label(
        self,
        headline: str,
        done_items: int,
        total_items: int,
        done_bytes: int,
        total_bytes: int,
    ) -> str:
        """Format a multi-line PlainText progress label with headline, remaining count, and ETA."""
        remaining = max(0, total_items - done_items)
        rem_line = tr("progress.remaining", remaining=remaining, total=total_items)
        stats_line = self.format_stats_line(
            done_items, done_bytes, total_files=total_items, total_bytes=total_bytes
        )
        return f"{headline}\n\n{rem_line}\n{stats_line}"


def _strip_brand_prefix(title: str) -> str:
    prefix = "SafeBox: "
    if title.startswith(prefix):
        return title[len(prefix):]
    return title


class OperationBannerWidget(QFrame):
    """Dark slate header banner with soft Aero shimmer and per-operation Vista/7 glass animations."""

    def __init__(
        self,
        title: str,
        *,
        kind: str = "encrypt",
        animated: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("HeaderBanner")
        self.setFixedHeight(62)
        self._kind = kind
        self._animated = animated
        self._phase: float = 0.0

        layout = QHBoxLayout(self)
        layout.setContentsMargins(18, 8, 178, 8)
        layout.setSpacing(8)

        self._title_lbl = QLabel(_strip_brand_prefix(title))
        self._title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._title_lbl.setStyleSheet(
            "color: #FFFFFF; font-size: 12.5pt; font-weight: 600; background: transparent;"
        )
        layout.addWidget(self._title_lbl, 1)

        self._timer = QTimer(self)
        self._timer.setInterval(33)  # ~30 FPS
        self._timer.timeout.connect(self._advance)
        if self._animated:
            self._timer.start()

    def set_title(self, title: str) -> None:
        self._title_lbl.setText(_strip_brand_prefix(title))

    def start_animation(self) -> None:
        if self._animated and not self._timer.isActive():
            self._timer.start()

    def stop_animation(self) -> None:
        self._timer.stop()

    def _advance(self) -> None:
        self._phase = (self._phase + 0.015) % 1.0
        self.update()

    def hideEvent(self, event) -> None:
        self.stop_animation()
        super().hideEvent(event)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.start_animation()

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = float(self.width())
        h = float(self.height())
        accent = _ACCENT_COLORS.get(self._kind, _ACCENT_COLORS["encrypt"])

        # Subtle angled silver brand sheen (matches SafeBox _HeaderBannerWidget)
        sheen = QPolygonF([
            QPointF(w - 186, 0),
            QPointF(w, 0),
            QPointF(w, h),
            QPointF(w - 162, h),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(214, 222, 232, 42))
        painter.drawPolygon(sheen)

        # Seamless soft diagonal shimmer swimming in & out across the whole banner (zero hard clip edges!)
        if self._animated:
            sweep_fade = math.sin(self._phase * math.pi)
            sweep_center = -60.0 + self._phase * (w + 140.0)
            band = QLinearGradient(sweep_center - 75.0, 0.0, sweep_center + 75.0, h * 0.45)
            band.setColorAt(0.0, QColor(255, 255, 255, 0))
            band.setColorAt(0.5, QColor(255, 255, 255, int(34 * sweep_fade)))
            band.setColorAt(1.0, QColor(255, 255, 255, 0))
            painter.fillRect(0, 0, int(w), int(h), band)

        # Soft elliptical radial accent glow centered strictly on each scene's focal icon
        if self._kind == "integrity":
            glow_cx = w - 82.0
        elif self._kind == "rotate":
            glow_cx = w - 76.0
        elif self._kind == "delete":
            glow_cx = w - 50.0
        else:
            glow_cx = w - 43.0
        self._draw_soft_glow(painter, QPointF(glow_cx, h * 0.50), 52.0, h * 0.48, accent, 82 if self._animated else 46)

        if self._kind == "integrity":
            self._paint_integrity_scene(painter, w, h, accent)
        elif self._kind == "delete":
            self._paint_delete_scene(painter, w, h, accent)
        elif self._kind == "rotate":
            self._paint_rotate_scene(painter, w, h, accent)
        else:
            # encrypt (into locked folder) or export (out of locked folder)
            self._paint_transfer_scene(painter, w, h, accent, is_export=(self._kind == "export"))

        painter.end()

    @staticmethod
    def _draw_soft_glow(
        painter: QPainter,
        center: QPointF,
        rx: float,
        ry: float,
        color: QColor,
        peak_alpha: int,
    ) -> None:
        painter.save()
        painter.translate(center)
        painter.scale(rx, ry)
        glow = QRadialGradient(QPointF(0.0, 0.0), 1.0)
        c0 = QColor(color)
        c0.setAlpha(peak_alpha)
        c1 = QColor(color)
        c1.setAlpha(int(peak_alpha * 0.34))
        c2 = QColor(color)
        c2.setAlpha(0)
        glow.setColorAt(0.0, c0)
        glow.setColorAt(0.55, c1)
        glow.setColorAt(1.0, c2)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(glow)
        painter.drawEllipse(QPointF(0.0, 0.0), 1.0, 1.0)
        painter.restore()

    def _paint_transfer_scene(
        self,
        painter: QPainter,
        w: float,
        h: float,
        accent: QColor,
        *,
        is_export: bool,
    ) -> None:
        left_x, left_y = w - 154.0, h * 0.5 - 13.0
        right_x, right_y = w - 60.0, h * 0.5 - 15.0

        # Source & destination glass folders (padlock emblem marks the vault side)
        if is_export:
            self._draw_glass_folder(painter, left_x, left_y, 28.0, 26.0, QColor(140, 190, 235), alpha=155, locked=True)
            self._draw_glass_folder(painter, right_x, right_y, 34.0, 30.0, accent, alpha=168, locked=False)
        else:
            self._draw_glass_folder(painter, left_x, left_y, 28.0, 26.0, QColor(220, 232, 245), alpha=118, locked=False)
            self._draw_glass_folder(painter, right_x, right_y, 34.0, 30.0, accent, alpha=172, locked=True)

        if self._animated:
            for i in range(3):
                t = (self._phase + i / 3.0) % 1.0
                if t < 0.16:
                    opacity = t / 0.16
                elif t > 0.80:
                    opacity = max(0.0, (1.0 - t) / 0.20)
                else:
                    opacity = 1.0
                eased = t * t * (3.0 - 2.0 * t)
                px = (w - 136.0) + eased * 82.0
                py = (h * 0.5 - 11.5) - math.sin(t * math.pi) * 7.5
                tilt = -4.5 + eased * 9.0
                scale = 0.86 + math.sin(t * math.pi) * 0.18
                self._draw_flying_sheet(painter, px, py, 19.0 * scale, 23.0 * scale, tilt, opacity, accent)

                # Classic Vista/7 4-point arrival glint on destination folder
                if 0.72 <= t <= 0.96:
                    gt = (t - 0.72) / 0.24
                    ga = math.sin(gt * math.pi)
                    self._draw_sparkle(painter, QPointF(right_x + 26.0, right_y + 8.0), 7.5 * ga, ga)

    def _paint_integrity_scene(self, painter: QPainter, w: float, h: float, accent: QColor) -> None:
        cx, cy = w - 82.0, h * 0.50
        shield = QPainterPath()
        shield.moveTo(cx, cy - 20.0)
        shield.lineTo(cx + 19.0, cy - 12.0)
        shield.cubicTo(cx + 19.0, cy + 4.0, cx + 11.0, cy + 15.0, cx, cy + 20.5)
        shield.cubicTo(cx - 11.0, cy + 15.0, cx - 19.0, cy + 4.0, cx - 19.0, cy - 12.0)
        shield.closeSubpath()

        s_grad = QLinearGradient(cx - 18, cy - 20, cx + 18, cy + 20)
        s_grad.setColorAt(0.0, QColor(255, 255, 255, 165))
        s_grad.setColorAt(0.55, QColor(accent.red(), accent.green(), accent.blue(), 125))
        s_grad.setColorAt(1.0, QColor(accent.red(), accent.green(), accent.blue(), 180))
        painter.setBrush(s_grad)
        painter.setPen(QPen(QColor(255, 255, 255, 220), 1.3))
        painter.drawPath(shield)

        # Animated soft scan line sweeping vertically inside the shield
        if self._animated:
            scan_y = (cy - 18.0) + (0.5 - 0.5 * math.cos(self._phase * 2.0 * math.pi)) * 36.0
            painter.save()
            painter.setClipPath(shield)
            scan_grad = QLinearGradient(cx, scan_y - 7.0, cx, scan_y + 7.0)
            scan_grad.setColorAt(0.0, QColor(255, 255, 255, 0))
            scan_grad.setColorAt(0.5, QColor(255, 255, 255, 175))
            scan_grad.setColorAt(1.0, QColor(255, 255, 255, 0))
            painter.fillRect(QRectF(cx - 22.0, scan_y - 7.0, 44.0, 14.0), scan_grad)
            painter.restore()

        # Subtle checkmark inside shield
        check = QPainterPath()
        check.moveTo(cx - 7.5, cy + 0.5)
        check.lineTo(cx - 2.0, cy + 6.0)
        check.lineTo(cx + 8.5, cy - 5.5)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QPen(QColor(255, 255, 255, 235), 2.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPath(check)

    def _paint_delete_scene(self, painter: QPainter, w: float, h: float, accent: QColor) -> None:
        base_x = w - 66.0
        # Translucent dissolving sheets drifting gently right & downward
        if self._animated:
            for i in range(3):
                t = (self._phase + i / 3.0) % 1.0
                fade = math.sin(t * math.pi)
                px = base_x - 76.0 + t * 62.0
                py = 11.0 + t * 24.0
                scale = 1.0 - t * 0.34
                self._draw_flying_sheet(painter, px, py, 20.0 * scale, 24.0 * scale, t * 14.0, fade * 0.9, accent)
            # Soft dissolving glass sparks
            for i in range(4):
                st = (self._phase * 1.2 + i * 0.27) % 1.0
                sa = math.sin(st * math.pi) * 0.85
                sx = base_x - 16.0 + math.sin(i * 2.1 + st * 4.0) * 16.0
                sy = 42.0 - st * 26.0
                self._draw_sparkle(painter, QPointF(sx, sy), 4.5 * sa, sa)
        # Subtle glass target folder edge
        self._draw_glass_folder(painter, base_x, h * 0.5 - 12.0, 32.0, 26.0, accent, alpha=130, locked=False)

    def _paint_rotate_scene(self, painter: QPainter, w: float, h: float, accent: QColor) -> None:
        cx, cy = w - 76.0, h * 0.50
        # Orbiting golden/silver glass ring
        if self._animated:
            angle = self._phase * 360.0
            painter.save()
            painter.translate(cx, cy)
            painter.rotate(angle)
            arc_rect = QRectF(-24.0, -24.0, 48.0, 48.0)
            pen = QPen(QColor(accent.red(), accent.green(), accent.blue(), 195), 2.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawArc(arc_rect, 20 * 16, 115 * 16)
            painter.setPen(QPen(QColor(255, 255, 255, 195), 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawArc(arc_rect, 200 * 16, 115 * 16)
            painter.restore()
        self._draw_glass_folder(painter, cx - 15.0, cy - 13.0, 30.0, 26.0, accent, alpha=170, locked=True)

    @staticmethod
    def _draw_sparkle(painter: QPainter, center: QPointF, radius: float, opacity: float) -> None:
        if radius <= 0.3 or opacity <= 0.02:
            return
        cx, cy = center.x(), center.y()
        inner = radius * 0.24
        pts = QPolygonF([
            QPointF(cx, cy - radius),
            QPointF(cx + inner, cy - inner),
            QPointF(cx + radius, cy),
            QPointF(cx + inner, cy + inner),
            QPointF(cx, cy + radius),
            QPointF(cx - inner, cy + inner),
            QPointF(cx - radius, cy),
            QPointF(cx - inner, cy - inner),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(255, 255, 255, int(235 * opacity)))
        painter.drawPolygon(pts)

    @staticmethod
    def _draw_glass_folder(
        painter: QPainter,
        x: float,
        y: float,
        w: float,
        h: float,
        tint: QColor,
        *,
        alpha: int = 140,
        locked: bool = False,
    ) -> None:
        back = QPolygonF([
            QPointF(x, y + 3),
            QPointF(x + w * 0.36, y + 3),
            QPointF(x + w * 0.48, y + 7),
            QPointF(x + w, y + 7),
            QPointF(x + w, y + h),
            QPointF(x, y + h),
        ])
        back_col = QColor(tint)
        back_col.setAlpha(int(alpha * 0.48))
        painter.setBrush(back_col)
        painter.setPen(QPen(QColor(255, 255, 255, int(alpha * 0.72)), 1.0))
        painter.drawPolygon(back)

        front_grad = QLinearGradient(x, y + 9, x + w, y + h)
        front_grad.setColorAt(0.0, QColor(255, 255, 255, int(alpha * 0.65)))
        front_grad.setColorAt(1.0, QColor(tint.red(), tint.green(), tint.blue(), int(alpha * 0.45)))
        front = QPolygonF([
            QPointF(x + 2, y + 10),
            QPointF(x + w - 2, y + 8),
            QPointF(x + w, y + h),
            QPointF(x, y + h),
        ])
        painter.setBrush(front_grad)
        painter.setPen(QPen(QColor(255, 255, 255, int(alpha * 0.88)), 1.0))
        painter.drawPolygon(front)

        if locked:
            lx = x + w * 0.5 - 4.0
            ly = y + h * 0.56
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor(255, 255, 255, 225), 1.3))
            painter.drawArc(QRectF(lx + 1.5, ly - 4.2, 5.0, 5.5), 0, 180 * 16)
            painter.setBrush(QColor(255, 255, 255, 225))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(QRectF(lx, ly, 8.0, 6.2), 1.4, 1.4)

    @staticmethod
    def _draw_flying_sheet(
        painter: QPainter,
        x: float,
        y: float,
        w: float,
        h: float,
        tilt: float,
        opacity: float,
        accent: QColor,
    ) -> None:
        if opacity <= 0.02:
            return
        poly = QPolygonF([
            QPointF(x, y + 1.5),
            QPointF(x + w, y + tilt * 0.25),
            QPointF(x + w - 2.0, y + h + tilt * 0.25),
            QPointF(x - 2.0, y + h + 1.5),
        ])
        grad = QLinearGradient(x, y, x + w, y + h)
        grad.setColorAt(0.0, QColor(255, 255, 255, int(238 * opacity)))
        grad.setColorAt(0.55, QColor(232, 244, 255, int(208 * opacity)))
        grad.setColorAt(1.0, QColor(accent.red(), accent.green(), accent.blue(), int(175 * opacity)))
        painter.setBrush(grad)
        painter.setPen(QPen(QColor(255, 255, 255, int(232 * opacity)), 1.0))
        painter.drawPolygon(poly)

        line_pen = QPen(QColor(120, 150, 180, int(125 * opacity)), 1.2)
        painter.setPen(line_pen)
        painter.drawLine(QPointF(x + 3.0, y + h * 0.34), QPointF(x + w - 4.0, y + h * 0.32))
        painter.drawLine(QPointF(x + 2.4, y + h * 0.56), QPointF(x + w - 6.0, y + h * 0.54))


class OperationProgressDialog(QDialog):
    """Vista/7-inspired progress dialog with animated SafeBox gradient banner."""

    canceled = Signal()

    def __init__(
        self,
        title: str,
        init_text: str,
        maximum: int = 100,
        parent: QWidget | None = None,
        *,
        kind: str = "encrypt",
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setWindowIcon(get_app_icon())
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setMinimumWidth(620)
        self._programmatic_close = False
        self._cancel_emitted = False

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self._banner = OperationBannerWidget(title, kind=kind, animated=True)
        root.addWidget(self._banner)

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(24, 20, 24, 20)
        body_layout.setSpacing(14)

        self._label = QLabel(init_text)
        self._label.setTextFormat(Qt.TextFormat.PlainText)
        self._label.setWordWrap(True)
        self._label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._label.setMinimumHeight(76)
        body_layout.addWidget(self._label, 1)

        self._bar = QProgressBar()
        self._bar.setMinimum(0)
        self._bar.setMaximum(max(1, maximum))
        self._bar.setValue(0)
        self._bar.setTextVisible(True)
        self._bar.setFixedHeight(18)
        body_layout.addWidget(self._bar)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self._cancel_btn = QPushButton(tr("common.cancel"))
        self._cancel_btn.setObjectName("SecondaryButton")
        self._cancel_btn.clicked.connect(self._on_cancel_clicked)
        btn_row.addWidget(self._cancel_btn)
        body_layout.addLayout(btn_row)

        root.addWidget(body)

    def setMaximum(self, maximum: int) -> None:
        self._bar.setMaximum(max(1, maximum))

    def setValue(self, value: int) -> None:
        self._bar.setValue(max(0, min(value, self._bar.maximum())))

    def setLabelText(self, text: str) -> None:
        self._label.setText(text)

    def labelText(self) -> str:
        return self._label.text()

    def maximum(self) -> int:
        return self._bar.maximum()

    def value(self) -> int:
        return self._bar.value()

    def close(self) -> bool:
        self._programmatic_close = True
        self._banner.stop_animation()
        return super().close()

    def _emit_cancel_once(self) -> None:
        if not self._cancel_emitted:
            self._cancel_emitted = True
            self._cancel_btn.setEnabled(False)
            self.canceled.emit()

    def _on_cancel_clicked(self) -> None:
        self._emit_cancel_once()

    def reject(self) -> None:
        if not self._programmatic_close:
            self._emit_cancel_once()
        else:
            super().reject()

    def closeEvent(self, event) -> None:
        self._banner.stop_animation()
        if not self._programmatic_close:
            self._emit_cancel_once()
            event.ignore()
            return
        super().closeEvent(event)
