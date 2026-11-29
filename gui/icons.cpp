#include "gui/icons.hpp"
#include "gui/theme.hpp"

#include <QApplication>
#include <QIconEngine>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPixmap>

#include <cmath>

namespace ce::gui {

namespace {

constexpr qreal kStroke = 1.8;   // in grid units (a 24-unit square)

QColor toneColor(IconTone tone, QIcon::Mode mode) {
    const bool dark = isDarkTheme();
    const QPalette palette = QApplication::palette();
    const bool disabled = mode == QIcon::Disabled;
    QColor color;
    switch (tone) {
        case IconTone::Text:
            return palette.color(disabled ? QPalette::Disabled : QPalette::Active, QPalette::WindowText);
        case IconTone::OnAccent:
            return disabled ? palette.color(QPalette::Disabled, QPalette::ButtonText)
                            : QColor(dark ? "#1e1e2e" : "#ffffff");
        case IconTone::Accent:  color = QColor(dark ? "#89b4fa" : "#2f6fed"); break;
        case IconTone::Success: color = QColor(dark ? "#a6e3a1" : "#1f9d55"); break;
        case IconTone::Danger:  color = QColor(dark ? "#f38ba8" : "#d6336c"); break;
    }
    if (disabled) {
        // Halfway to the disabled text colour: still recognisably the signal
        // colour, but clearly off.
        const QColor off = palette.color(QPalette::Disabled, QPalette::WindowText);
        color = QColor((color.red() + off.red()) / 2, (color.green() + off.green()) / 2,
                       (color.blue() + off.blue()) / 2);
    }
    return color;
}

void arrowHead(QPainterPath& path, QPointF tip, qreal angleDegrees, qreal length = 4.2) {
    // Two strokes leaving the tip at +-45 degrees around the reverse direction.
    const qreal back = (angleDegrees + 180.0) * M_PI / 180.0;
    for (qreal spread : {-45.0, 45.0}) {
        const qreal a = back + spread * M_PI / 180.0;
        path.moveTo(tip);
        path.lineTo(tip.x() + length * std::cos(a), tip.y() + length * std::sin(a));
    }
}

void drawGlyph(QPainter& p, IconId id, const QColor& color) {
    QPen pen(color, kStroke, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    QPainterPath path;
    auto filledDot = [&](QPointF c, qreal r) {
        p.save();
        p.setPen(Qt::NoPen);
        p.setBrush(color);
        p.drawEllipse(c, r, r);
        p.restore();
    };
    switch (id) {
        case IconId::Process: {
            p.drawRoundedRect(QRectF(3, 4, 18, 16), 2.6, 2.6);
            p.drawLine(QPointF(3, 8.2), QPointF(21, 8.2));
            const QPointF c(12, 14.2);
            p.drawEllipse(c, 3.2, 3.2);
            p.drawLine(QPointF(c.x(), c.y() - 5.6), QPointF(c.x(), c.y() - 4.4));
            p.drawLine(QPointF(c.x(), c.y() + 4.4), QPointF(c.x(), c.y() + 5.2));
            p.drawLine(QPointF(c.x() - 5.8, c.y()), QPointF(c.x() - 4.4, c.y()));
            p.drawLine(QPointF(c.x() + 4.4, c.y()), QPointF(c.x() + 5.8, c.y()));
            filledDot(c, 1.1);
            return;
        }
        case IconId::MemoryView: {
            p.drawRoundedRect(QRectF(6, 6, 12, 12), 2, 2);
            p.drawRoundedRect(QRectF(9.5, 9.5, 5, 5), 0.8, 0.8);
            for (qreal at : {9.5, 14.5}) {
                path.moveTo(at, 2.8); path.lineTo(at, 6);
                path.moveTo(at, 18); path.lineTo(at, 21.2);
                path.moveTo(2.8, at); path.lineTo(6, at);
                path.moveTo(18, at); path.lineTo(21.2, at);
            }
            break;
        }
        case IconId::AddAddress:
            path.moveTo(3.5, 6); path.lineTo(17, 6);
            path.moveTo(3.5, 11); path.lineTo(12, 11);
            path.moveTo(3.5, 16); path.lineTo(9.5, 16);
            path.moveTo(17, 11.5); path.lineTo(17, 20.5);
            path.moveTo(12.5, 16); path.lineTo(21.5, 16);
            break;
        case IconId::Scan:
            p.drawEllipse(QPointF(10.5, 10.5), 6.2, 6.2);
            path.moveTo(15.2, 15.2); path.lineTo(20.5, 20.5);
            break;
        case IconId::NextScan:
            path.moveTo(4, 5); path.lineTo(20, 5); path.lineTo(14, 12.2);
            path.lineTo(14, 19); path.lineTo(10, 17.2); path.lineTo(10, 12.2); path.closeSubpath();
            break;
        case IconId::Undo:
            path.moveTo(4.5, 9); path.lineTo(15, 9);
            path.arcTo(QRectF(10, 9, 10, 10), 90, -180);
            path.lineTo(9, 19);
            arrowHead(path, QPointF(4.5, 9), 180);
            break;
        case IconId::Settings:
            path.moveTo(4, 6); path.lineTo(20, 6);
            path.moveTo(4, 12); path.lineTo(20, 12);
            path.moveTo(4, 18); path.lineTo(20, 18);
            p.drawPath(path);
            for (QPointF knob : {QPointF(9, 6), QPointF(15.5, 12), QPointF(7.5, 18)}) {
                p.save();
                p.setBrush(QApplication::palette().color(QPalette::Window));
                p.drawEllipse(knob, 2.2, 2.2);
                p.restore();
            }
            return;
        case IconId::Extras:
            p.drawRoundedRect(QRectF(4, 4, 7, 7), 1.6, 1.6);
            p.drawRoundedRect(QRectF(13, 4, 7, 7), 1.6, 1.6);
            p.drawRoundedRect(QRectF(4, 13, 7, 7), 1.6, 1.6);
            path.moveTo(16.5, 13.5); path.lineTo(16.5, 19.5);
            path.moveTo(13.5, 16.5); path.lineTo(19.5, 16.5);
            break;
        case IconId::Back:
            path.moveTo(14.5, 5.5); path.lineTo(8, 12); path.lineTo(14.5, 18.5);
            break;
        case IconId::Forward:
            path.moveTo(9.5, 5.5); path.lineTo(16, 12); path.lineTo(9.5, 18.5);
            break;
        case IconId::Go:
            path.moveTo(4.5, 12); path.lineTo(19, 12);
            arrowHead(path, QPointF(19, 12), 0, 6);
            break;
        case IconId::Refresh: {
            // A circle open at the upper right, with the head at the start of the
            // arc pointing on clockwise.
            const QRectF ring(5, 5, 14, 14);
            path.arcMoveTo(ring, 55);
            path.arcTo(ring, 55, 285);
            const qreal t = 55 * M_PI / 180;
            arrowHead(path, QPointF(12 + 7 * std::cos(t), 12 - 7 * std::sin(t)), 35, 4);
            break;
        }
        case IconId::Bookmark:
            path.moveTo(6.5, 3.5); path.lineTo(17.5, 3.5); path.lineTo(17.5, 20.5);
            path.lineTo(12, 16); path.lineTo(6.5, 20.5); path.closeSubpath();
            break;
        case IconId::Breakpoint:
            filledDot(QPointF(12, 12), 6);
            return;
        case IconId::Run:
            p.save();
            p.setBrush(color);
            path.moveTo(7.5, 5); path.lineTo(19, 12); path.lineTo(7.5, 19); path.closeSubpath();
            p.drawPath(path);
            p.restore();
            return;
        case IconId::Pause:
            path.moveTo(8.5, 5.5); path.lineTo(8.5, 18.5);
            path.moveTo(15.5, 5.5); path.lineTo(15.5, 18.5);
            break;
        case IconId::StepInto:
            path.moveTo(12, 3.5); path.lineTo(12, 14.5);
            arrowHead(path, QPointF(12, 14.5), 90, 5);
            p.drawPath(path);
            filledDot(QPointF(12, 19.8), 1.9);
            return;
        case IconId::StepOver:
            path.moveTo(4.5, 14);
            path.cubicTo(QPointF(5, 5.5), QPointF(17.5, 4.5), QPointF(18.5, 13.5));
            arrowHead(path, QPointF(18.5, 13.5), 80, 4.6);
            p.drawPath(path);
            filledDot(QPointF(11.5, 19.5), 1.9);
            return;
        case IconId::StepOut:
            path.moveTo(12, 15); path.lineTo(12, 4);
            arrowHead(path, QPointF(12, 4), -90, 5);
            p.drawPath(path);
            filledDot(QPointF(12, 19.8), 1.9);
            return;
        case IconId::RunToCursor:
            p.save();
            p.setBrush(color);
            path.moveTo(5, 6); path.lineTo(13.5, 12); path.lineTo(5, 18); path.closeSubpath();
            p.drawPath(path);
            p.restore();
            p.drawLine(QPointF(18, 5), QPointF(18, 19));
            return;
        case IconId::Debugger:
            p.drawEllipse(QRectF(7.5, 8.5, 9, 12));
            p.drawArc(QRectF(9, 4, 6, 6), 0, 180 * 16);
            path.moveTo(12, 10.5); path.lineTo(12, 20.5);
            for (qreal sign : {-1.0, 1.0}) {
                const qreal x0 = 12 + sign * 4.5, x1 = 12 + sign * 8.5;
                path.moveTo(x0, 12); path.lineTo(x1, 10);
                path.moveTo(x0, 15); path.lineTo(x1, 15);
                path.moveTo(x0, 18); path.lineTo(x1, 20);
            }
            break;
        case IconId::Stop:
            p.save();
            p.setBrush(color);
            p.drawRoundedRect(QRectF(6.5, 6.5, 11, 11), 2, 2);
            p.restore();
            return;
        case IconId::Check:
            path.moveTo(4.5, 12.5); path.lineTo(9.5, 17.5); path.lineTo(19.5, 6.5);
            break;
        case IconId::Open:
            path.moveTo(3.5, 18.5); path.lineTo(3.5, 6.5); path.lineTo(9, 6.5); path.lineTo(11, 8.8);
            path.lineTo(19, 8.8); path.lineTo(19, 11);
            path.moveTo(3.5, 18.5); path.lineTo(6.2, 11.5); path.lineTo(21.5, 11.5); path.lineTo(18.8, 18.5);
            path.closeSubpath();
            break;
        case IconId::Save:
            path.moveTo(5.5, 4); path.lineTo(16.5, 4); path.lineTo(20, 7.5); path.lineTo(20, 18.5);
            path.quadTo(20, 20, 18.5, 20); path.lineTo(5.5, 20); path.quadTo(4, 20, 4, 18.5);
            path.lineTo(4, 5.5); path.quadTo(4, 4, 5.5, 4);
            path.moveTo(8, 4); path.lineTo(8, 8.5); path.lineTo(15, 8.5); path.lineTo(15, 4);
            path.addRoundedRect(QRectF(7.5, 13, 9, 7), 1, 1);
            break;
        case IconId::Template:
            path.moveTo(4.5, 19.5); path.lineTo(14.5, 9.5);
            path.moveTo(13, 8); path.lineTo(16, 11);
            // Sparkles.
            path.moveTo(18, 3.5); path.lineTo(18, 7.5); path.moveTo(16, 5.5); path.lineTo(20, 5.5);
            path.moveTo(9, 3.5); path.lineTo(9, 6); path.moveTo(7.75, 4.75); path.lineTo(10.25, 4.75);
            path.moveTo(19.5, 13); path.lineTo(19.5, 15.5); path.moveTo(18.25, 14.25); path.lineTo(20.75, 14.25);
            break;
        case IconId::Update:
            p.drawEllipse(QPointF(12, 12), 8.5, 8.5);
            path.moveTo(12, 7); path.lineTo(12, 16);
            arrowHead(path, QPointF(12, 16), 90, 4.2);
            break;
        case IconId::Info:
            p.drawEllipse(QPointF(12, 12), 8.5, 8.5);
            path.moveTo(12, 11); path.lineTo(12, 16.5);
            p.drawPath(path);
            filledDot(QPointF(12, 7.8), 1.2);
            return;
        case IconId::Help:
            p.drawEllipse(QPointF(12, 12), 8.5, 8.5);
            path.moveTo(9.4, 9.6);
            path.cubicTo(QPointF(9.4, 6.4), QPointF(14.8, 6.4), QPointF(14.6, 9.6));
            path.cubicTo(QPointF(14.4, 11.6), QPointF(12, 11.6), QPointF(12, 13.8));
            p.drawPath(path);
            filledDot(QPointF(12, 16.8), 1.15);
            return;
    }
    p.drawPath(path);
}

class LineIconEngine : public QIconEngine {
public:
    LineIconEngine(IconId id, IconTone tone) : id_(id), tone_(tone) {}
    void paint(QPainter* painter, const QRect& rect, QIcon::Mode mode, QIcon::State) override {
        paintIcon(*painter, QRectF(rect), id_, toneColor(tone_, mode));
    }
    // Qt asks for device pixels and sets the scale itself; QIconEngine's own
    // scaledPixmap() forwards here at the right size on every Qt 6 release.
    QPixmap pixmap(const QSize& size, QIcon::Mode mode, QIcon::State state) override {
        QPixmap pm(size);
        pm.fill(Qt::transparent);
        QPainter p(&pm);
        paint(&p, QRect(QPoint(0, 0), size), mode, state);
        return pm;
    }
    QIconEngine* clone() const override { return new LineIconEngine(id_, tone_); }
    QString key() const override { return QStringLiteral("ce-line-icon"); }
private:
    IconId id_;
    IconTone tone_;
};

} // namespace

void paintIcon(QPainter& painter, const QRectF& rect, IconId id, const QColor& color) {
    painter.save();
    painter.setRenderHint(QPainter::Antialiasing);
    // Square and centred, whatever shape the target rectangle has.
    const qreal side = std::min(rect.width(), rect.height());
    painter.translate(rect.x() + (rect.width() - side) / 2, rect.y() + (rect.height() - side) / 2);
    painter.scale(side / 24.0, side / 24.0);
    drawGlyph(painter, id, color);
    painter.restore();
}

QIcon icon(IconId id, IconTone tone) { return QIcon(new LineIconEngine(id, tone)); }

} // namespace ce::gui
