#include "gui/icons.hpp"
#include "gui/theme.hpp"

#include <QApplication>
#include <QIconEngine>
#include <QImage>
#include <QLinearGradient>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPixmap>

#include <array>
#include <cmath>
#include <string_view>
#include <vector>

namespace ce::gui {

namespace {

// One icon per IconId, in the same order. An icon is layers separated by '|',
// drawn in order: "<paint>[:<width>[f]] <path>".
//   paint  a hue (blue teal green amber red purple slate), with '-' for its
//          light tint or '+' for its deep shade; "white"; or "cut", which
//          erases a gap around a badge so it reads on any background.
//   width  draws the outline with that width; with 'f' it also fills, which
//          rounds the corners of the shape.
//   path   M, L, C and Z as in SVG (absolute), plus
//          O cx cy r          circle          E cx cy rx ry      ellipse
//          R x y w h r        rounded rect    A cx cy r from by  arc, degrees
//          S cx cy r waist    four-point star
//          G cx cy outer inner teeth          gear
constexpr const char* kIcons[] = {
    /* Process */
    "blue R2.5 3.5 19 14 2.6|"
    "blue- R4.5 7.4 15 8 1|"
    "white O5.6 5.5 .75 O7.9 5.5 .75|"
    "cut O16.6 16.4 6.1|"
    "amber:2.1 O16.6 16.4 3.7 M16.6 10.9 L16.6 13.6 M16.6 19.2 L16.6 21.9 M11.1 16.4 L13.8 16.4 M19.4 16.4 L22.1 16.4|"
    "red O16.6 16.4 1.3",
    /* MemoryView */
    "slate:1.9 M8 2.6 L8 21.4 M12 2.6 L12 21.4 M16 2.6 L16 21.4 M2.6 8 L21.4 8 M2.6 12 L21.4 12 M2.6 16 L21.4 16|"
    "purple R5 5 14 14 2.8|"
    "purple- R8.8 8.8 6.4 6.4 1.3",
    /* AddAddress */
    "slate R2.5 4 17 3.4 1.5|"
    "slate- R2.5 9.6 17 3.4 1.5|"
    "slate R2.5 15.2 11 3.4 1.5|"
    "cut O17 16.6 6.4|"
    "green O17 16.6 5.2|"
    "white:2 M17 13.9 L17 19.3 M14.3 16.6 L19.7 16.6",
    /* Scan */
    "amber:4 M15.8 15.8 L20 20|"
    "blue- O10 10 6.4|"
    "blue:2.6 O10 10 6.4|"
    "white:1.6 A10 10 3.6 110 60",
    /* NextScan */
    "teal:1.8f M3.6 4 L20.4 4 L14.2 11.6 L14.2 17.6 L9.8 20.2 L9.8 11.6 Z|"
    "teal-:1.7 M6.4 6.2 L17.6 6.2",
    /* Undo */
    "amber:2.9 M6.5 8.6 L14.6 8.6 C22 8.6 22 19 14.6 19 L9.4 19|"
    "amber:1.6f M8.4 3.8 L8.4 13.4 L3 8.6 Z",
    /* Settings */
    "slate G12 12 10 7.4 8|"
    "white O12 12 3.5|"
    "slate+ O12 12 1.9",
    /* Extras */
    "amber M4.6 2.8 L19.4 2.8 C20.4 2.8 21.2 3.6 21.2 4.6 L21.2 14.6 L14.6 21.2 L4.6 21.2 C3.6 21.2 2.8 20.4 2.8 19.4 L2.8 4.6 C2.8 3.6 3.6 2.8 4.6 2.8 Z|"
    "amber- M21.2 14.6 L16.4 14.6 C15.4 14.6 14.6 15.4 14.6 16.4 L14.6 21.2 Z|"
    "white:1.8 M6.8 7.6 L17.2 7.6 M6.8 11.4 L17.2 11.4 M6.8 15.2 L11.2 15.2",
    /* Back */
    "blue:3 M20 12 L7 12|"
    "blue:3 M11.4 5.4 L4.8 12 L11.4 18.6",
    /* Forward */
    "blue:3 M4 12 L17 12|"
    "blue:3 M12.6 5.4 L19.2 12 L12.6 18.6",
    /* Go */
    "green O12 12 9.6|"
    "white:2.3 M7.2 12 L16 12 M12.6 8 L16.6 12 L12.6 16",
    /* Refresh */
    "teal:2.7 A12 12 7.4 150 -118 A12 12 7.4 -30 -118|"
    "teal:1.4f M19.8 3.6 L20.4 10.4 L14 8.6 Z M4.2 20.4 L3.6 13.6 L10 15.4 Z",
    /* Bookmark */
    "red:1.6f M6.6 3.4 L17.4 3.4 L17.4 20.4 L12 16.2 L6.6 20.4 Z|"
    "red- R6.6 3.2 10.8 2.6 1",
    /* Breakpoint */
    "red O12 12 8.4|"
    "red-:1.7 A12 12 5.4 100 70",
    /* Run */
    "green:2.4f M7 4.6 L19.4 12 L7 19.4 Z",
    /* Pause */
    "amber R5.2 4 4.8 16 1.7 R14 4 4.8 16 1.7",
    /* Stop */
    "red R4.6 4.6 14.8 14.8 3",
    /* StepInto */
    "blue:2.8 M12 3.4 L12 11|"
    "blue:1.6f M6.6 9.6 L17.4 9.6 L12 15.6 Z|"
    "slate R4 18.6 16 3.2 1.6",
    /* StepOver */
    "blue:2.8 M4 13.6 C4.4 4.6 13.6 2.6 17 8.6|"
    "blue:1.6f M12.4 9.6 L20.8 5.6 L20.2 14.4 Z|"
    "slate R4 18.6 16 3.2 1.6",
    /* StepOut */
    "blue:2.8 M12 15.4 L12 8|"
    "blue:1.6f M6.6 9 L17.4 9 L12 3 Z|"
    "slate R4 18.6 16 3.2 1.6",
    /* RunToCursor */
    "green:2.2f M4 5.4 L13.4 12 L4 18.6 Z|"
    "slate:2.3 M18.8 4.4 L18.8 19.6 M16.6 3.6 L21 3.6 M16.6 20.4 L21 20.4",
    /* Debugger */
    "slate:1.9 M7 10 L2.8 7.8 M6.4 14 L2 14 M7 17.6 L3.4 20.4 M17 10 L21.2 7.8 M17.6 14 L22 14 M17 17.6 L20.6 20.4|"
    "slate+ O12 6.6 4|"
    "red E12 14 6.2 7.6|"
    "slate+:1.5 M12 7.4 L12 21|"
    "slate+ O9 12.6 1.25 O15 12.6 1.25 O9.4 17 1.15 O14.6 17 1.15",
    /* Check */
    "green O12 12 9.6|"
    "white:2.6 M7.4 12.4 L10.7 15.7 L16.8 8.9",
    /* Open */
    "amber+ M2.6 6 C2.6 4.9 3.4 4.2 4.4 4.2 L9 4.2 L11.4 6.6 L18.6 6.6 C19.6 6.6 20.4 7.4 20.4 8.4 L20.4 18 L2.6 18 Z|"
    "white R5.4 8.4 12 6 .8|"
    "amber M5.6 10.6 L21.4 10.6 C22.4 10.6 22.9 11.4 22.6 12.3 L20.6 18.6 C20.4 19.4 19.7 19.8 19 19.8 L4 19.8 C3 19.8 2.4 19 2.7 18.1 L4.4 11.6 C4.6 11 5 10.6 5.6 10.6 Z",
    /* Save */
    "blue M4.8 2.8 L16.6 2.8 L21.2 7.4 L21.2 19.2 C21.2 20.4 20.4 21.2 19.2 21.2 L4.8 21.2 C3.6 21.2 2.8 20.4 2.8 19.2 L2.8 4.8 C2.8 3.6 3.6 2.8 4.8 2.8 Z|"
    "blue- R7 2.8 8.6 6 .8|"
    "blue+ R12.2 4 2 3.6 .6|"
    "white R6 12.4 12 8.8 1.2|"
    "slate:1.4 M8.4 15.2 L15.6 15.2 M8.4 18 L13.4 18",
    /* Template */
    "purple:3.6 M4.6 19.4 L13.6 10.4|"
    "white:3.6 M12.4 11.6 L13.6 10.4|"
    "amber S17.4 6.6 4.8 1.5 S7.4 6 3.2 1 S19.4 16 3 .95",
    /* Update */
    "green O12 12 9.6|"
    "white:2.3 M12 6.6 L12 15.6 M8 12 L12 16.2 L16 12",
    /* Info */
    "blue O12 12 9.6|"
    "white O12 7.3 1.45|"
    "white:2.5 M12 11.2 L12 17",
    /* Help */
    "purple O12 12 9.6|"
    "white:2.2 M8.9 9.5 C8.9 5.6 15.2 5.6 15.1 9.5 C15 11.7 12 11.8 12 14.1|"
    "white O12 17.4 1.35",
    /* Warning */
    "amber:2.6f M12 3.8 L21 19.6 L3 19.6 Z|"
    "white:2.4 M12 9 L12 13.8|"
    "white O12 17.4 1.35",
    /* Error */
    "red O12 12 9.6|"
    "white:2.5 M8.4 8.4 L15.6 15.6 M15.6 8.4 L8.4 15.6",
    /* PointerScan */
    "slate:2 M6.4 6 L12 6 C15 6 15 12 12 12 L10.6 12 M12 12 C8 12 8 18 12 18 L15 18|"
    "blue O5.4 6 3.3|"
    "purple O12.4 12 3.3|"
    "green O18 18 3.6|"
    "white O18 18 1.3",
    /* Structure */
    "slate:1.8 M7 7 L7 18.4 L13 18.4 M7 12 L13 12|"
    "blue R3 2.8 11 5.2 1.6|"
    "teal R12 9.6 9.4 4.8 1.5|"
    "green R12 16.2 9.4 4.8 1.5",
    /* Lua */
    "blue O11 13 8.6|"
    "white O14.2 9.8 2.7|"
    "blue O20 4.2 2.5",
    /* Code */
    "slate+ R2.4 3.6 19.2 16.8 3|"
    "teal-:2 M8.6 8.4 L5.4 12 L8.6 15.6 M15.4 8.4 L18.6 12 L15.4 15.6|"
    "amber:1.9 M13.1 7.6 L10.9 16.4",
    /* Speed */
    "blue A12 14 10 180 -180 Z|"
    "blue O3.4 14.2 1.4 O20.6 14.2 1.4|"
    "white:1.5 M5.4 13 L7 13 M7.6 8.4 L8.7 9.5 M12 6.4 L12 8 M18.6 13 L17 13|"
    "amber:2.4 M12 14 L16.4 8.8|"
    "slate+ O12 14 2.4",
    /* Network */
    "blue O12 12 9.4|"
    "blue-:1.5 E12 12 4.2 9.4 M2.8 12 L21.2 12 M4.4 7.2 L19.6 7.2 M4.4 16.8 L19.6 16.8",
    /* Keyboard */
    "slate R1.8 5.4 20.4 13.2 2.6|"
    "white R4.4 8 2.6 2.4 .6 R8.2 8 2.6 2.4 .6 R12 8 2.6 2.4 .6 R15.8 8 3.8 2.4 .6 R4.4 11.6 3.8 2.4 .6 R9.4 11.6 2.6 2.4 .6 R13.2 11.6 2.6 2.4 .6 R17 11.6 2.6 2.4 .6|"
    "amber R7 15 10 1.8 .8",
    /* Display */
    "slate R9.6 17 4.8 4 .4|"
    "slate+ R6.6 19.6 10.8 2 1|"
    "blue R2 3 20 14.4 2.4|"
    "blue- R4.2 5.2 15.6 10 .9|"
    "purple:1.6 M7 12.4 L10 8.8 L12.6 11.4 L17 7.8",
    /* Language */
    "teal M4.6 3 L19.4 3 C20.9 3 22 4.1 22 5.6 L22 14.4 C22 15.9 20.9 17 19.4 17 L11.6 17 L6.6 21.6 L6.6 17 L4.6 17 C3.1 17 2 15.9 2 14.4 L2 5.6 C2 4.1 3.1 3 4.6 3 Z|"
    "white:1.9 M8.4 13.4 L12 6.4 L15.6 13.4 M9.8 11.2 L14.2 11.2",
    /* Assistant */
    "purple S10.4 13 9.2 2.9|"
    "amber S18.6 5.6 4.4 1.35",
    /* Copy */
    "slate R8 2.6 13 14.6 2.4|"
    "cut R1.8 5.6 14.4 17 3|"
    "blue R3 6.8 12 14.6 2.4|"
    "white:1.6 M6.2 11 L11.8 11 M6.2 14.2 L11.8 14.2 M6.2 17.4 L9.6 17.4",
    /* Delete */
    "red- R4 4.4 16 3 1.3|"
    "red- R9 2.4 6 3 1.2|"
    "red M5.4 8.6 L18.6 8.6 L17.6 20 C17.5 21 16.8 21.6 15.8 21.6 L8.2 21.6 C7.2 21.6 6.5 21 6.4 20 Z|"
    "white:1.5 M9.8 11.6 L10.2 18.4 M14.2 11.6 L13.8 18.4",
    /* Edit */
    "amber M15 4.6 L19.4 9 L8.6 19.8 L3.6 20.6 L4.2 15.4 Z|"
    "red:1f M16.2 3.4 L17.2 2.6 C17.8 2.2 18.4 2.2 18.9 2.7 L21.3 5.1 C21.8 5.6 21.8 6.2 21.4 6.8 L20.6 7.8 Z|"
    "slate+ M3.9 18 L6.2 20.2 L3.2 20.9 Z",
    /* Group */
    "amber+ M2.4 5.4 C2.4 4.4 3.2 3.6 4.2 3.6 L8.8 3.6 L11.2 6 L19.8 6 C20.8 6 21.6 6.8 21.6 7.8 L21.6 11 L2.4 11 Z|"
    "amber R2.4 8.2 19.2 12.2 2",
    /* Freeze */
    "blue:2 M12 2.6 L12 21.4 M3.9 7.3 L20.1 16.7 M3.9 16.7 L20.1 7.3|"
    "blue:1.6 M9.4 4 L12 6.6 L14.6 4 M9.4 20 L12 17.4 L14.6 20 M3.4 10.6 L7 9.2 L6.2 5.4 M20.6 13.4 L17 14.8 L17.8 18.6 M3.4 13.4 L7 14.8 L6.2 18.6 M20.6 10.6 L17 9.2 L17.8 5.4",
    /* Quit */
    "red:2.7 A12 13 7.8 122 296|"
    "red:2.7 M12 3 L12 11.6",
};
static_assert(std::size(kIcons) == kIconCount);

struct Hue { const char* name; QRgb light, main, tint, deep; };
constexpr Hue kHues[] = {
    {"blue",   0xff6cb0ff, 0xff2468f2, 0xffc9e2ff, 0xff1746b8},
    {"teal",   0xff4fdcd0, 0xff0b9aa6, 0xffc8f7f0, 0xff08707c},
    {"green",  0xff5fdc8a, 0xff14a052, 0xffcdf7da, 0xff0d7a3d},
    {"amber",  0xffffcd55, 0xfff59300, 0xfffff0c4, 0xffd97a00},
    {"red",    0xffff8493, 0xffe2304f, 0xffffd9dd, 0xffb31b38},
    {"purple", 0xffb79bff, 0xff7543ee, 0xffe7deff, 0xff5527c4},
    {"slate",  0xffa3b1c9, 0xff6b7a96, 0xffd6deeb, 0xff475470},
};

struct Layer {
    QPainterPath path;
    QBrush brush;
    qreal width = 0;       // 0: filled only
    bool filled = true;
    bool cut = false;
    qreal monoOpacity = 1; // how strongly it shows in the one-colour version
};

QPainterPath parsePath(std::string_view text) {
    QPainterPath path;
    size_t at = 0;
    while (at < text.size()) {
        const char command = text[at++];
        if (command == ' ') continue;
        std::array<qreal, 6> v{};
        size_t end = at;
        while (end < text.size() && !(text[end] >= 'A' && text[end] <= 'Z')) ++end;
        int count = 0;
        const auto numbers = QByteArray(text.data() + at, qsizetype(end - at)).simplified().split(' ');
        for (const QByteArray& number : numbers)
            if (!number.isEmpty() && count < int(v.size())) v[size_t(count++)] = number.toDouble();
        at = end;
        switch (command) {
            case 'M': path.moveTo(v[0], v[1]); break;
            case 'L': path.lineTo(v[0], v[1]); break;
            case 'C': path.cubicTo(v[0], v[1], v[2], v[3], v[4], v[5]); break;
            case 'Z': path.closeSubpath(); break;
            case 'O': path.addEllipse(QPointF(v[0], v[1]), v[2], v[2]); break;
            case 'E': path.addEllipse(QPointF(v[0], v[1]), v[2], v[3]); break;
            case 'R': path.addRoundedRect(QRectF(v[0], v[1], v[2], v[3]), v[4], v[4]); break;
            case 'A': {
                const QRectF ring(v[0] - v[2], v[1] - v[2], 2 * v[2], 2 * v[2]);
                path.arcMoveTo(ring, v[3]);
                path.arcTo(ring, v[3], v[4]);
                break;
            }
            case 'S': {
                const qreal waist = v[3] * 0.72;
                path.moveTo(v[0], v[1] - v[2]);
                for (int i = 0; i < 4; ++i) {
                    const qreal tip = i * M_PI_2, middle = tip - M_PI_4;
                    path.quadTo(v[0] + waist * std::cos(middle), v[1] + waist * std::sin(middle),
                                v[0] + v[2] * std::cos(tip), v[1] + v[2] * std::sin(tip));
                }
                path.closeSubpath();
                break;
            }
            case 'G': {
                const int teeth = int(v[4]);
                QPolygonF outline;
                for (int i = 0; i < teeth; ++i)
                    for (auto [offset, radius] : {std::pair{-0.30, v[3]}, {-0.19, v[2]}, {0.19, v[2]}, {0.30, v[3]}}) {
                        const qreal angle = (i + offset) * 2 * M_PI / teeth - M_PI_2;
                        outline << QPointF(v[0] + radius * std::cos(angle), v[1] + radius * std::sin(angle));
                    }
                path.addPolygon(outline);
                path.closeSubpath();
                break;
            }
        }
    }
    return path;
}

Layer parseLayer(std::string_view text) {
    Layer layer;
    const size_t space = text.find(' ');
    std::string_view paint = text.substr(0, space);
    layer.path = parsePath(text.substr(space + 1));
    if (const size_t colon = paint.find(':'); colon != std::string_view::npos) {
        std::string_view width = paint.substr(colon + 1);
        layer.filled = width.ends_with('f');
        if (layer.filled) width.remove_suffix(1);
        layer.width = QByteArray(width.data(), qsizetype(width.size())).toDouble();
        paint = paint.substr(0, colon);
    }
    if (paint == "cut") { layer.cut = true; return layer; }
    if (paint == "white") { layer.brush = Qt::white; layer.monoOpacity = 0; return layer; }
    const char shade = paint.back() == '-' || paint.back() == '+' ? paint.back() : ' ';
    if (shade != ' ') paint.remove_suffix(1);
    for (const Hue& hue : kHues) {
        if (paint != hue.name) continue;
        if (shade == '-') { layer.brush = QColor(hue.tint); layer.monoOpacity = 0.4; }
        else if (shade == '+') layer.brush = QColor(hue.deep);
        else {
            // One light source for the whole set: top left to bottom right.
            QLinearGradient gradient(4, 2, 18, 22);
            gradient.setColorAt(0, QColor(hue.light));
            gradient.setColorAt(1, QColor(hue.main));
            layer.brush = gradient;
        }
    }
    return layer;
}

const std::vector<Layer>& layers(IconId id) {
    static std::array<std::vector<Layer>, kIconCount> parsed;   // GUI thread only
    auto& icon = parsed[size_t(id)];
    if (icon.empty()) {
        std::string_view rest = kIcons[size_t(id)];
        while (!rest.empty()) {
            const size_t bar = rest.find('|');
            icon.push_back(parseLayer(rest.substr(0, bar)));
            rest = bar == std::string_view::npos ? std::string_view{} : rest.substr(bar + 1);
        }
    }
    return icon;
}

void draw(QPainter& p, const Layer& layer, const QBrush& brush) {
    p.setPen(layer.width > 0 ? QPen(brush, layer.width, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin) : QPen(Qt::NoPen));
    p.setBrush(layer.filled ? brush : QBrush(Qt::NoBrush));
    p.drawPath(layer.path);
}

QImage render(const QSize& size, IconId id, IconTone tone, QIcon::Mode mode) {
    QImage image(size, QImage::Format_ARGB32_Premultiplied);
    image.fill(Qt::transparent);
    if (image.isNull()) return image;
    const bool mono = tone == IconTone::OnAccent;
    {
        QPainter p(&image);
        p.setRenderHint(QPainter::Antialiasing);
        const qreal side = std::min(size.width(), size.height());
        p.translate((size.width() - side) / 2, (size.height() - side) / 2);
        p.scale(side / 24.0, side / 24.0);
        // On an accent button: its text colour, also when it is disabled.
        const bool off = mode == QIcon::Disabled;
        const QColor ink = isDarkTheme() ? (off ? QColor(0xb4, 0xba, 0xcd) : QColor(0x1e, 0x1e, 0x2e))
                                         : (off ? QColor(0x60, 0x67, 0x77) : QColor(Qt::white));
        for (const Layer& layer : layers(id)) {
            // White details of a one-colour icon are holes in its silhouette.
            const bool erase = layer.cut || (mono && layer.monoOpacity == 0);
            p.setCompositionMode(erase ? QPainter::CompositionMode_DestinationOut : QPainter::CompositionMode_SourceOver);
            p.setOpacity(mono && !erase ? layer.monoOpacity : 1.0);
            draw(p, layer, erase ? QBrush(Qt::black) : mono ? QBrush(ink) : layer.brush);
        }
    }
    if (mode != QIcon::Disabled || mono) return image;
    // Grey and faint: recognisable, clearly off.
    const bool dark = isDarkTheme();
    for (int y = 0; y < image.height(); ++y) {
        auto* line = reinterpret_cast<QRgb*>(image.scanLine(y));
        for (int x = 0; x < image.width(); ++x) {
            const QRgb c = qUnpremultiply(line[x]);
            const int grey = dark ? 90 + qGray(c) / 3 : 80 + qGray(c) / 2;
            line[x] = qPremultiply(qRgba(grey, grey, std::min(255, grey + 12), qAlpha(c) * 55 / 100));
        }
    }
    return image;
}

class ColorIconEngine : public QIconEngine {
public:
    ColorIconEngine(IconId id, IconTone tone) : id_(id), tone_(tone) {}
    void paint(QPainter* painter, const QRect& rect, QIcon::Mode mode, QIcon::State) override {
        const qreal scale = painter->device() ? painter->device()->devicePixelRatioF() : 1.0;
        painter->drawImage(rect, render((QSizeF(rect.size()) * scale).toSize(), id_, tone_, mode));
    }
    // Qt asks for device pixels and sets the scale itself; QIconEngine's own
    // scaledPixmap() forwards here at the right size on every Qt 6 release.
    QPixmap pixmap(const QSize& size, QIcon::Mode mode, QIcon::State) override {
        return QPixmap::fromImage(render(size, id_, tone_, mode));
    }
    QIconEngine* clone() const override { return new ColorIconEngine(id_, tone_); }
    QString key() const override { return QStringLiteral("ce-color-icon"); }
private:
    IconId id_;
    IconTone tone_;
};

} // namespace

QIcon icon(IconId id, IconTone tone) { return QIcon(new ColorIconEngine(id, tone)); }

} // namespace ce::gui
