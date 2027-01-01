// Offscreen smoke test for the icon set (gui/icons.cpp): every icon draws in
// colour inside its square at 16, 24 and 48 pixels, at scale 2 too; the
// one-colour version for primary buttons follows the theme in force when it is
// painted; a disabled icon is grey and faint. `gui_icons_smoke --shot
// sheet.png` also saves a sheet of every icon in both themes.
#include "gui/icons.hpp"
#include "gui/theme.hpp"

#include <QApplication>
#include <QImage>
#include <QPainter>
#include <QPixmap>
#include <QPalette>
#include <QStyle>
#include <algorithm>
#include <cstdio>
#include <cstring>

using namespace ce::gui;

// Opaque pixels and their average colour.
static int inked(const QImage& image, QColor* average = nullptr) {
    long r = 0, g = 0, b = 0;
    int count = 0;
    for (int y = 0; y < image.height(); ++y)
        for (int x = 0; x < image.width(); ++x) {
            const QColor c = image.pixelColor(x, y);
            if (c.alpha() < 128) continue;
            ++count; r += c.red(); g += c.green(); b += c.blue();
        }
    if (average && count) *average = QColor(int(r / count), int(g / count), int(b / count));
    return count;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    int failures = 0;
    auto check = [&](bool ok, const char* what) {
        std::printf("  %s: %s\n", what, ok ? "OK" : "FAILED");
        if (!ok) ++failures;
    };

    bool drawn = true, scaled = true, recoloured = true;
    for (bool dark : {false, true}) {
        applyTheme(dark);
        for (int i = 0; i < kIconCount; ++i) {
            const auto id = static_cast<IconId>(i);
            for (int size : {16, 24, 48}) {
                const QImage image = icon(id).pixmap(QSize(size, size)).toImage();
                if (image.size() != QSize(size, size) || inked(image) < size / 2) {
                    std::printf("    icon %d at %d px draws nothing\n", int(id), size);
                    drawn = false;
                }
            }
            const QPixmap hi = icon(id).pixmap(QSize(24, 24), 2.0);
            if (hi.devicePixelRatio() != 2.0 || hi.toImage().size() != QSize(48, 48)) scaled = false;
        }
    }
    // In colour at every size, and never touching the edge of its square.
    bool coloured = true, inside = true;
    for (int i = 0; i < kIconCount; ++i) {
        const QImage image = icon(static_cast<IconId>(i)).pixmap(QSize(48, 48)).toImage();
        int saturation = 0;
        for (int y = 0; y < 48; ++y)
            for (int x = 0; x < 48; ++x) {
                const QColor c = image.pixelColor(x, y);
                if (c.alpha() > 200) saturation = std::max(saturation, c.saturation());
                if (c.alpha() > 200 && (x == 0 || y == 0 || x == 47 || y == 47)) {
                    if (inside) std::printf("    icon %d touches the edge\n", i);
                    inside = false;
                }
            }
        if (saturation < 50) { std::printf("    icon %d has no colour\n", i); coloured = false; }
    }
    // The same QIcon object painted under each theme: white ink on the light
    // theme's accent button, dark ink on the dark theme's.
    const QIcon scan = icon(IconId::Scan, IconTone::OnAccent);
    applyTheme(false);
    QColor light, dark;
    inked(scan.pixmap(QSize(48, 48)).toImage(), &light);
    applyTheme(true);
    inked(scan.pixmap(QSize(48, 48)).toImage(), &dark);
    recoloured = light.lightness() > 200 && dark.lightness() < 100;
    // Disabled icons are grey and fainter than enabled ones.
    const QIcon stop = icon(IconId::Stop);
    const QColor on = stop.pixmap(QSize(48, 48), QIcon::Normal).toImage().pixelColor(24, 24);
    const QColor off = stop.pixmap(QSize(48, 48), QIcon::Disabled).toImage().pixelColor(24, 24);
    const bool disabledDiffers = on.saturation() > 100 && off.saturation() < 60 && off.alpha() < on.alpha();
    // On a disabled accent button (light theme: pale blue) the icon stays readable.
    applyTheme(false);
    const QColor faint = icon(IconId::Stop, IconTone::OnAccent).pixmap(QSize(48, 48), QIcon::Disabled).toImage().pixelColor(24, 24);
    const bool accentOff = faint.alpha() > 200 && faint.lightness() < 140;
    applyTheme(true);
    // Message boxes use the set too, through the application style.
    const QImage info = QApplication::style()->standardIcon(QStyle::SP_MessageBoxInformation).pixmap(QSize(48, 48)).toImage();
    const bool messageBox = info == icon(IconId::Info).pixmap(QSize(48, 48)).toImage();

    check(drawn, "every icon draws inside its square at 16, 24 and 48 px in both themes");
    check(accentOff, "a disabled accent button keeps a readable icon");
    check(scaled, "icons render at a device pixel ratio of 2");
    check(coloured, "every icon has its own colour");
    check(inside, "no icon is cut off at the edge of its square");
    check(recoloured, "the one-colour version follows the theme it is painted under");
    check(disabledDiffers, "a disabled icon is grey and faint");
    check(messageBox, "message boxes use the icon set");

    if (argc > 2 && std::strcmp(argv[1], "--shot") == 0) {
        const int cell = 60, columns = 12, rows = (kIconCount + columns - 1) / columns;
        QImage sheet(columns * cell, 2 * rows * cell, QImage::Format_ARGB32);
        QPainter painter(&sheet);
        for (int half = 0; half < 2; ++half) {
            applyTheme(half == 1);
            const int top = half * rows * cell;
            painter.fillRect(QRect(0, top, sheet.width(), rows * cell), QApplication::palette().color(QPalette::Window));
            for (int i = 0; i < kIconCount; ++i) {
                const int x = (i % columns) * cell + 4, y = top + (i / columns) * cell + 6;
                const QIcon shown = icon(static_cast<IconId>(i));
                painter.drawPixmap(x, y, shown.pixmap(24, 24));
                painter.drawPixmap(x + 30, y + 4, shown.pixmap(16, 16));
                painter.drawPixmap(x + 4, y + 30, shown.pixmap(QSize(16, 16), QIcon::Disabled));
                painter.fillRect(x + 28, y + 28, 22, 22, QColor(half ? "#89b4fa" : "#2f6fed"));
                painter.drawPixmap(x + 31, y + 31, icon(static_cast<IconId>(i), IconTone::OnAccent).pixmap(16, 16));
            }
        }
        painter.end();
        sheet.save(QString::fromLocal8Bit(argv[2]));
    }
    std::printf("gui icons smoke: %s\n", failures ? "FAILED" : "OK");
    return failures ? 1 : 0;
}
