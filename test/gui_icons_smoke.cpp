// Offscreen smoke test for the icon set (gui/icons.cpp): every glyph draws
// something inside its square at 16, 24 and 48 pixels, at scale 2 too, and
// takes its colour from the theme in force when it is painted, so switching
// between light and dark recolours it. `gui_icons_smoke --shot sheet.png`
// also saves a sheet of every icon in both themes.
#include "gui/icons.hpp"
#include "gui/theme.hpp"

#include <QApplication>
#include <QImage>
#include <QPainter>
#include <QPixmap>
#include <QPalette>
#include <cstdio>
#include <cstring>

using namespace ce::gui;

static constexpr IconId kAll[] = {
    IconId::Process, IconId::MemoryView, IconId::AddAddress, IconId::Scan, IconId::NextScan,
    IconId::Undo, IconId::Settings, IconId::Extras, IconId::Back, IconId::Forward, IconId::Go,
    IconId::Refresh, IconId::Bookmark, IconId::Breakpoint, IconId::Run, IconId::Pause,
    IconId::StepInto, IconId::StepOver, IconId::StepOut, IconId::RunToCursor, IconId::Debugger,
    IconId::Stop, IconId::Check, IconId::Open, IconId::Save, IconId::Template, IconId::Update,
    IconId::Info, IconId::Help,
};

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
        for (IconId id : kAll) {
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
    // The same QIcon object painted under each theme: dark text on light, light on dark.
    const QIcon scan = icon(IconId::Scan);
    applyTheme(false);
    QColor light, dark;
    inked(scan.pixmap(QSize(48, 48)).toImage(), &light);
    applyTheme(true);
    inked(scan.pixmap(QSize(48, 48)).toImage(), &dark);
    recoloured = light.lightness() < 100 && dark.lightness() > 150;
    // Disabled icons are visibly fainter than enabled ones on the same background.
    QColor on, off;
    inked(scan.pixmap(QSize(48, 48), QIcon::Normal).toImage(), &on);
    inked(scan.pixmap(QSize(48, 48), QIcon::Disabled).toImage(), &off);
    const bool disabledDiffers = on != off;

    check(drawn, "every icon draws inside its square at 16, 24 and 48 px in both themes");
    check(scaled, "icons render at a device pixel ratio of 2");
    check(recoloured, "an icon follows the theme it is painted under");
    check(disabledDiffers, "a disabled icon is drawn differently");

    if (argc > 2 && std::strcmp(argv[1], "--shot") == 0) {
        const int cell = 44, columns = static_cast<int>(std::size(kAll));
        QImage sheet(columns * cell + 16, 2 * (cell * 2) + 16, QImage::Format_ARGB32);
        QPainter painter(&sheet);
        for (int row = 0; row < 2; ++row) {
            applyTheme(row == 1);
            const QColor background = QApplication::palette().color(QPalette::Window);
            painter.fillRect(QRect(0, row * cell * 2 + (row ? 16 : 0), sheet.width(), cell * 2 + (row ? 0 : 16)), background);
            for (int i = 0; i < columns; ++i) {
                const int x = 8 + i * cell, y = 8 + row * cell * 2;
                painter.drawPixmap(x + 10, y + 4, icon(kAll[i]).pixmap(24, 24));
                painter.drawPixmap(x + 14, y + 36, icon(kAll[i]).pixmap(16, 16));
                const IconTone tones[] = {IconTone::Accent, IconTone::Success, IconTone::Danger};
                painter.drawPixmap(x + 10, y + 58, icon(kAll[i], tones[i % 3]).pixmap(24, 24));
            }
        }
        painter.end();
        sheet.save(QString::fromLocal8Bit(argv[2]));
    }
    std::printf("gui icons smoke: %s\n", failures ? "FAILED" : "OK");
    return failures ? 1 : 0;
}
