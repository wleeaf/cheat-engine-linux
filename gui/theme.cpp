#include "gui/theme.hpp"
#include "gui/icons.hpp"

#include <QApplication>
#include <QCoreApplication>
#include <QPalette>
#include <QDialogButtonBox>
#include <QProxyStyle>
#include <QPushButton>
#include <QStyleOption>
#include <QFontInfo>
#include <QStyleHints>
#include <QSettings>
#include <QImage>
#include <QPainter>
#include <QStandardPaths>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTextDocument>
#include <QTextBlock>
#include <QTextCursor>
#include <QTableView>
#include <QHeaderView>
#include <QLineEdit>
#include <QLabel>
#include <QEvent>
#include <memory>
#include <QPointer>
#include <QTableWidget>
#include <vector>
#include <algorithm>

// A small chevron (up/down) drawn in `color`, cached to a PNG file whose path the
// QSS references. (Qt's QSS url() loads via QPixmap, which can't read data: URIs,
// so a real file is required.) Used to give QSpinBox/QComboBox clean arrows:
// styling those widgets via QSS suppresses the native sub-control arrows, which
// otherwise render as broken default glyphs.
static QString arrowFile(const QColor& color, bool up) {
    QString dir = QStandardPaths::writableLocation(QStandardPaths::CacheLocation) + "/arrows";
    QDir().mkpath(dir);
    QString path = QString("%1/%2_%3.png").arg(dir, color.name().mid(1), up ? "up" : "dn");
    if (!QFile::exists(path)) {
        QImage img(28, 18, QImage::Format_ARGB32);
        img.fill(Qt::transparent);
        QPainter p(&img);
        p.setRenderHint(QPainter::Antialiasing);
        QPen pen(color); pen.setWidthF(3.0);
        pen.setCapStyle(Qt::RoundCap); pen.setJoinStyle(Qt::RoundJoin);
        p.setPen(pen);
        if (up) { p.drawLine(6, 12, 14, 6); p.drawLine(14, 6, 22, 12); }
        else    { p.drawLine(6, 6, 14, 12); p.drawLine(14, 12, 22, 6); }
        p.end();
        img.save(path, "PNG");
    }
    return path;
}

static QString checkFile(const QColor& color, bool partial) {
    QString dir = QStandardPaths::writableLocation(QStandardPaths::CacheLocation) + "/arrows";
    QDir().mkpath(dir);
    QString path = QString("%1/%2_%3.png").arg(dir, color.name().mid(1), partial ? "partial" : "check");
    if (!QFile::exists(path)) {
        QImage img(28, 28, QImage::Format_ARGB32);
        img.fill(Qt::transparent);
        QPainter painter(&img);
        painter.setRenderHint(QPainter::Antialiasing);
        QPen pen(color, 3.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
        painter.setPen(pen);
        if (partial) painter.drawLine(7, 14, 21, 14);
        else { painter.drawLine(6, 14, 12, 20); painter.drawLine(12, 20, 22, 8); }
        painter.end();
        img.save(path, "PNG");
    }
    return path;
}

namespace ce::gui {

namespace {
// QEvent::ApplicationPaletteChange is sent to the application object right
// where Qt emits the deprecated paletteChanged signal. A filter on qApp sees
// every event in the application, so one hub fans out to all subscribers.
class PaletteChangeHub final : public QObject {
public:
    static PaletteChangeHub& instance() {
        static QPointer<PaletteChangeHub> hub;
        if (!hub) {
            hub = new PaletteChangeHub(qApp);
            qApp->installEventFilter(hub);
        }
        return *hub;
    }

    void add(QObject* context, std::function<void()> onChange) {
        const quint64 id = ++nextId_;
        entries_.push_back({id, context, std::make_shared<std::function<void()>>(std::move(onChange))});
        connect(context, &QObject::destroyed, this, [this, id]() {
            std::erase_if(entries_, [id](const Entry& entry) { return entry.id == id; });
        });
    }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override {
        if (watched == qApp && event->type() == QEvent::ApplicationPaletteChange) {
            // A callback may subscribe or destroy a subscriber; the copies
            // share each callback, so state kept in a mutable lambda persists.
            const auto entries = entries_;
            for (const auto& entry : entries)
                if (entry.context) (*entry.onChange)();
        }
        return false;
    }

private:
    using QObject::QObject;
    struct Entry {
        quint64 id;
        QPointer<QObject> context;
        std::shared_ptr<std::function<void()>> onChange;
    };
    std::vector<Entry> entries_;
    quint64 nextId_ = 0;
};
} // namespace

void onApplicationPaletteChange(QObject* context, std::function<void()> onChange) {
    PaletteChangeHub::instance().add(context, std::move(onChange));
}


namespace {
// What a stylesheet can't do well, on top of the desktop's own style:
//  - our icons in message boxes and in Qt's file dialog;
//  - cell text that lines up with its column header, and check marks in lists
//    (as sheet rules, `::item` and `::indicator` drew a second, native box
//    beside ours and sent every cell through the slower sheet painter);
//  - the confirming button of every dialog in the accent colour.
class AppStyle final : public QProxyStyle {
public:
    int pixelMetric(PixelMetric metric, const QStyleOption* option, const QWidget* widget) const override {
        switch (metric) {
            case PM_FocusFrameHMargin:
                if (qobject_cast<const QAbstractItemView*>(widget)) return 5;   // 6 px with Qt's own pixel
                break;
            case PM_IndicatorWidth:
            case PM_IndicatorHeight:
                if (qobject_cast<const QAbstractItemView*>(widget)) return 15;
                break;
            case PM_MessageBoxIconSize: return 40;
            default: break;
        }
        return QProxyStyle::pixelMetric(metric, option, widget);
    }

    int styleHint(StyleHint hint, const QStyleOption* option, const QWidget* widget,
                  QStyleHintReturn* data) const override {
        if (hint == SH_DialogButtonBox_ButtonsHaveIcons) return 0;   // the same on every desktop
        return QProxyStyle::styleHint(hint, option, widget, data);
    }

    QIcon standardIcon(StandardPixmap which, const QStyleOption* option, const QWidget* widget) const override {
        switch (which) {
            case SP_MessageBoxInformation: return icon(IconId::Info);
            case SP_MessageBoxQuestion:    return icon(IconId::Help);
            case SP_MessageBoxWarning:     return icon(IconId::Warning);
            case SP_MessageBoxCritical:    return icon(IconId::Error);
            case SP_FileDialogBack:
            case SP_ArrowBack:             return icon(IconId::Back);
            case SP_ArrowForward:          return icon(IconId::Forward);
            case SP_FileDialogToParent:    return icon(IconId::StepOut);
            case SP_FileDialogNewFolder:   return icon(IconId::Group);
            case SP_DirIcon:
            case SP_DirOpenIcon:
            case SP_DirClosedIcon:         return icon(IconId::Group);
            default: return QProxyStyle::standardIcon(which, option, widget);
        }
    }

    void drawPrimitive(PrimitiveElement element, const QStyleOption* option, QPainter* p,
                       const QWidget* widget) const override {
        if (element != PE_IndicatorItemViewItemCheck) {
            QProxyStyle::drawPrimitive(element, option, p, widget);
            return;
        }
        const bool dark = isDarkTheme(), enabled = option->state & State_Enabled;
        const bool on = option->state & State_On, partial = option->state & State_NoChange;
        const QColor accent = enabled ? QColor(dark ? 0x89b4fa : 0x2f6fed) : QColor(dark ? 0x585b70 : 0xb5bac4);
        const QColor edge = enabled ? QColor(dark ? 0x9399b2 : 0x737985) : accent;
        p->save();
        p->setRenderHint(QPainter::Antialiasing);
        const QRectF box = QRectF(option->rect).adjusted(0.5, 0.5, -0.5, -0.5);
        p->setPen(on || partial ? accent : edge);
        p->setBrush(on || partial ? accent : QColor(dark ? 0x181825 : 0xffffff));
        p->drawRoundedRect(box, 2.5, 2.5);
        if (on || partial) {
            p->setPen(QPen(QColor(dark ? 0x1e1e2e : 0xffffff), box.width() / 7, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            auto at = [&](qreal x, qreal y) { return QPointF(box.x() + x * box.width(), box.y() + y * box.height()); };
            if (partial) p->drawLine(at(0.25, 0.5), at(0.75, 0.5));
            else p->drawPolyline(QPolygonF{at(0.22, 0.52), at(0.42, 0.72), at(0.78, 0.3)});
        }
        p->restore();
    }

    void polish(QWidget* widget) override {
        QProxyStyle::polish(widget);
        // The stylesheet reads the property right after this, so no re-polish.
        if (auto* button = qobject_cast<QPushButton*>(widget))
            if (auto* box = qobject_cast<QDialogButtonBox*>(button->parentWidget())) {
                const auto role = box->buttonRole(button);
                if (role == QDialogButtonBox::AcceptRole || role == QDialogButtonBox::YesRole)
                    button->setProperty("primary", true);
            }
    }
    using QProxyStyle::polish;
};
} // namespace

static const char* kDarkStyleSheet = R"(
    QWidget { background-color: #1e1e2e; color: #cdd6f4; }
    QMainWindow, QDialog { background-color: #1e1e2e; }
    QMenuBar { background-color: #181825; color: #cdd6f4; }
    QMenuBar::item { padding: 4px 8px; border-radius: 4px; }
    QMenuBar::item:selected { background-color: #313244; }
    QMenu { background-color: #1e1e2e; color: #cdd6f4; border: 1px solid #45475a; padding: 4px; }
    QMenu::item { padding: 4px 24px 4px 12px; border-radius: 4px; }
    QMenu::item:selected { background-color: #313244; }
    QMenu::separator { height: 1px; background: #313244; margin: 4px 8px; }
    QPushButton, QToolButton { background-color: #313244; color: #cdd6f4; border: 1px solid #45475a;
                  padding: 5px 12px; border-radius: 5px; }
    QPushButton:hover, QToolButton:hover { background-color: #3b3d52; border-color: #585b70; }
    QPushButton:focus, QToolButton:focus { border-color: #89b4fa; }
    QPushButton:pressed, QToolButton:pressed { background-color: #585b70; }
    QPushButton:disabled, QToolButton:disabled { color: #585b70; border-color: #313244; }
    QPushButton#primaryButton, QToolButton#primaryButton, QPushButton[primary="true"] { background-color: #89b4fa; color: #1e1e2e; border: 1px solid #89b4fa; font-weight: 600; }
    QPushButton#primaryButton:hover, QToolButton#primaryButton:hover, QPushButton[primary="true"]:hover { background-color: #a6c8ff; border-color: #a6c8ff; }
    QPushButton#primaryButton:pressed, QToolButton#primaryButton:pressed, QPushButton[primary="true"]:pressed { background-color: #74a0e8; }
    QPushButton#primaryButton:disabled, QToolButton#primaryButton:disabled, QPushButton[primary="true"]:disabled { background-color: #45475a; border-color: #45475a; color: #b4bacd; }
    QLineEdit, QSpinBox, QDoubleSpinBox { background-color: #313244; color: #cdd6f4; border: 1px solid #45475a;
                          padding: 4px 6px; border-radius: 5px; selection-background-color: #585b70; }
    QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus { border-color: #89b4fa; }
    QComboBox { background-color: #313244; color: #cdd6f4; border: 1px solid #45475a;
                padding: 4px 26px 4px 6px; border-radius: 5px; }
    QComboBox:focus, QComboBox:on { border-color: #89b4fa; }
    QComboBox QAbstractItemView { background-color: #1e1e2e; color: #cdd6f4; border: 1px solid #45475a;
                selection-background-color: #313244; }
    QComboBox::drop-down { border: none; width: 18px; }
    QComboBox::down-arrow { image: url("%DOWN_ARROW%"); width: 12px; height: 8px; }
    QSpinBox::up-button, QDoubleSpinBox::up-button { subcontrol-origin: border;
        subcontrol-position: top right; width: 17px; border-left: 1px solid #45475a; }
    QSpinBox::down-button, QDoubleSpinBox::down-button { subcontrol-origin: border;
        subcontrol-position: bottom right; width: 17px; border-left: 1px solid #45475a; }
    QSpinBox::up-arrow, QDoubleSpinBox::up-arrow { image: url("%UP_ARROW%"); width: 11px; height: 7px; }
    QSpinBox::down-arrow, QDoubleSpinBox::down-arrow { image: url("%DOWN_ARROW%"); width: 11px; height: 7px; }
    QTableView, QListWidget, QTableWidget, QTreeView, QTreeWidget { background-color: #181825; color: #cdd6f4;
        gridline-color: #313244; selection-background-color: #3a4463; selection-color: #cdd6f4;
        alternate-background-color: #1e1e2e; border: 1px solid #313244; }
    QTreeView::item:selected, QTreeWidget::item:selected { background-color: #3a4463; color: #cdd6f4; }
    QHeaderView::section { background-color: #181825; color: #a6adc8; border: none;
        border-right: 1px solid #313244; border-bottom: 1px solid #313244; padding: 5px 6px; font-weight: 600; }
    QSplitter::handle { background-color: #313244; }
    QGroupBox { color: #a6adc8; border: 1px solid #45475a; border-radius: 6px; margin-top: 10px;
        padding-top: 10px; font-weight: 600; }
    QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #89b4fa; }
    QCheckBox, QRadioButton { color: #cdd6f4; }
    QLabel { color: #cdd6f4; }
    QProgressBar { background-color: #313244; border: none; border-radius: 5px; text-align: center; color: #cdd6f4; }
    QProgressBar::chunk { background-color: #89b4fa; border-radius: 5px; }
    QToolBar { background-color: #181825; border: none; spacing: 4px; padding: 2px; }
    QToolButton#qt_toolbar_ext_button { padding: 2px; min-width: 16px; }
    QTabWidget::pane { border: 1px solid #45475a; border-radius: 6px; }
    QTabBar::tab { background-color: #181825; color: #a6adc8; padding: 6px 14px; border: 1px solid #45475a;
        border-bottom: none; border-top-left-radius: 5px; border-top-right-radius: 5px; }
    QTabBar::tab:selected { background-color: #313244; color: #cdd6f4; }
    QPlainTextEdit, QTextEdit { background-color: #1e1e2e; color: #cdd6f4; border: 1px solid #45475a;
        border-radius: 5px; selection-background-color: #585b70; }
    QStatusBar { background-color: #181825; color: #a6adc8; }
    QScrollBar:vertical { background: transparent; width: 12px; margin: 0; }
    QScrollBar::handle:vertical { background: #45475a; border-radius: 6px; min-height: 24px; }
    QScrollBar::handle:vertical:hover { background: #585b70; }
    QScrollBar:horizontal { background: transparent; height: 12px; margin: 0; }
    QScrollBar::handle:horizontal { background: #45475a; border-radius: 6px; min-width: 24px; }
    QScrollBar::handle:horizontal:hover { background: #585b70; }
    QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
    QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
    QToolTip { padding: 5px 8px; border: 1px solid %TOOLTIP_BORDER%; background: %TOOLTIP_BG%; color: %TOOLTIP_TEXT%; }
    QLabel[secondary="true"] { color: %SECONDARY%; background: transparent; }
    QWidget:disabled { color: %DISABLED%; }
    QSlider::groove:horizontal { background: #45475a; height: 4px; border-radius: 2px; }
    QSlider::handle:horizontal { background: #89b4fa; width: 14px; margin: -6px 0; border-radius: 7px; }
    QSlider::handle:horizontal:hover { background: #b4befe; }
)";

// Light theme — a clean, modern flat look: a soft cool-grey canvas, white
// rounded controls with subtle borders, a blue focus/primary accent, and
// low-contrast table chrome. Keeps CE's familiar layout, just less "Windows 95".
static const char* kLightStyleSheet = R"(
    QWidget { background-color: #f4f5f7; color: #1b1f24; }
    QMainWindow, QDialog { background-color: #f4f5f7; }
    QMenuBar { background-color: #f4f5f7; color: #1b1f24; }
    QMenuBar::item { padding: 4px 8px; border-radius: 4px; }
    QMenuBar::item:selected { background-color: #e4ecfb; }
    QMenu { background-color: #ffffff; color: #1b1f24; border: 1px solid #d4d7dd; padding: 4px; }
    QMenu::item { padding: 4px 24px 4px 12px; border-radius: 4px; }
    QMenu::item:selected { background-color: #e4ecfb; }
    QMenu::separator { height: 1px; background: #e6e8ec; margin: 4px 8px; }
    QPushButton, QToolButton { background-color: #ffffff; color: #1b1f24; border: 1px solid #cdd1d9;
                  padding: 5px 12px; border-radius: 5px; }
    QPushButton:hover, QToolButton:hover { background-color: #f0f5ff; border-color: #4a7fe0; }
    QPushButton:focus, QToolButton:focus { border-color: #2f6fed; }
    QPushButton:pressed, QToolButton:pressed { background-color: #dfeafc; }
    QPushButton:disabled, QToolButton:disabled { color: #a8adb6; background-color: #f4f5f7; border-color: #e0e2e7; }
    QPushButton#primaryButton, QToolButton#primaryButton, QPushButton[primary="true"] { background-color: #2f6fed; color: #ffffff; border: 1px solid #2f6fed; font-weight: 600; }
    QPushButton#primaryButton:hover, QToolButton#primaryButton:hover, QPushButton[primary="true"]:hover { background-color: #4a7fe0; border-color: #4a7fe0; }
    QPushButton#primaryButton:pressed, QToolButton#primaryButton:pressed, QPushButton[primary="true"]:pressed { background-color: #2258c9; }
    QPushButton#primaryButton:disabled, QToolButton#primaryButton:disabled, QPushButton[primary="true"]:disabled { background-color: #c3d3f5; border-color: #c3d3f5; color: #606777; }
    QLineEdit, QSpinBox, QDoubleSpinBox { background-color: #ffffff; color: #1b1f24; border: 1px solid #cdd1d9;
                          padding: 4px 6px; border-radius: 5px; selection-background-color: #cfe0fb; }
    QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus { border-color: #2f6fed; }
    QComboBox { background-color: #ffffff; color: #1b1f24; border: 1px solid #cdd1d9;
                padding: 4px 26px 4px 6px; border-radius: 5px; }
    QComboBox:focus, QComboBox:on { border-color: #2f6fed; }
    QComboBox QAbstractItemView { background-color: #ffffff; color: #1b1f24; border: 1px solid #d4d7dd;
                selection-background-color: #e4ecfb; selection-color: #1b1f24; }
    QComboBox::drop-down { border: none; width: 18px; }
    QComboBox::down-arrow { image: url("%DOWN_ARROW%"); width: 12px; height: 8px; }
    QSpinBox::up-button, QDoubleSpinBox::up-button { subcontrol-origin: border;
        subcontrol-position: top right; width: 17px; border-left: 1px solid #cdd1d9; }
    QSpinBox::down-button, QDoubleSpinBox::down-button { subcontrol-origin: border;
        subcontrol-position: bottom right; width: 17px; border-left: 1px solid #cdd1d9; }
    QSpinBox::up-arrow, QDoubleSpinBox::up-arrow { image: url("%UP_ARROW%"); width: 11px; height: 7px; }
    QSpinBox::down-arrow, QDoubleSpinBox::down-arrow { image: url("%DOWN_ARROW%"); width: 11px; height: 7px; }
    QTableView, QListWidget, QTableWidget, QTreeView, QTreeWidget { background-color: #ffffff; color: #1b1f24;
        gridline-color: #e9ebef; selection-background-color: #dbe8fd; selection-color: #1b1f24;
        alternate-background-color: #eef1f6; border: 1px solid #e0e2e7; }
    QTreeView::item:selected, QTreeWidget::item:selected { background-color: #dbe8fd; color: #1b1f24; }
    QHeaderView::section { background-color: #f0f1f4; color: #4b5563; border: none;
        border-right: 1px solid #e3e5ea; border-bottom: 1px solid #dfe1e6; padding: 5px 6px; font-weight: 600; }
    QSplitter::handle { background-color: #e6e8ec; }
    QGroupBox { color: #4b5563; border: 1px solid #e0e2e7; border-radius: 6px; margin-top: 10px;
        padding-top: 10px; font-weight: 600; }
    QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #6b7280; }
    QCheckBox, QRadioButton, QLabel { color: #1b1f24; }
    QProgressBar { background-color: #eceef1; border: none; border-radius: 5px; text-align: center; color: #1b1f24; }
    QProgressBar::chunk { background-color: #2f6fed; border-radius: 5px; }
    QToolBar { background-color: #f4f5f7; border: none; spacing: 4px; padding: 2px; }
    QToolButton#qt_toolbar_ext_button { padding: 2px; min-width: 16px; }
    QTabWidget::pane { border: 1px solid #e0e2e7; border-radius: 6px; }
    QTabBar::tab { background-color: #eceef1; color: #4b5563; padding: 6px 14px; border: 1px solid #e0e2e7;
        border-bottom: none; border-top-left-radius: 5px; border-top-right-radius: 5px; }
    QTabBar::tab:selected { background-color: #ffffff; color: #1b1f24; }
    QPlainTextEdit, QTextEdit { background-color: #ffffff; color: #1b1f24; border: 1px solid #e0e2e7;
        border-radius: 5px; selection-background-color: #cfe0fb; }
    QStatusBar { background-color: #f0f1f4; color: #4b5563; }
    QScrollBar:vertical { background: transparent; width: 12px; margin: 0; }
    QScrollBar::handle:vertical { background: #c4c8d0; border-radius: 6px; min-height: 24px; }
    QScrollBar::handle:vertical:hover { background: #a6abb5; }
    QScrollBar:horizontal { background: transparent; height: 12px; margin: 0; }
    QScrollBar::handle:horizontal { background: #c4c8d0; border-radius: 6px; min-width: 24px; }
    QScrollBar::handle:horizontal:hover { background: #a6abb5; }
    QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
    QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
    QToolTip { padding: 5px 8px; border: 1px solid %TOOLTIP_BORDER%; background: %TOOLTIP_BG%; color: %TOOLTIP_TEXT%; }
    QLabel[secondary="true"] { color: %SECONDARY%; background: transparent; }
    QWidget:disabled { color: %DISABLED%; }
    QSlider::groove:horizontal { background: #d4d7dd; height: 4px; border-radius: 2px; }
    QSlider::handle:horizontal { background: #2f6fed; width: 14px; margin: -6px 0; border-radius: 7px; }
    QSlider::handle:horizontal:hover { background: #4a7fe0; }
)";

bool isDarkTheme() {
    // Custom-painted widgets follow the applied theme, even when it is previewed
    // without writing preferences (or the desktop palette differs from it).
    if (qApp && qApp->property("ceDarkTheme").isValid())
        return qApp->property("ceDarkTheme").toBool();
    QSettings s;
    if (s.contains(kDarkThemeKey))
        return s.value(kDarkThemeKey).toBool();
    // No explicit choice yet (first launch): follow the desktop. Qt maps the
    // system palette on Linux, so a dark default window colour means dark mode.
    // (Qt 6.4 has no QStyleHints::colorScheme(); this palette check is the
    // dependency-free equivalent. The Settings toggle stores an explicit choice
    // that wins here afterwards.)
    if (auto* app = qApp) {
        // main() stores the desktop preference it detected (portal color-scheme).
        if (app->property("ceSystemDarkTheme").isValid()) return app->property("ceSystemDarkTheme").toBool();
        return app->palette().color(QPalette::Window).lightness() < 128;
    }
    return false;
}

void applyTheme(bool dark) {
    auto* app = qApp;
    if (!app) return;
    if (!app->property("ceSystemDarkTheme").isValid())
        app->setProperty("ceSystemDarkTheme", app->palette().color(QPalette::Window).lightness() < 128);
    QString qss = QString::fromLatin1(dark ? kDarkStyleSheet : kLightStyleSheet);
    // Substitute the spinbox/combo arrow glyphs, drawn in a colour that reads on
    // this theme's control background.
    const QColor arrow = dark ? QColor(0xa6, 0xad, 0xc8) : QColor(0x4b, 0x55, 0x63);
    qss.replace(QStringLiteral("%DOWN_ARROW%"), arrowFile(arrow, /*up=*/false));
    qss.replace(QStringLiteral("%UP_ARROW%"),   arrowFile(arrow, /*up=*/true));
    qss.replace("%TOOLTIP_BORDER%", dark ? "#585b70" : "#cdd1d9");
    qss.replace("%TOOLTIP_BG%", dark ? "#313244" : "#ffffff");
    qss.replace("%TOOLTIP_TEXT%", dark ? "#cdd6f4" : "#1b1f24");
    qss.replace("%SECONDARY%", dark ? "#a6adc8" : "#606777");
    qss.replace("%DISABLED%", dark ? "#9399b2" : "#737985");
    qss += QString(R"(
        QCheckBox::indicator { width: 13px; height: 13px;
            border: 1px solid %1; border-radius: 2px; background: %2; }
        QCheckBox::indicator:checked {
            background: %3; border-color: %3; image: url("%4"); }
        QCheckBox::indicator:indeterminate {
            background: %3; border-color: %3; image: url("%5"); }
        QCheckBox::indicator:disabled { border-color: %6; }
    )").arg(dark ? "#9399b2" : "#737985", dark ? "#181825" : "#ffffff",
            dark ? "#89b4fa" : "#2f6fed",
            checkFile(dark ? QColor("#1e1e2e") : QColor("#ffffff"), false),
            checkFile(dark ? QColor("#1e1e2e") : QColor("#ffffff"), true),
            dark ? "#585b70" : "#b5bac4");
    // Rules shared by both themes. Item views show the current row through the
    // selection colour, so the style's dotted focus frame around one cell is noise.
    // Qt ignores a list row's padding unless the rule has a border or background.
    // A drop-down tool button gets the same chevron as a combo box, drawn inside
    // padding reserved for it (the default indicator overlapped the frame).
    qss += QString(R"(
        QAbstractItemView { outline: 0; }
        QListView::item { padding: 3px 6px; border: 0px solid transparent; }
        QListView::item:selected { background: palette(highlight); color: palette(highlighted-text); }
        QListView::item:hover:!selected { background: palette(alternate-base); }
        QAbstractScrollArea::corner { background: transparent; border: none; }
        QHeaderView::section:vertical { padding: 0 6px; }
        QToolBar { padding: 4px 6px; spacing: 2px; }
        QToolBar::separator { background: %2; width: 1px; margin: 5px 5px; }
        QToolBar QToolButton { background: transparent; border-color: transparent; padding: 5px 7px; }
        QToolBar QToolButton:hover { background: %4; }
        QToolBar QToolButton:pressed, QToolBar QToolButton:open { background: %5; }
        QToolBar QToolButton:disabled { background: transparent; border-color: transparent; }
        QFileDialog QToolButton { padding: 2px; }
        QToolButton[popupMode="2"], QToolBar QToolButton[popupMode="2"] { padding-right: 24px; }
        QToolButton::menu-indicator { image: url("%1"); subcontrol-origin: padding;
            subcontrol-position: center right; right: 8px; width: 10px; height: 7px; }
        QToolButton::menu-indicator:pressed, QToolButton::menu-indicator:open { top: 0; left: 0; }
        QLabel#pageTitle { font-size: %3pt; font-weight: 600; background: transparent; }
        QFrame#hairline { background: %2; border: none; max-height: 1px; min-height: 1px; }
    )").arg(arrowFile(arrow, /*up=*/false), dark ? "#313244" : "#d4d7dd")
       // Titles follow the interface font (which honours the desktop's text scaling).
       .arg(QString::number(std::max(10.0, QApplication::font().pointSizeF() * 1.2), 'f', 1))
       .arg(dark ? "#313244" : "#e6eaf1", dark ? "#45475a" : "#d6dde9");
    // Data tables take the Settings > Display monospace font through the sheet:
    // a font set with setFont() is dropped when Qt's stylesheet engine re-polishes
    // a reparented widget, a stylesheet font is not.
    {
        const QFont mono = monospaceFont(-1);
        qss += QString("\n        QAbstractItemView[monospace=\"true\"] { font-family: \"%1\"; font-size: %2pt; }\n")
                   .arg(mono.family()).arg(mono.pointSize());
    }
    app->setProperty("ceDarkTheme", dark);
    if (!app->property("ceAppStyle").toBool()) {   // once: it wraps the desktop's style
        app->setProperty("ceAppStyle", true);
        app->setStyle(new AppStyle);
    }
    QPalette palette;
    const QColor text = dark ? QColor("#cdd6f4") : QColor("#1b1f24");
    palette.setColor(QPalette::Window, dark ? QColor("#1e1e2e") : QColor("#f4f5f7"));
    palette.setColor(QPalette::WindowText, text);
    palette.setColor(QPalette::Text, text);
    palette.setColor(QPalette::Base, dark ? QColor("#181825") : QColor("#ffffff"));
    palette.setColor(QPalette::AlternateBase, dark ? QColor("#1e1e2e") : QColor("#eef1f6"));
    palette.setColor(QPalette::Button, dark ? QColor("#313244") : QColor("#ffffff"));
    palette.setColor(QPalette::ButtonText, text);
    palette.setColor(QPalette::Highlight, dark ? QColor("#3a4463") : QColor("#dbe8fd"));
    palette.setColor(QPalette::HighlightedText, text);
    palette.setColor(QPalette::ToolTipBase, dark ? QColor("#313244") : QColor("#ffffff"));
    palette.setColor(QPalette::ToolTipText, text);
    palette.setColor(QPalette::PlaceholderText, dark ? QColor("#a6adc8") : QColor("#6b7280"));
    // Links in rich text (help viewer, About) in the theme's accent, not Qt's #0000ff.
    palette.setColor(QPalette::Link, dark ? QColor("#89b4fa") : QColor("#2f6fed"));
    palette.setColor(QPalette::LinkVisited, dark ? QColor("#cba6f7") : QColor("#7c3aed"));
    for (auto role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText})
        palette.setColor(QPalette::Disabled, role, dark ? QColor("#9399b2") : QColor("#737985"));
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
    // Window frames drawn by Qt (the Adwaita title bar on GNOME Wayland) and the
    // platform's own dialogs follow the application color scheme, so a light
    // window doesn't get a dark title bar or the other way round.
    app->styleHints()->setColorScheme(dark ? Qt::ColorScheme::Dark : Qt::ColorScheme::Light);
#endif
    app->setStyleSheet(qss);
    app->setPalette(palette);
}

void applyStoredTheme() {
    QSettings settings;
    bool systemDark = qApp && (qApp->property("ceSystemDarkTheme").isValid()
        ? qApp->property("ceSystemDarkTheme").toBool()
        : qApp->palette().color(QPalette::Window).lightness() < 128);
    applyTheme(settings.value(kDarkThemeKey, systemDark).toBool());
}

EditorPalette editorPalette() {
    if (isDarkTheme()) {
        // Catppuccin Mocha (pastels on a dark base), matching the disassembler.
        return EditorPalette{
            .background = QColor(0x1e, 0x1e, 0x2e), .text = QColor(0xcd, 0xd6, 0xf4),
            .dim = QColor(0xa6, 0xad, 0xc8),
            .comment = QColor(0x93, 0x99, 0xb2), .directive = QColor(0xf9, 0xe2, 0xaf),
            .keyword = QColor(0xcb, 0xa6, 0xf7), .reg = QColor(0x89, 0xdc, 0xeb),
            .number = QColor(0xfa, 0xb3, 0x87), .label = QColor(0xa6, 0xe3, 0xa1),
            .string = QColor(0xa6, 0xe3, 0xa1),
            .error = QColor(0xf3, 0x8b, 0xa8), .success = QColor(0xa6, 0xe3, 0xa1),
            .canvas = QColor(0x31, 0x32, 0x44), .canvasBorder = QColor(0x6c, 0x70, 0x86),
        };
    }
    // Catppuccin Latte equivalents: dark, saturated ink on a white base so every
    // token stays legible on a light editor.
    return EditorPalette{
        .background = QColor(0xff, 0xff, 0xff), .text = QColor(0x00, 0x00, 0x00),
        .dim = QColor(0x60, 0x67, 0x77),
        .comment = QColor(0x60, 0x67, 0x77), .directive = QColor(0x8a, 0x58, 0x00),
        .keyword = QColor(0x88, 0x39, 0xef), .reg = QColor(0x00, 0x68, 0x96),
        .number = QColor(0xa8, 0x40, 0x00), .label = QColor(0x25, 0x70, 0x20),
        .string = QColor(0x25, 0x70, 0x20),
        .error = QColor(0xd2, 0x0f, 0x39), .success = QColor(0x2e, 0x7d, 0x32),
        .canvas = QColor(0xf5, 0xf5, 0xf5), .canvasBorder = QColor(0xb0, 0xb0, 0xb0),
    };
}

void recolorConsole(QTextDocument* document, const EditorPalette& previous, const EditorPalette& current) {
    struct Span { int position, length; QColor color; };
    std::vector<Span> spans;
    for (auto block = document->begin(); block.isValid(); block = block.next()) {
        for (auto it = block.begin(); !it.atEnd(); ++it) {
            auto fragment = it.fragment();
            if (!fragment.isValid()) continue;
            auto format = fragment.charFormat();
            if (!format.hasProperty(QTextFormat::ForegroundBrush)) continue;
            QColor old = format.foreground().color();
            QColor replacement;
            if (old == previous.text) replacement = current.text;
            else if (old == previous.dim) replacement = current.dim;
            else if (old == previous.success) replacement = current.success;
            else if (old == previous.error) replacement = current.error;
            if (replacement.isValid()) spans.push_back({fragment.position(), fragment.length(), replacement});
        }
    }
    QTextCursor cursor(document);
    for (const auto& span : spans) {
        cursor.setPosition(span.position);
        cursor.setPosition(span.position + span.length, QTextCursor::KeepAnchor);
        QTextCharFormat format;
        format.setForeground(span.color);
        cursor.mergeCharFormat(format);
    }
}

QString defaultMonospaceFamily() {
    // Resolve the generic "monospace" through fontconfig (Adwaita Mono, Noto Sans
    // Mono...). Not QFontDatabase::systemFont(FixedFont): asking the GTK platform
    // theme for its fonts before applyTheme changes the color scheme made Qt
    // re-resolve combo boxes, line edits and group boxes to the fixed font.
    QFont probe(QStringLiteral("monospace"));
    probe.setStyleHint(QFont::TypeWriter);
    const QString family = QFontInfo(probe).family();
    return family.isEmpty() ? QStringLiteral("Monospace") : family;
}

int defaultMonospaceSize() {
    const int size = QApplication::font().pointSize();
    return size > 0 ? std::clamp(size, 8, 16) : 10;
}

QFont monospaceFont(int delta) {
    QSettings s;
    QFont font(s.value("display/fontFamily", defaultMonospaceFamily()).toString());
    font.setStyleHint(QFont::Monospace);
    font.setPointSize(std::max(6, s.value("display/fontSize", defaultMonospaceSize()).toInt() + delta));
    return font;
}

void styleDataTable(QTableView* table, bool monospace) {
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setAlternatingRowColors(true);
    table->setTextElideMode(Qt::ElideMiddle);
    table->setWordWrap(false);
    table->setShowGrid(false);
    table->verticalHeader()->setVisible(false);
    table->horizontalHeader()->setHighlightSections(false);
    table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    // The font itself comes from the application sheet (see applyTheme).
    table->setProperty("monospace", monospace);
    // Rows sized to the font rather than the style's roomy default.
    table->verticalHeader()->setDefaultSectionSize(
        QFontMetrics(monospace ? monospaceFont(-1) : table->font()).height() + 8);
}

namespace {
// Keeps the hint label covering the viewport and visible only while empty.
class EmptyHintFilter : public QObject {
public:
    EmptyHintFilter(QAbstractItemView* view, QLabel* label)
        : QObject(view), viewport_(view->viewport()), model_(view->model()), label_(label) {}
    void update() {
        if (!viewport_ || !label_) return;
        label_->setGeometry(viewport_->rect().adjusted(16, 16, -16, -16));
        label_->setVisible(!model_ || model_->rowCount() == 0);
    }
protected:
    bool eventFilter(QObject* watched, QEvent* event) override {
        if (event->type() == QEvent::Resize || event->type() == QEvent::Show) update();
        return QObject::eventFilter(watched, event);
    }
private:
    // The viewport and the model, never the view: a QListWidget's own model
    // is deleted after the view part of it, and its rowsRemoved then arrives
    // when the object is no longer an item view (reading it as one is
    // undefined behaviour, which UBSan reports).
    QPointer<QWidget> viewport_;
    QPointer<QAbstractItemModel> model_;
    QPointer<QLabel> label_;
};
} // namespace

void setEmptyHint(QAbstractItemView* view, const QString& text) {
    auto* label = new QLabel(text, view->viewport());
    label->setAlignment(Qt::AlignCenter);
    label->setWordWrap(true);
    label->setProperty("secondary", true);
    label->setAttribute(Qt::WA_TransparentForMouseEvents);
    auto* filter = new EmptyHintFilter(view, label);
    view->viewport()->installEventFilter(filter);
    if (auto* model = view->model()) {
        auto refresh = [filter]() { filter->update(); };
        QObject::connect(model, &QAbstractItemModel::rowsInserted, filter, refresh);
        QObject::connect(model, &QAbstractItemModel::rowsRemoved, filter, refresh);
        QObject::connect(model, &QAbstractItemModel::modelReset, filter, refresh);
        QObject::connect(model, &QAbstractItemModel::layoutChanged, filter, refresh);
    }
    filter->update();
}

QLineEdit* makeTableFilter(QTableWidget* table, const QString& placeholder) {
    auto* filter = new QLineEdit;
    filter->setPlaceholderText(placeholder);
    filter->setClearButtonEnabled(true);
    QObject::connect(filter, &QLineEdit::textChanged, table, [table](const QString& text) {
        const QString needle = text.trimmed();
        for (int row = 0; row < table->rowCount(); ++row) {
            bool match = needle.isEmpty();
            for (int column = 0; !match && column < table->columnCount(); ++column)
                if (auto* item = table->item(row, column))
                    match = item->text().contains(needle, Qt::CaseInsensitive);
            table->setRowHidden(row, !match);
        }
    });
    return filter;
}

QString threadName(int pid, int tid) {
    if (pid <= 0) return {};
    QFile comm(QString("/proc/%1/task/%2/comm").arg(pid).arg(tid));
    QString name;
    if (comm.open(QIODevice::ReadOnly)) name = QString::fromUtf8(comm.readAll()).trimmed();
    if (tid == pid && name.size() == 15) {
        const QString exe = QFileInfo(QFile::symLinkTarget(QString("/proc/%1/exe").arg(pid))).fileName();
        if (exe.size() > name.size() && exe.startsWith(name)) name = exe;
    }
    return name;
}

QString threadLabel(int pid, int tid) {
    if (pid <= 0) return QString::number(tid);
    const QString name = threadName(pid, tid);
    if (tid == pid)
        return name.isEmpty() ? QCoreApplication::translate("Theme", "%1  (main)").arg(tid)
                              : QCoreApplication::translate("Theme", "%1  %2 (main)").arg(tid).arg(name);
    return name.isEmpty() ? QString::number(tid) : QString("%1  %2").arg(tid).arg(name);
}

QString formatByteSize(unsigned long long bytes) {
    static const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 4) { value /= 1024.0; ++unit; }
    if (unit == 0) return QString("%1 B").arg(bytes);
    // Whole numbers read cleaner ("4 KiB", not "4.0 KiB").
    if (value == static_cast<double>(static_cast<unsigned long long>(value)))
        return QString("%1 %2").arg(static_cast<unsigned long long>(value)).arg(units[unit]);
    return QString("%1 %2").arg(value, 0, 'f', value < 10 ? 1 : 0).arg(units[unit]);
}

} // namespace ce::gui
