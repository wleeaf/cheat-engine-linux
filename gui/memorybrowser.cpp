#include "arch/target_arch.hpp"
#include "gui/icons.hpp"
#include "gui/memorybrowser.hpp"
#include <bit>
#include "debug/patch.hpp"
#include "gui/memviewpreferences.hpp"
#include "gui/theme.hpp"
#include <QMenuBar>
#include "core/injection_gen.hpp"
#include "arch/assembler.hpp"
#include "arch/cpu_flags.hpp"
#include "analysis/code_analysis.hpp"
#include "core/expression.hpp"
#include "core/value_io.hpp"
#include <charconv>

#include <QPainter>
#include <QImage>
#include <QDialog>
#include <QTableWidget>
#include <QHeaderView>
#include <QScrollBar>
#include <QKeyEvent>
#include <QWheelEvent>
#include <QMouseEvent>
#include <QContextMenuEvent>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QLabel>
#include <QInputDialog>
#include <QFileDialog>
#include <QMessageBox>
#include <QApplication>
#include <QClipboard>
#include <QMenu>
#include <QAction>
#include <QToolButton>
#include <QStatusBar>
#include <QSettings>
#include <QFontMetrics>
#include <QRegularExpression>
#include <QShortcut>
#include <QFile>
#include <cstring>
#include <cctype>
#include <algorithm>
#include <sstream>

namespace ce::gui {

// Theme-aware palette for the custom-painted hex/disassembler views, so they are
// light on the light theme and dark on the dark theme (they can't inherit the Qt
// stylesheet because they paint every pixel themselves).
struct MvColors {
    QColor bg, addr, text, dim, selection, ascii, symbol, condJump, jump,
           operand, targetTint, comment, srcAnno, currentIp;
};
static MvColors mvColors() {
    if (ce::gui::isDarkTheme())
        return { QColor(0x1e,0x1e,0x2e), QColor(0x89,0xb4,0xfa), QColor(0xcd,0xd6,0xf4),
                 QColor(0xa6,0xad,0xc8), QColor(0x45,0x47,0x5a), QColor(0xa6,0xad,0xc8),
                 QColor(0xf9,0xe2,0xaf), QColor(0xfa,0xb3,0x87), QColor(0x89,0xb4,0xfa),
                 QColor(0xcd,0xd6,0xf4), QColor(0x2d,0x40,0x3a), QColor(0xa6,0xe3,0xa1),
                 QColor(0x94,0xe2,0xd5), QColor(0x40,0x62,0x3a) };
    return   { QColor(0xff,0xff,0xff), QColor(0x00,0x00,0xc0), QColor(0x00,0x00,0x00),
               QColor(0x60,0x67,0x77), QColor(0xcc,0xe8,0xff), QColor(0x50,0x50,0x50),
               QColor(0x80,0x60,0x00), QColor(0xc0,0x40,0x00), QColor(0x00,0x00,0xc0),
               QColor(0x3a,0x42,0x52), QColor(0xd8,0xef,0xe0), QColor(0x1f,0x7a,0x33),
               QColor(0x0e,0x74,0x90), QColor(0xb6,0xe6,0xa8) };
}

// Effective address of an instruction's RIP-relative memory operand (or 0).
static uintptr_t ripEffectiveAddress(const ce::Instruction& inst);
// Parse an AOB string into byte values (-1 = wildcard); {} if unparseable.
static std::vector<int> parseAob(const QString& s);

// ═══════════════════════════════════════════════════════════════
// HexView
// ═══════════════════════════════════════════════════════════════

// The scrollbar maps the process's *readable* memory, flattened (gaps removed),
// onto a fixed number of steps. So the handle position is the real fraction of
// mapped memory you're looking at, and it stays where you drag it (no snap-back).
// The wheel/keys give per-row precision within that.
static constexpr int kScrollSteps = 1'000'000;

// FlatMem (base/end regions + total) lives in the header so the views can cache it.
static FlatMem buildFlatMem(ce::ProcessHandle* proc) {
    FlatMem f;
    if (!proc) return f;
    for (const auto& r : proc->queryRegions()) {
        if (!(r.protection & ce::MemProt::Read) || r.size == 0) continue;
        f.regions.push_back({r.base, r.base + r.size});
        f.total += r.size;
    }
    std::sort(f.regions.begin(), f.regions.end());
    return f;
}
// Scrollbar value [0,kScrollSteps] for an address's position in flattened memory.
static int flatAddrToValue(const FlatMem& f, uintptr_t addr) {
    if (f.empty()) return 0;
    uint64_t cum = 0;
    for (const auto& [b, e] : f.regions) {
        if (addr < b) break;                       // in a gap before this region
        if (addr < e) { cum += (addr - b); break; }
        cum += (e - b);
    }
    return static_cast<int>((cum * static_cast<uint64_t>(kScrollSteps)) / f.total);
}
// Inverse: the address at a given scrollbar value.
static uintptr_t flatValueToAddr(const FlatMem& f, int value, uintptr_t fallback) {
    if (f.empty()) return fallback;
    uint64_t target = (static_cast<uint64_t>(value) * f.total) / kScrollSteps;
    uint64_t cum = 0;
    for (const auto& [b, e] : f.regions) {
        uint64_t sz = e - b;
        if (target < cum + sz) return b + (target - cum);
        cum += sz;
    }
    return f.regions.back().second;
}

HexView::HexView(QWidget* parent) : QAbstractScrollArea(parent) {
    hexUpper_ = QSettings().value("display/hexUpper", false).toBool();
    addrDigits_ = QSettings().value("display/addressWidth", 1).toInt() == 0 ? 8 : 16;
    setFont(monoFont_);
    QFontMetrics fm(monoFont_);
    charW_ = fm.horizontalAdvance('0');
    charH_ = fm.height();
    setMinimumHeight(charH_ * 8);
    viewport()->setCursor(Qt::IBeamCursor);
    setFocusPolicy(Qt::StrongFocus);
    // Drag/click the scrollbar to jump to that fraction of flattened readable
    // memory (absolute), so the handle reflects where you are and stays there.
    connect(verticalScrollBar(), &QScrollBar::valueChanged, this, [this](int v) {
        uintptr_t a = flatValueToAddr(flatMem_, v, address_) & ~static_cast<uintptr_t>(bytesPerRow_ - 1);
        if (a != address_) { uintptr_t old = address_; address_ = a; keepSelectionAnchored(old); refresh(); }
    });
    // On release, re-sync the handle to the (aligned) address it landed on.
    connect(verticalScrollBar(), &QScrollBar::sliderReleased, this, [this]() { updateScrollBar(); });
}

uintptr_t HexView::cursorAddress() const {
    if (selectedOffset_ < 0) return address_;
    return address_ + (uintptr_t)selectedOffset_;
}

static int hexGroupBytes(HexView::DisplayType t);
static int hexGroupChars(HexView::DisplayType t);

// Pixel width of the hex column for the current display type. Single source of
// truth for paintEvent, byteOffsetAt, and mousePressEvent — they must agree or the
// ASCII-column boundary and click hit-testing drift apart in grouped modes.
int HexView::hexColWidth() const {
    return (displayType_ == DisplayType::Byte)
        ? charW_ * 3 * bytesPerRow_ + charW_
        : (bytesPerRow_ / hexGroupBytes(displayType_)) * charW_ * (hexGroupChars(displayType_) + 1);
}

int HexView::byteOffsetAt(QPoint p) const {
    if (charW_ <= 0 || charH_ <= 0) return -1;
    int row = p.y() / charH_;
    if (row < 0) return -1;
    int addrColW = addrColumnWidth();
    int hexColW = hexColWidth();
    int x = p.x() + horizontalScrollBar()->value();
    if (x < addrColW) return -1;
    // Hex column: 3 chars per byte (byte mode) or one field per N-byte group.
    int col = -1;
    if (x < addrColW + hexColW) {
        x -= addrColW;
        if (displayType_ != DisplayType::Byte) {
            int fieldW = charW_ * (hexGroupChars(displayType_) + 1);
            int g = fieldW > 0 ? x / fieldW : 0;
            col = g * hexGroupBytes(displayType_);   // group's first byte
            if (col >= bytesPerRow_) col = -1;
        } else
        // Reverse-map x into a byte column. Each byte takes 3*charW_; the gap before col 8 adds charW_.
        for (int c = 0; c < bytesPerRow_; ++c) {
            int colStart = c * 3 * charW_ + (c >= 8 ? charW_ : 0);
            int colEnd = colStart + 3 * charW_;
            if (x >= colStart && x < colEnd) { col = c; break; }
        }
    } else {
        int asciiX = addrColW + hexColW + charW_;
        if (x >= asciiX) {
            int c = (x - asciiX) / charW_;
            if (c >= 0 && c < bytesPerRow_) col = c;
        }
    }
    if (col < 0) return -1;
    int offset = row * bytesPerRow_ + col;
    if (offset >= (int)cache_.size()) return -1;
    return offset;
}

void HexView::mousePressEvent(QMouseEvent* e) {
    QPoint pt = e->position().toPoint();
    int off = byteOffsetAt(pt);
    if (off >= 0) {
        // Shift+click extends the selection from the current cursor; a plain click
        // starts a fresh single-byte selection (and a drag anchor for mouseMove).
        if ((e->modifiers() & Qt::ShiftModifier) && selectedOffset_ >= 0)
            selAnchor_ = selectedOffset_;
        else
            selAnchor_ = -1;
        selectedOffset_ = off;
        editNibble_ = 0;   // fresh byte, edit high nibble first
        // Editing happens in whichever column was clicked: hex digits vs. chars.
        // The hex column width must match byteOffsetAt/paintEvent for the current
        // display type, or the ASCII-column boundary is wrong in grouped modes.
        int addrColW = addrColumnWidth();
        int hexColW = hexColWidth();
        editAscii_ = pt.x() + horizontalScrollBar()->value() >= addrColW + hexColW + charW_;
        viewport()->update();
        emit cursorMoved(address_ + (uintptr_t)off);
    }
    QAbstractScrollArea::mousePressEvent(e);
}

void HexView::mouseMoveEvent(QMouseEvent* e) {
    // Drag with the left button held extends a byte range from the press point.
    if (!(e->buttons() & Qt::LeftButton)) { QAbstractScrollArea::mouseMoveEvent(e); return; }
    int off = byteOffsetAt(e->position().toPoint());
    if (off >= 0 && off != selectedOffset_) {
        if (selAnchor_ < 0) selAnchor_ = selectedOffset_;  // begin range at the press byte
        selectedOffset_ = off;
        editNibble_ = 0;
        viewport()->update();
        emit cursorMoved(address_ + (uintptr_t)off);
    }
    QAbstractScrollArea::mouseMoveEvent(e);
}

void HexView::contextMenuEvent(QContextMenuEvent* e) {
    int off = byteOffsetAt(e->pos());
    // Right-clicking inside an existing range keeps it (so "Copy selection" acts
    // on the drag); clicking elsewhere starts a fresh single-byte selection.
    if (off >= 0) {
        int lo, hi;
        if (!(selRange(lo, hi) && off >= lo && off <= hi)) { selAnchor_ = -1; selectedOffset_ = off; }
    }
    viewport()->update();

    // Actions work on the selection's first byte (a drag ends wherever the
    // mouse stopped).
    int firstLo = 0, firstHi = 0;
    const int startOffset = selRange(firstLo, firstHi) ? firstLo : selectedOffset_;
    uintptr_t addr = (startOffset >= 0) ? address_ + startOffset : address_;
    // Capture the byte by value: the auto-refresh timer can resize cache_ or
    // reset selectedOffset_ while menu.exec() runs, so re-reading it in the
    // handler afterwards would be out-of-bounds.
    bool haveByte = startOffset >= 0 && startOffset < (int)cache_.size();
    uint8_t selByte = haveByte ? cache_[startOffset] : 0;
    // Capture the selected range as (start address, count) so a resize mid-menu
    // can't invalidate it; the bytes are re-read from the process on demand.
    int selLo = -1, selHi = -1;
    int selCount = selRange(selLo, selHi) ? (selHi - selLo + 1) : 0;
    uintptr_t selAddr = selCount > 0 ? address_ + (uintptr_t)selLo : addr;

    QMenu menu(this);
    menu.addAction(tr("Address: 0x%1").arg(addr, 16, 16, QChar('0')))->setEnabled(false);
    menu.addSeparator();

    auto* copyAddr = menu.addAction(icon(IconId::Copy), tr("Copy address"));
    auto* copyByte = haveByte
        ? menu.addAction(tr("Copy byte (0x%1)").arg(selByte, 2, 16, QChar('0')))
        : nullptr;
    // Selection-based copy appears only for a real multi-byte range (a drag or
    // shift-click); a single byte keeps the fixed "Copy 16 bytes" shortcut.
    QAction* copySelAob = selCount > 1
        ? menu.addAction(tr("Copy selection as AOB (%1 bytes)").arg(selCount)) : nullptr;
    QAction* copySelHex = selCount > 1
        ? menu.addAction(tr("Copy selection (hex, no spaces)")) : nullptr;
    QAction* fillSel = selCount > 1
        ? menu.addAction(tr("Fill selection (%1 bytes) with…").arg(selCount)) : nullptr;
    auto* copyAob = menu.addAction(tr("Copy 16 bytes as AOB"));
    auto* gotoAct = menu.addAction(tr("Goto…"));
    auto* followPtr = menu.addAction(tr("Follow pointer here (qword)"));
    auto* addToList = menu.addAction(icon(IconId::AddAddress), tr("Add address to the list"));
    // Paste an AOB from the clipboard into memory at the cursor (patch), CE-style.
    const auto clipAob = parseAob(QApplication::clipboard()->text());
    QAction* pasteAct = clipAob.empty() ? nullptr
        : menu.addAction(tr("Paste %1 bytes here").arg(clipAob.size()));

    menu.addSeparator();
    auto* findWrites = menu.addAction(icon(IconId::Edit), tr("Find what writes this address"));
    auto* findAccesses = menu.addAction(icon(IconId::Scan), tr("Find what accesses this address"));

    // Bytes-per-row display option (CE's memory-view width). bytesPerRow_
    // parameterizes paint/hit-testing/refresh, so changing it adapts everything.
    menu.addSeparator();
    auto* bprMenu = menu.addMenu(tr("Bytes per row"));
    // 64 divides by every display-type group size (1/2/4/8), so grouping stays valid.
    for (int n : {8, 16, 32, 64}) {
        auto* a = bprMenu->addAction(QString::number(n));
        a->setCheckable(true);
        a->setChecked(bytesPerRow_ == n);
        connect(a, &QAction::triggered, this, [this, n]() {
            bytesPerRow_ = n;
            QSettings().setValue("memview/bytesPerRow", n);   // persist (loaded on next open)
            selectedOffset_ = -1; selAnchor_ = -1;
            updateScrollBar();
            refresh();
        });
    }

    // Display type (CE's "Display as"): interpret the grid as byte/word/dword/etc.
    auto* dtMenu = menu.addMenu(tr("Display type"));
    const std::pair<const char*, DisplayType> dtChoices[] = {
        {QT_TRANSLATE_NOOP("ce::gui::HexView", "Byte"), DisplayType::Byte},
        {QT_TRANSLATE_NOOP("ce::gui::HexView", "Word (2)"), DisplayType::Word},
        {QT_TRANSLATE_NOOP("ce::gui::HexView", "Dword (4)"), DisplayType::Dword},
        {QT_TRANSLATE_NOOP("ce::gui::HexView", "Qword (8)"), DisplayType::Qword},
        {QT_TRANSLATE_NOOP("ce::gui::HexView", "Float"), DisplayType::Float},
        {QT_TRANSLATE_NOOP("ce::gui::HexView", "Double"), DisplayType::Double},
    };
    for (auto& [name, dt] : dtChoices) {
        auto* a = dtMenu->addAction(tr(name));
        a->setCheckable(true);
        a->setChecked(displayType_ == dt);
        connect(a, &QAction::triggered, this, [this, dt]() {
            setDisplayType(dt);
            QSettings().setValue("memview/displayType", static_cast<int>(dt));  // persist
        });
    }

    QAction* picked = menu.exec(e->globalPos());
    if (!picked) return;

    auto* clip = QApplication::clipboard();
    if (picked == copyAddr) {
        clip->setText(QString("0x%1").arg(addr, 0, 16));
    } else if (copyByte && picked == copyByte) {
        clip->setText(QString("%1").arg(selByte, 2, 16, QChar('0')));
    } else if (picked == copyAob) {
        // Copy 16 bytes from the cursor as an "XX XX .." AOB string (for AA /
        // aobscan). Unreadable bytes become the "??" wildcard.
        uint8_t b[16] = {};
        size_t got = 0;
        if (proc_) { auto r = proc_->read(addr, b, sizeof(b)); got = (r && *r > 0) ? *r : 0; }
        QStringList toks;
        for (size_t i = 0; i < sizeof(b); ++i)
            toks << (i < got ? QString("%1").arg(b[i], 2, 16, QChar('0')).toUpper()
                             : QStringLiteral("??"));
        clip->setText(toks.join(' '));
    } else if ((copySelAob && picked == copySelAob) || (copySelHex && picked == copySelHex)) {
        // Re-read the selected range straight from the target so the copy is exact
        // even if the on-screen cache scrolled or refreshed while the menu was up.
        std::vector<uint8_t> buf(selCount);
        size_t got = 0;
        if (proc_) { auto r = proc_->read(selAddr, buf.data(), buf.size()); got = (r && *r > 0) ? *r : 0; }
        const bool spaced = (picked == copySelAob);
        QString out;
        out.reserve(selCount * (spaced ? 3 : 2));
        for (int i = 0; i < selCount; ++i) {
            if (spaced && i) out += ' ';
            out += (i < (int)got) ? QString("%1").arg(buf[i], 2, 16, QChar('0')).toUpper()
                                  : QStringLiteral("??");
        }
        clip->setText(out);
    } else if (fillSel && picked == fillSel) {
        // Fill the selected range with one byte value (patch), CE-style.
        bool ok = false;
        QString v = QInputDialog::getText(this, tr("Fill selection"), tr("Fill byte (hex):"),
                                          QLineEdit::Normal, "00", &ok);
        bool hok = false;
        int b = v.trimmed().toInt(&hok, 16);
        if (ok && hok && b >= 0 && b <= 255) fillSelection(static_cast<uint8_t>(b));
    } else if (picked == gotoAct) {
        emit requestGoto(addr);
    } else if (picked == followPtr) {
        // Jump both views to where the pointer under the cursor points -- manual pointer
        // traversal, like CE's memory view. pointerAt() sizes the read to the target
        // (4 bytes on a 32-bit process, 8 on a 64-bit one).
        if (auto p=pointerValueAt(addr)) emit requestGoto(*p);
    } else if (picked == addToList) {
        emit requestAddToList(addr, valueTypeForDisplay());
    } else if (pasteAct && picked == pasteAct) {
        pasteBytes(clip->text());   // patch memory at the cursor with the clipboard AOB
    } else if (picked == findWrites) {
        emit requestFindWhatAccesses(addr, /*writesOnly=*/true);
    } else if (picked == findAccesses) {
        emit requestFindWhatAccesses(addr, /*writesOnly=*/false);
    }
}

std::optional<uintptr_t> HexView::pointerValueAt(uintptr_t addr) const {
    if (!proc_) return std::nullopt;
    ce::ValueIoOptions options;options.isSigned=false;
    auto value=ce::readTypedValue(*proc_,addr,ce::ValueType::Pointer,options);
    if (!value) return std::nullopt;
    std::string_view text=*value;
    if (text.starts_with("0x")) text.remove_prefix(2);
    uintptr_t pointer=0;auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),pointer,16);
    if (error!=std::errc{} || end!=text.data()+text.size()) return std::nullopt;
    return pointer;
}
void HexView::setAddress(uintptr_t addr) {
    address_ = addr & ~0xFULL; // Align to 16
    // The cursor goes to the byte jumped to: an offset kept from the old
    // window would send typed digits to an unrelated byte.
    selectedOffset_ = static_cast<int>(addr - address_);
    selAnchor_ = -1;
    editNibble_ = 0;
    refresh();
    // A jump re-reads the memory map (allocations come and go) and moves the
    // handle to where the view now is.
    flatMem_ = {};
    updateScrollBar();
}

int HexView::visibleRows() const {
    return viewport()->height() / charH_;
}

void HexView::updateScrollBar() {
    auto* sb = verticalScrollBar();
    if (flatMem_.empty() && proc_) flatMem_ = buildFlatMem(proc_);
    QSignalBlocker block(sb);
    sb->setRange(0, kScrollSteps);
    uint64_t pageBytes = static_cast<uint64_t>(std::max(1, visibleRows())) * bytesPerRow_;
    sb->setPageStep(flatMem_.total ? static_cast<int>(std::max<uint64_t>(1, pageBytes * kScrollSteps / flatMem_.total)) : 1);
    sb->setSingleStep(std::max(1, sb->pageStep() / 8));
    // Position the handle at the current address; don't move it while the user is
    // dragging (that would fight the drag and make the pane look stuck).
    if (!sb->isSliderDown())
        sb->setValue(flatAddrToValue(flatMem_, address_));
}

// Move the view by `rows` (negative = up), with the same readability guards as
// the wheel: never underflow past 0, and only move up onto memory that is
// actually mapped so the pane can't get stranded in an unmapped gap.
void HexView::keepSelectionAnchored(uintptr_t oldAddr) {
    if (selectedOffset_ < 0) return;                       // nothing selected
    // The window moved by (address_ - oldAddr) bytes; move the offsets the other way
    // so the highlighted bytes keep their absolute addresses. Scrolls are row-aligned,
    // so a column-aligned selection stays column-aligned.
    long delta = static_cast<long>(static_cast<intptr_t>(address_) -
                                   static_cast<intptr_t>(oldAddr));
    long newSel = selectedOffset_ - delta;
    long newAnc = (selAnchor_ >= 0) ? selAnchor_ - delta : -1;
    const long visible = static_cast<long>(visibleRows()) * bytesPerRow_;
    auto offscreen = [&](long o) { return o < 0 || o >= visible; };
    if (offscreen(newSel) || (newAnc >= 0 && offscreen(newAnc))) {
        selectedOffset_ = -1; selAnchor_ = -1;             // scrolled out of view
    } else {
        selectedOffset_ = static_cast<int>(newSel);
        selAnchor_ = static_cast<int>(newAnc);
    }
}

void HexView::scrollRows(int rows) {
    if (rows == 0) return;
    const uintptr_t oldAddr = address_;
    if (rows < 0) {
        const uintptr_t step = static_cast<uintptr_t>(-rows) * bytesPerRow_;
        uintptr_t target = (address_ > step) ? address_ - step : 0;
        if (proc_ && target != address_) {
            uint8_t probe = 0;
            auto pr = proc_->read(target, &probe, 1);
            if (pr && *pr == 1) address_ = target;
        } else {
            address_ = target;
        }
    } else {
        const uintptr_t step = static_cast<uintptr_t>(rows) * bytesPerRow_;
        if (UINTPTR_MAX - address_ >= step) address_ += step;   // stop at the top of the address space
    }
    keepSelectionAnchored(oldAddr);
    refresh();
    updateScrollBar();   // keyboard and wheel moves move the handle too
}

void HexView::refresh() {
    int rows = visibleRows() + 1;
    size_t total = rows * bytesPerRow_;
    cache_.resize(total);
    if (proc_) {
        auto r = proc_->read(address_, cache_.data(), total);
        // Zero any bytes not actually read (partial read or failure) so the
        // grid never renders stale data past the readable end of the region.
        size_t got = r ? *r : 0;
        readableBytes_ = got;
        const auto order = proc_->byteOrder();   // per process; by address costs a module walk on Wine
        const auto host = std::endian::native == std::endian::little ? ce::ByteOrder::Little : ce::ByteOrder::Big;
        swapGroups_ = order != ce::ByteOrder::Unknown && order != host;
        if (got < cache_.size())
            std::fill(cache_.begin() + got, cache_.end(), 0);
    } else {
        readableBytes_ = 0;
        std::fill(cache_.begin(), cache_.end(), 0);
    }
    // Change highlight (CE-style): flag bytes that differ from the previous refresh at
    // the SAME address, so live-changing values light up. A fresh address resets the
    // baseline, so navigating never paints a whole page as "changed".
    changed_.assign(cache_.size(), 0);
    if (prevAddress_ == address_ && prevCache_.size() == cache_.size()) {
        size_t n = std::min(cache_.size(), readableBytes_);
        for (size_t i = 0; i < n; ++i)
            changed_[i] = (cache_[i] != prevCache_[i]) ? 1 : 0;
    }
    prevCache_ = cache_;
    prevAddress_ = address_;
    // cache_ may have shrunk (window resized smaller); drop a now-stale selection
    // so the context menu does not dereference past the end of cache_.
    if (selectedOffset_ >= (int)cache_.size()) selectedOffset_ = -1;
    if (selAnchor_ >= (int)cache_.size()) selAnchor_ = -1;
    viewport()->update();
}

void HexView::resizeEvent(QResizeEvent* e) {
    QAbstractScrollArea::resizeEvent(e);
    updateScrollBar();
    refresh();
}

static int hexGroupBytes(HexView::DisplayType t) {
    switch (t) {
        case HexView::DisplayType::Word:  return 2;
        case HexView::DisplayType::Dword: case HexView::DisplayType::Float:  return 4;
        case HexView::DisplayType::Qword: case HexView::DisplayType::Double: return 8;
        default: return 1;
    }
}

static int hexGroupChars(HexView::DisplayType t) {
    switch (t) {
        case HexView::DisplayType::Word:   return 4;
        case HexView::DisplayType::Dword:  return 8;
        case HexView::DisplayType::Qword:  return 16;
        case HexView::DisplayType::Float:  return 14;   // e.g. "-1.234568e+10"
        case HexView::DisplayType::Double: return 18;
        default: return 2;
    }
}

// Format `bytes` as one display value for the current type, in the target's
// byte order (a big-endian gdb stub's dword is not the host's).
static QString formatHexGroup(const uint8_t* raw, HexView::DisplayType t, bool swap) {
    uint8_t ordered[8];
    const int n = t == HexView::DisplayType::Word ? 2
                : (t == HexView::DisplayType::Qword || t == HexView::DisplayType::Double) ? 8 : 4;
    for (int i = 0; i < n; ++i) ordered[i] = swap ? raw[n - 1 - i] : raw[i];
    const uint8_t* bytes = t == HexView::DisplayType::Byte ? raw : ordered;
    switch (t) {
        case HexView::DisplayType::Word:  { uint16_t v; std::memcpy(&v, bytes, 2); return QString("%1").arg(v, 4, 16, QChar('0')); }
        case HexView::DisplayType::Dword: { uint32_t v; std::memcpy(&v, bytes, 4); return QString("%1").arg(v, 8, 16, QChar('0')); }
        case HexView::DisplayType::Qword: { quint64 v; std::memcpy(&v, bytes, 8); return QString("%1").arg(v, 16, 16, QChar('0')); }
        case HexView::DisplayType::Float: { float v;  std::memcpy(&v, bytes, 4); return QString::number(v, 'g', 6); }
        case HexView::DisplayType::Double:{ double v; std::memcpy(&v, bytes, 8); return QString::number(v, 'g', 8); }
        default: { return QString("%1").arg(bytes[0], 2, 16, QChar('0')); }
    }
}

void HexView::paintEvent(QPaintEvent*) {
    QPainter p(viewport());
    p.setFont(monoFont_);

    int rows = visibleRows();
    int addrColW = addrColumnWidth();     // "0x0000000000000000"
    int hexColW = hexColWidth();
    int asciiX = addrColW + hexColW + charW_;

    // Background (theme-aware)
    const MvColors c = mvColors();
    p.fillRect(viewport()->rect(), c.bg);
    int contentWidth = addrColumnWidth() + hexColWidth() + charW_ * (bytesPerRow_ + 1);
    int maximum = std::max(0, contentWidth - viewport()->width());
    if (horizontalScrollBar()->maximum() != maximum) {
        QMetaObject::invokeMethod(this, [this, maximum]() {
            horizontalScrollBar()->setRange(0, maximum);
            horizontalScrollBar()->setPageStep(viewport()->width());
            horizontalScrollBar()->setSingleStep(charW_);
        }, Qt::QueuedConnection);
    }
    p.translate(-horizontalScrollBar()->value(), 0);
    p.setPen(c.addr);
    // Bytes that changed since the last refresh paint red (bright on dark, deep on
    // light), the way CE flags live-changing memory.
    const QColor changedCol = c.bg.lightness() < 128 ? QColor(0xf3, 0x8b, 0xa8)
                                                     : QColor(0xc0, 0x00, 0x00);
    auto byteChanged = [this](int idx) {
        return idx >= 0 && idx < (int)changed_.size() && changed_[idx];
    };

    for (int row = 0; row < rows && row * bytesPerRow_ < (int)cache_.size(); ++row) {
        int y = (row + 1) * charH_;
        uintptr_t rowAddr = address_ + row * bytesPerRow_;

        // Address
        p.setPen(c.addr);
        {
            QString as = QString("%1").arg(rowAddr, addrDigits_, 16, QChar('0'));
            p.drawText(charW_, y, hexUpper_ ? as.toUpper() : as);
        }

        // Hex bytes. Byte mode keeps the classic per-byte grid (with edit cursor
        // and zero-dimming); wider display types group N bytes into one value.
        if (displayType_ == DisplayType::Byte) {
            for (int col = 0; col < bytesPerRow_; ++col) {
                int idx = row * bytesPerRow_ + col;
                if (idx >= (int)cache_.size()) break;
                uint8_t b = cache_[idx];

                int x = addrColW + col * charW_ * 3;
                if (col >= 8) x += charW_; // keep every byte after the gap aligned

                // Selection highlight across the selected byte range (single byte
                // when not dragging / shift-selecting).
                if (int lo, hi; selRange(lo, hi) && idx >= lo && idx <= hi) {
                    p.fillRect(x - 1, y - charH_ + 2, charW_ * 2 + 2, charH_,
                               c.selection);
                }

                // Unreadable bytes render as a dim "??" so they read as "no
                // memory here", not as an actual zero value.
                bool readable = idx < (int)readableBytes_;
                p.setPen(!readable ? c.dim
                         : byteChanged(idx) ? changedCol
                         : (b == 0 ? c.dim : c.text));
                QString bs = QString("%1").arg(b, 2, 16, QChar('0'));
                p.drawText(x, y, readable ? (hexUpper_ ? bs.toUpper() : bs)
                                          : QStringLiteral("??"));
            }
        } else {
            int gsize = hexGroupBytes(displayType_);
            int fieldW = charW_ * (hexGroupChars(displayType_) + 1);
            for (int g = 0; g * gsize < bytesPerRow_; ++g) {
                int idx = row * bytesPerRow_ + g * gsize;
                if (idx + gsize > (int)cache_.size()) break;
                bool readable = idx + gsize <= (int)readableBytes_;
                bool grpChanged = false;
                for (int j = 0; j < gsize; ++j) if (byteChanged(idx + j)) { grpChanged = true; break; }
                p.setPen(!readable ? c.dim : (grpChanged ? changedCol : c.text));
                QString gs = formatHexGroup(&cache_[idx], displayType_, swapGroups_);
                p.drawText(addrColW + g * fieldW, y,
                           readable ? (hexUpper_ ? gs.toUpper() : gs)
                                    : QString(hexGroupChars(displayType_), QChar('?')));
            }
        }

        // ASCII (with the same selection highlight as the hex column)
        for (int col = 0; col < bytesPerRow_; ++col) {
            int idx = row * bytesPerRow_ + col;
            if (idx >= (int)cache_.size()) break;
            uint8_t b = cache_[idx];
            int ax = asciiX + col * charW_;
            if (int lo, hi; selRange(lo, hi) && idx >= lo && idx <= hi)
                p.fillRect(ax, y - charH_ + 2, charW_, charH_, c.selection);
            p.setPen(byteChanged(idx) && idx < (int)readableBytes_ ? changedCol : c.ascii);
            char ch = (idx < (int)readableBytes_ && b >= 32 && b < 127) ? (char)b : '.';
            p.drawText(ax, y, QString(QChar(ch)));
        }
    }
}

bool HexView::writeAllowed(uintptr_t addr, size_t len) {
    const QString reason = writeCheck_ ? writeCheck_(addr, len) : QString();
    if (reason.isEmpty()) return true;
    emit writeRefused(reason);
    return false;
}

bool HexView::pokeByte(uintptr_t addr, uint8_t value) {
    if (!proc_ || !writeAllowed(addr, 1)) return false;
    auto r = proc_->write(addr, &value, 1);
    if (!r || *r < 1) {
        // A read-only data page (write() already handles code pages): make it
        // writable, write, and give it its old protection back afterwards,
        // instead of leaving the page writable and executable.
        const uintptr_t page = addr & ~uintptr_t{0xfff};
        const bool already = std::any_of(unprotected_.begin(), unprotected_.end(),
                                         [page](const auto& entry) { return entry.first == page; });
        if (!already) {
            const auto region = proc_->queryRegion(addr);
            if (!region || (region->protection & ce::MemProt::Write)) return false;
            if (!proc_->protect(page, 1, region->protection | ce::MemProt::Write)) return false;
            unprotected_.emplace_back(page, region->protection);
        }
        r = proc_->write(addr, &value, 1);
        if (!writeBatch_) endWriteBatch();
        if (!r || *r < 1) return false;
    }
    return true;
}

void HexView::endWriteBatch() {
    if (writeBatch_ > 0) --writeBatch_;
    if (writeBatch_ || !proc_) return;
    for (const auto& [page, protection] : unprotected_) (void)proc_->protect(page, 1, protection);
    unprotected_.clear();
}

// Parse an "array of bytes" string ("90 90 c3", "9090c3", "?? c3") into byte values,
// where -1 marks a wildcard (leave that byte untouched). Returns {} if unparseable.
static std::vector<int> parseAob(const QString& s) {
    QString t = s.simplified();
    if (t.isEmpty()) return {};
    QStringList toks;
    if (t.contains(' ')) {
        toks = t.split(' ', Qt::SkipEmptyParts);
    } else {
        if (t.size() % 2 != 0) return {};           // bare hex must be whole bytes
        for (int i = 0; i + 1 < t.size(); i += 2) toks << t.mid(i, 2);
    }
    std::vector<int> out;
    out.reserve(toks.size());
    for (const QString& tok : toks) {
        if (tok == "??" || tok == "?" || tok == "*" || tok.compare("xx", Qt::CaseInsensitive) == 0) {
            out.push_back(-1);
            continue;
        }
        bool ok = false;
        int v = tok.toInt(&ok, 16);
        if (!ok || v < 0 || v > 255) return {};     // not a valid AOB -> reject the whole thing
        out.push_back(v);
    }
    return out;
}

int HexView::pasteBytes(const QString& aob) {
    if (!proc_) return 0;
    const auto bytes = parseAob(aob);
    if (bytes.empty()) return 0;
    int lo = 0, hi = 0;   // paste at the selection's first byte
    const int first = selRange(lo, hi) ? lo : selectedOffset_;
    const uintptr_t start = address_ + static_cast<uintptr_t>(first >= 0 ? first : 0);
    if (!writeAllowed(start, bytes.size())) return 0;   // all or nothing, not up to the breakpoint
    int n = 0;
    beginWriteBatch();
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (bytes[i] < 0) continue;   // wildcard: leave the existing byte in place
        if (pokeByte(start + i, static_cast<uint8_t>(bytes[i]))) ++n;
    }
    endWriteBatch();
    refresh();
    return n;
}

int HexView::fillSelection(uint8_t value) {
    int lo, hi;
    if (!proc_ || !selRange(lo, hi) || hi <= lo) return 0;   // needs a real multi-byte range
    if (!writeAllowed(address_ + static_cast<uintptr_t>(lo), static_cast<size_t>(hi - lo + 1))) return 0;
    int n = 0;
    beginWriteBatch();
    for (int i = lo; i <= hi; ++i)
        if (pokeByte(address_ + static_cast<uintptr_t>(i), value)) ++n;
    endWriteBatch();
    refresh();
    return n;
}

void HexView::keyPressEvent(QKeyEvent* e) {
    int rows = visibleRows();
    QString t = e->text();
    // Clipboard shortcuts take priority over the hex/ascii typing path. Ctrl+V pastes
    // an AOB into memory at the cursor; Ctrl+C copies the selected bytes as an AOB.
    if (e->matches(QKeySequence::Paste)) {
        pasteBytes(QApplication::clipboard()->text());
        return;
    }
    if (e->matches(QKeySequence::SelectAll) && !cache_.empty()) {
        // Select every readable byte in the window (then Copy/Fill acts on the block).
        int last = static_cast<int>(std::min(cache_.size(), readableBytes_)) - 1;
        if (last < 0) last = static_cast<int>(cache_.size()) - 1;
        selAnchor_ = 0; selectedOffset_ = last;
        viewport()->update();
        return;
    }
    if (int lo, hi; e->matches(QKeySequence::Copy) && selRange(lo, hi)) {
        QString aob;
        for (int i = lo; i <= hi && i < (int)cache_.size(); ++i)
            aob += QString("%1 ").arg(cache_[i], 2, 16, QChar('0'));
        QApplication::clipboard()->setText(aob.trimmed());
        return;
    }
    // ASCII-column editing: typing a printable character overwrites the byte.
    if (editAscii_ && selectedOffset_ >= 0 && selectedOffset_ < (int)cache_.size() &&
        t.size() == 1) {
        char c = t[0].toLatin1();
        if (c >= 0x20 && c < 0x7f) {
            if (pokeByte(address_ + (uintptr_t)selectedOffset_, (uint8_t)c)) {
                selAnchor_ = -1;   // editing collapses a range to the edited byte
                cache_[selectedOffset_] = (uint8_t)c;
                if (selectedOffset_ + 1 < (int)cache_.size()) ++selectedOffset_;
            }
            viewport()->update();
            return;
        }
    }

    // In-place hex editing: with a byte selected, typing a hex digit edits the
    // high then low nibble (CE-style), writing to the target and advancing.
    // Byte display only: a grouped value (Word, Dword, Float...) shows its bytes
    // in value order, so typing digits byte by byte would land in the wrong one.
    if (!editAscii_ && displayType_ == DisplayType::Byte && selectedOffset_ >= 0 && selectedOffset_ < (int)cache_.size() &&
        t.size() == 1 && std::isxdigit((unsigned char)t[0].toLatin1())) {
        int digit = QString(t).toInt(nullptr, 16);
        uint8_t cur = cache_[selectedOffset_];
        uint8_t nb = editNibble_ == 0 ? (uint8_t)((digit << 4) | (cur & 0x0F))
                                      : (uint8_t)((cur & 0xF0) | digit);
        uintptr_t target = address_ + (uintptr_t)selectedOffset_;
        if (pokeByte(target, nb)) {
            selAnchor_ = -1;   // editing collapses a range to the edited byte
            cache_[selectedOffset_] = nb;
            if (editNibble_ == 0) {
                editNibble_ = 1;                       // stay, edit low nibble next
            } else {
                editNibble_ = 0;
                if (selectedOffset_ + 1 < (int)cache_.size()) ++selectedOffset_;  // advance
            }
        }
        viewport()->update();
        return;
    }

    // Shift with a movement key extends a byte-range selection; a plain move collapses it.
    const bool shift = e->modifiers() & Qt::ShiftModifier;
    auto ensureAnchor = [&] { if (selAnchor_ < 0) selAnchor_ = selectedOffset_; };
    // Up/Down/PageUp/PageDown move the cursor by rows and scroll only when it
    // would leave the window, keeping the cursor and the range's anchor on
    // their bytes. Without a cursor they just scroll, like the wheel.
    auto moveRows = [&](int rowsDelta) {
        editNibble_ = 0;
        if (selectedOffset_ < 0) { scrollRows(rowsDelta); return; }
        if (shift) ensureAnchor(); else selAnchor_ = -1;
        const long visible = static_cast<long>(std::max(1, visibleRows())) * bytesPerRow_;
        const long target = selectedOffset_ + static_cast<long>(rowsDelta) * bytesPerRow_;
        if (target >= 0 && target < visible) { selectedOffset_ = static_cast<int>(target); viewport()->update(); return; }
        const long overshoot = target < 0 ? -((-target + bytesPerRow_ - 1) / bytesPerRow_)
                                          : (target - visible) / bytesPerRow_ + 1;
        const uintptr_t old = address_;
        const int anchor = selAnchor_;
        scrollRows(static_cast<int>(overshoot));   // through scrollRows: it stops at the ends
        const long moved = static_cast<long>(static_cast<intptr_t>(address_) - static_cast<intptr_t>(old));
        selectedOffset_ = static_cast<int>(std::clamp(target - moved, 0L, visible - 1));
        selAnchor_ = anchor < 0 ? -1 : static_cast<int>(std::clamp(static_cast<long>(anchor) - moved, 0L, visible - 1));
        viewport()->update();
    };
    switch (e->key()) {
        case Qt::Key_Left: case Qt::Key_Right: case Qt::Key_Home: case Qt::Key_End:
            if (!shift) selAnchor_ = -1;
            break;
        default: break;
    }
    if (e->key() == Qt::Key_Left)  { if (selectedOffset_ > 0) { if (shift) ensureAnchor(); --selectedOffset_; editNibble_ = 0; viewport()->update(); } }
    else if (e->key() == Qt::Key_Right) { if (selectedOffset_ >= 0 && selectedOffset_ + 1 < (int)cache_.size()) { if (shift) ensureAnchor(); ++selectedOffset_; editNibble_ = 0; viewport()->update(); } }
    else if (e->key() == Qt::Key_Home && selectedOffset_ >= 0) {
        if (shift) ensureAnchor();
        selectedOffset_ = (selectedOffset_ / bytesPerRow_) * bytesPerRow_;   // start of the row
        editNibble_ = 0; viewport()->update();
    }
    else if (e->key() == Qt::Key_End && selectedOffset_ >= 0) {
        if (shift) ensureAnchor();
        int end = (selectedOffset_ / bytesPerRow_) * bytesPerRow_ + bytesPerRow_ - 1;   // end of the row
        if (end >= (int)cache_.size()) end = (int)cache_.size() - 1;
        selectedOffset_ = end; editNibble_ = 0; viewport()->update();
    }
    else if (e->key() == Qt::Key_Down) moveRows(1);
    else if (e->key() == Qt::Key_Up) moveRows(-1);
    else if (e->key() == Qt::Key_PageDown) moveRows(std::max(1, rows));
    else if (e->key() == Qt::Key_PageUp) moveRows(-std::max(1, rows));
    else QAbstractScrollArea::keyPressEvent(e);
}

void HexView::wheelEvent(QWheelEvent* e) {
    // Touchpads and fine wheels send steps smaller than a notch: add them up.
    wheelRemainder_ += e->angleDelta().y();
    const int delta = wheelRemainder_ / 40;   // three rows a notch, one at a time
    wheelRemainder_ %= 40;
    if (delta == 0) return;
    // Wheel-up (delta>0) scrolls to lower addresses (negative rows). scrollRows()
    // clamps at 0 and only moves up onto mapped memory, so the view never wraps
    // past the bottom of the space or strands itself in an unmapped gap.
    scrollRows(-delta);
}

// ═══════════════════════════════════════════════════════════════
// DisasmView
// ═══════════════════════════════════════════════════════════════

void DisasmView::reloadPreferences() {
    QSettings s;
    monoFont_.fromString(s.value("disasm/font", QFont("Monospace", 10).toString()).toString());
    setFont(monoFont_);
    QFontMetrics fm(monoFont_);
    charW_ = fm.horizontalAdvance('0');
    // Space between lines: a row is the font's height plus the extra space.
    spaceAbove_ = std::clamp(s.value("disasm/spaceAbove", 0).toInt(), 0, 32);
    spaceBelow_ = std::clamp(s.value("disasm/spaceBelow", 0).toInt(), 0, 32);
    charH_ = fm.height() + spaceAbove_ + spaceBelow_;
    gutterW_ = fm.height();  // square red dot column
    jumpLineWidth_ = std::clamp(s.value("disasm/jlThickness", 1).toInt(), 1, 8);
    jumpLineSpacing_ = std::clamp(s.value("disasm/jlSpacing", 0).toInt(), 0, 64);
    auto col = [&s](const char* key, QColor def) {
        return QColor(s.value(QString("disasm/") + key, def.name()).toString());
    };
    // Defaults follow the app theme (light vs dark); an explicit Disassembler
    // Preferences setting still overrides.
    const MvColors mv = mvColors();
    defaultColor_  = col("colorDefault",  mv.text);
    addrColor_     = col("colorHex",      mv.addr);
    condJumpColor_ = col("colorCondJump", mv.condJump);
    jumpColor_     = col("colorJump",     mv.jump);
    callColor_     = col("colorCall",     mv.bg.lightness() < 128 ? QColor(0xcb, 0xa6, 0xf7) : QColor(0x88, 0x39, 0xef));
    registerColor_ = col("colorRegister", mv.operand);
    symbolColor_   = col("colorSymbol",   mv.symbol);
    setMinimumHeight(charH_ * 8);
    // The row height may have changed, and with it how many rows fit.
    if (proc_) refresh();
    viewport()->update();
}

DisasmView::DisasmView(QWidget* parent) : QAbstractScrollArea(parent) {
    hexUpper_ = QSettings().value("display/hexUpper", false).toBool();
    addrDigits_ = QSettings().value("display/addressWidth", 1).toInt() == 0 ? 8 : 16;
    reloadPreferences();
    onApplicationPaletteChange(this, [this]() { reloadPreferences(); });
    setMinimumHeight(charH_ * 8);
    setFocusPolicy(Qt::StrongFocus);
    viewport()->setMouseTracking(true);
    // Draggable scrollbar: jump to that fraction of flattened readable memory
    // (absolute), so the handle reflects position and stays where you leave it.
    connect(verticalScrollBar(), &QScrollBar::valueChanged, this, [this](int v) {
        uintptr_t a = flatValueToAddr(flatMem_, v, address_);
        if (a != address_) { address_ = a; refresh(); }
    });
    connect(verticalScrollBar(), &QScrollBar::sliderReleased, this, [this]() { updateScrollBar(); });
}

void DisasmView::updateScrollBar() {
    auto* sb = verticalScrollBar();
    if (flatMem_.empty() && proc_) flatMem_ = buildFlatMem(proc_);
    QSignalBlocker block(sb);
    sb->setRange(0, kScrollSteps);
    uint64_t pageBytes = static_cast<uint64_t>(std::max(1, visibleRows())) * 16;  // ~avg insn bytes
    sb->setPageStep(flatMem_.total ? static_cast<int>(std::max<uint64_t>(1, pageBytes * kScrollSteps / flatMem_.total)) : 1);
    sb->setSingleStep(std::max(1, sb->pageStep() / 8));
    if (!sb->isSliderDown())
        sb->setValue(flatAddrToValue(flatMem_, address_));
}

// Scroll by `rows` instructions (negative = up). Up uses the region-safe
// scrollBack and refuses to strand the pane in an unmapped gap; down steps
// through the decoded instructions, or a fixed amount when the pane is blank.
int DisasmView::rowOfAddress(uintptr_t addr) const {
    int limit = std::min((int)instructions_.size(), visibleRows());
    for (int i = 0; i < limit; ++i)
        if (instructions_[i].address == addr) return i;
    return -1;
}

void DisasmView::scrollRows(int rows) {
    if (rows == 0) return;
    // Anchor the selection to its instruction addresses so a scroll keeps the same
    // instructions selected (CE-style), not the same screen rows.
    uintptr_t selAddr = (selectedRow_ >= 0 && selectedRow_ < (int)instructions_.size())
                        ? instructions_[selectedRow_].address : 0;
    uintptr_t ancAddr = (selAnchorRow_ >= 0 && selAnchorRow_ < (int)instructions_.size())
                        ? instructions_[selAnchorRow_].address : 0;
    if (rows < 0) {
        uintptr_t back = scrollBack(address_, -rows);
        if (back != address_ && proc_) {
            uint8_t probe = 0;
            auto pr = proc_->read(back, &probe, 1);
            if (pr && *pr == 1) address_ = back;
        }
    } else if (!instructions_.empty()) {
        int steps = std::min((int)instructions_.size() - 1, rows);
        if (steps > 0) address_ = instructions_[steps].address;
    } else {
        address_ += static_cast<uintptr_t>(rows) * 16;
    }
    refresh();
    // Re-map the anchored addresses to their new rows; drop the selection if the
    // cursor instruction scrolled out of view.
    if (selAddr) {
        selectedRow_ = rowOfAddress(selAddr);
        selAnchorRow_ = (selectedRow_ >= 0 && ancAddr) ? rowOfAddress(ancAddr) : -1;
    }
}

uintptr_t DisasmView::selectedAddress() const {
    if (selectedRow_ < 0 || selectedRow_ >= (int)instructions_.size()) return 0;
    return instructions_[selectedRow_].address;
}

int DisasmView::selectedSize() const {
    if (selectedRow_ < 0 || selectedRow_ >= (int)instructions_.size()) return 0;
    return (int)instructions_[selectedRow_].size;
}

std::pair<uintptr_t, size_t> DisasmView::injectionSelection() const {
    int lo, hi;
    if (!selRange(lo, hi) || lo < 0 || hi >= static_cast<int>(instructions_.size())) return {address_, 5};
    const auto& first = instructions_[lo];
    const auto& last = instructions_[hi];
    return {first.address, last.address - first.address + last.size};
}

int DisasmView::rowAtY(int y) const {
    if (charH_ <= 0) return -1;
    int row = y / charH_;
    if (row < 0 || row >= (int)instructions_.size()) return -1;
    return row;
}

uintptr_t DisasmView::parseImmediate(const std::string& operands) {
    // Only DIRECT branches carry an absolute immediate target ("jmp 0x401234").
    // An indirect branch is a memory/register operand ("call qword ptr
    // [rip + 0x2ed3]", "jmp [rax]"): its hex is a displacement, not a target, so
    // bail and let the caller follow the effective data address instead.
    if (operands.find('[') != std::string::npos) return 0;
    // Capstone yields targets like "0x401234" for direct branches; pull the first hex literal.
    auto pos = operands.find("0x");
    if (pos == std::string::npos) return 0;
    try {
        return (uintptr_t)std::stoull(operands.substr(pos + 2), nullptr, 16);
    } catch (...) {
        return 0;
    }
}

void DisasmView::mousePressEvent(QMouseEvent* e) {
    int row = rowAtY(e->position().toPoint().y());
    if (row < 0) {
        QAbstractScrollArea::mousePressEvent(e);
        return;
    }

    if (e->button() == Qt::LeftButton && e->position().toPoint().x() < gutterW_) {
        // Click in gutter — toggle SW BP.
        uintptr_t addr = instructions_[row].address;
        if (breakpoints_.contains(addr))
            emit requestRemoveBreakpoint(addr);
        else
            emit requestSetSoftBreakpoint(addr);
        // Don't change selection on gutter clicks.
        return;
    }

    // Shift+click extends a range selection from the current cursor to the clicked
    // row; a plain click starts a fresh single-line selection.
    if ((e->modifiers() & Qt::ShiftModifier) && selectedRow_ >= 0) {
        if (selAnchorRow_ < 0) selAnchorRow_ = selectedRow_;
    } else {
        selAnchorRow_ = -1;
    }
    selectedRow_ = row;
    viewport()->update();
    QAbstractScrollArea::mousePressEvent(e);
}

bool DisasmView::followRow(int row) {
    if (row < 0 || row >= (int)instructions_.size()) return false;
    const auto& inst = instructions_[row];
    // Branch target (call/jmp/jcc) → follow to the code.
    if (inst.mnemonic == "call" || inst.mnemonic == "jmp" ||
        (inst.mnemonic.size() > 1 && inst.mnemonic[0] == 'j')) {
        uintptr_t target = parseImmediate(inst.operands);
        if (target) {
            followOrigin_ = inst.address;
            setAddress(target);
            emit addressChanged(target);
            return true;
        }
    }
    // Otherwise, a RIP-relative data reference → follow to the data address.
    if (uintptr_t eff = ripEffectiveAddress(inst)) {
        followOrigin_ = inst.address;
        setAddress(eff);
        emit addressChanged(eff);
        return true;
    }
    return false;
}

void DisasmView::activateRow(int row) {
    if (followRow(row)) return;   // branch / RIP-relative data reference: navigate there
    // A plain instruction (no follow target): open the assembler on it, so double-click
    // edits an instruction in place (CE Memory Viewer behaviour). Same request the
    // context-menu "Assemble instruction…" emits.
    if (row < 0 || row >= (int)instructions_.size()) return;
    const auto& inst = instructions_[row];
    emit requestAssemble(inst.address, (int)inst.size,
        QString::fromStdString(inst.operands.empty() ? inst.mnemonic
                                                     : inst.mnemonic + " " + inst.operands));
}

void DisasmView::mouseDoubleClickEvent(QMouseEvent* e) {
    // The first click of a gutter double-click already toggled the breakpoint;
    // the second must not also assemble or follow that line.
    if (e->button() == Qt::LeftButton && e->position().toPoint().x() < gutterW_) return;
    int row = rowAtY(e->position().toPoint().y());
    if (row >= 0 && row < (int)instructions_.size()) { activateRow(row); return; }
    QAbstractScrollArea::mouseDoubleClickEvent(e);
}

void DisasmView::contextMenuEvent(QContextMenuEvent* e) {
    int row = rowAtY(e->pos().y());
    if (row < 0) return;
    // Right-clicking inside an existing range keeps it (so the menu acts on the whole
    // selection); clicking elsewhere collapses to the single clicked line.
    if (int lo, hi; !(selRange(lo, hi) && row >= lo && row <= hi)) {
        selAnchorRow_ = -1;
        selectedRow_ = row;
    }
    viewport()->update();

    // Copy by value: the auto-refresh timer can re-disassemble (reallocating
    // instructions_) while menu.exec() runs its nested event loop, which would
    // dangle a reference and make the action handlers read garbage.
    const ce::Instruction inst = instructions_[row];
    // Snapshot the whole selection by value (the refresh timer may reallocate
    // instructions_ during menu.exec()); Copy/NOP act on every selected instruction.
    int selLo = row, selHi = row;
    if (int lo, hi; selRange(lo, hi)) { selLo = lo; selHi = hi; }
    std::vector<ce::Instruction> selInsts;
    for (int r = selLo; r <= selHi && r < (int)instructions_.size(); ++r)
        selInsts.push_back(instructions_[r]);
    const bool multi = selInsts.size() > 1;
    int selTotalBytes = 0;
    for (const auto& in : selInsts) selTotalBytes += (int)in.size;

    QMenu menu(this);
    menu.addAction(tr("Address: 0x%1").arg(inst.address, 16, 16, QChar('0')))->setEnabled(false);
    menu.addSeparator();

    auto* copyAddr = menu.addAction(icon(IconId::Copy), tr("Copy address"));
    auto* copyBytes = menu.addAction(multi ? tr("Copy bytes (%1 instructions)").arg(selInsts.size())
                                           : tr("Copy bytes"));
    auto* copyLine = menu.addAction(multi ? tr("Copy lines (%1)").arg(selInsts.size())
                                          : tr("Copy line"));
    menu.addSeparator();

    QAction* followAct = nullptr;
    bool isBranch = inst.mnemonic == "call" || inst.mnemonic == "jmp" ||
                    (inst.mnemonic.size() > 1 && inst.mnemonic[0] == 'j');
    if ((isBranch && parseImmediate(inst.operands)) || ripEffectiveAddress(inst))
        followAct = menu.addAction(tr("Follow operand"));

    bool haveBp = breakpoints_.contains(inst.address);
    QAction* setSwBp = nullptr;
    QAction* setHwBp = nullptr;
    QAction* removeBp = nullptr;
    if (haveBp) {
        removeBp = menu.addAction(tr("Remove breakpoint"));
    } else {
        setSwBp = menu.addAction(icon(IconId::Breakpoint), tr("Set software breakpoint"));
        setHwBp = menu.addAction(tr("Set hardware exec breakpoint"));
    }

    menu.addSeparator();
    auto* labelAct = menu.addAction(icon(IconId::Bookmark), tr("Label this address…"));
    auto* commentAct = menu.addAction(tr("Set comment…"));
    auto* addListAct = menu.addAction(icon(IconId::AddAddress), tr("Add this address to the list"));
    auto* xrefAct = menu.addAction(icon(IconId::Scan), tr("Find references to this address"));
    auto* accessAct = menu.addAction(tr("Find out what addresses this instruction accesses"));
    auto* registersAct = menu.addAction(tr("Change register at this location..."));
    auto* asmAct = menu.addAction(icon(IconId::Code), tr("Assemble instruction…"));
    auto* nopAct = menu.addAction(multi
        ? tr("NOP %1 instructions (%2 bytes)").arg(selInsts.size()).arg(selTotalBytes)
        : inst.size == 1 ? tr("NOP this instruction (%1 byte)").arg(inst.size)
                         : tr("NOP this instruction (%1 bytes)").arg(inst.size));
    // Auto Assemble injection templates, pre-filled for the pointed-at instruction.
    auto* aaMenu = menu.addMenu(tr("Auto Assemble"));
    auto* codeInjAct = aaMenu->addAction(tr("Create code injection here"));
    auto* aobInjAct = aaMenu->addAction(tr("Create AOB injection here"));
    auto* saveAct = menu.addAction(icon(IconId::Save), tr("Save region to file…"));
    auto* loadAct = menu.addAction(icon(IconId::Open), tr("Load region from file…"));

    QAction* picked = menu.exec(e->globalPos());
    if (!picked) return;

    auto* clip = QApplication::clipboard();
    if (picked == copyAddr) {
        clip->setText(QString("0x%1").arg(inst.address, 0, 16));
    } else if (picked == copyBytes) {
        QStringList parts;
        for (const auto& in : selInsts) {
            QString s;
            for (auto b : in.bytes) s += QString("%1 ").arg(b, 2, 16, QChar('0'));
            parts << s.trimmed();
        }
        clip->setText(parts.join(' '));   // every selected instruction's bytes, in order
    } else if (picked == copyLine) {
        QStringList lines;
        for (const auto& in : selInsts) {
            QString bytes;
            for (auto b : in.bytes) bytes += QString("%1 ").arg(b, 2, 16, QChar('0'));
            QString text = QString::fromStdString(in.operands.empty()
                ? in.mnemonic : in.mnemonic + " " + in.operands);
            lines << QString("%1 - %2 - %3").arg(in.address, 0, 16).arg(bytes.trimmed(), text);
        }
        clip->setText(lines.join('\n'));
    } else if (picked == followAct) {
        // Branch → immediate target; otherwise the RIP-relative data address.
        uintptr_t target = isBranch ? parseImmediate(inst.operands) : ripEffectiveAddress(inst);
        if (target) { followOrigin_ = inst.address; setAddress(target); emit addressChanged(target); }
    } else if (picked == setSwBp) {
        emit requestSetSoftBreakpoint(inst.address);
    } else if (picked == setHwBp) {
        emit requestSetHwExecBreakpoint(inst.address);
    } else if (picked == removeBp) {
        emit requestRemoveBreakpoint(inst.address);
    } else if (picked == labelAct) {
        emit requestSetSymbol(inst.address);
    } else if (picked == commentAct) {
        emit requestSetComment(inst.address);
    } else if (picked == addListAct) {
        // Add the instruction address as a record (CE's disassembler "Add to the list").
        // 4 Bytes is CE's default for a fresh address; the user retypes it if needed.
        emit requestAddToList(inst.address, ce::ValueType::Int32);
    } else if (picked == xrefAct) {
        emit requestXrefs(inst.address);
    } else if (picked == accessAct) {
        emit requestInstructionAccess(inst.address);
    } else if (picked == registersAct) {
        emit requestChangeRegisters(inst.address);
    } else if (picked == asmAct) {
        emit requestAssemble(inst.address, (int)inst.size,
            QString::fromStdString(inst.operands.empty() ? inst.mnemonic
                                                         : inst.mnemonic + " " + inst.operands));
    } else if (picked == nopAct) {
        for (const auto& in : selInsts) emit requestNop(in.address, (int)in.size);
    } else if (picked == codeInjAct) {
        emit requestInjection(selInsts.front().address, /*aob=*/false, selTotalBytes);
    } else if (picked == aobInjAct) {
        emit requestInjection(selInsts.front().address, /*aob=*/true, selTotalBytes);
    } else if (picked == saveAct) {
        emit requestSaveRegion(inst.address);
    } else if (picked == loadAct) {
        emit requestLoadRegion(inst.address);
    }
}

void DisasmView::setAddress(uintptr_t addr) {
    address_ = addr;
    // The cursor lands on the instruction jumped to (row 0); a row kept from the
    // old listing would point F5, F4 and Enter at an unrelated instruction.
    selectedRow_ = 0;
    selAnchorRow_ = -1;
    refresh();
    flatMem_ = {};        // see HexView::setAddress
    updateScrollBar();
}

int DisasmView::visibleRows() const {
    return viewport()->height() / charH_;
}

void DisasmView::resizeEvent(QResizeEvent* e) {
    QAbstractScrollArea::resizeEvent(e);
    refresh();
}

void DisasmView::refresh() {
    instructions_.clear();
    emptyReason_.clear();
    updateScrollBar();   // keep the bar centred (signal-blocked; no recursion)
    if (!proc_) { viewport()->update(); return; }
    auto architecture = ce::disassemblerArchFor(*proc_, address_);
    if (!architecture) {
        emptyReason_ = QString::fromStdString(architecture.error());
        viewport()->update(); return;
    }
    try { disasm_->setArch(*architecture); }
    catch (const std::exception& error) {
        emptyReason_ = QString::fromUtf8(error.what()); viewport()->update(); return;
    }

    int rows = visibleRows() + 5;
    std::vector<uint8_t> buf(rows * 15);
    auto r = proc_->read(address_, buf.data(), buf.size());
    if (!r || *r == 0) {
        // Explain the blank pane instead of leaving it empty. EPERM/EACCES means we
        // aren't allowed to ptrace this process (yama ptrace_scope) — the common
        // reason "browse memory" shows nothing for processes we didn't spawn.
        const bool denied = !r && (r.error() == std::errc::operation_not_permitted ||
                                   r.error() == std::errc::permission_denied);
        emptyReason_ = denied
            ? tr("Cannot read this process's memory (permission denied).\n"
                 "Run Cheat Engine with ptrace rights: sudo setcap "
                 "cap_sys_ptrace+ep <cheatengine>, run as root, or set "
                 "kernel.yama.ptrace_scope=0.")
            : tr("No readable memory at this address.");
        viewport()->update();
        return;
    }

    // emitDataBytes: undecodable bytes render as "db 0xXX" and disassembly
    // continues, so the pane never blanks out on data/obfuscated regions (CE-like).
    instructions_ = disasm_->disassemble(address_, {buf.data(), *r}, rows, /*emitDataBytes=*/true);
    viewport()->update();
}

// For an instruction with a RIP-relative operand ("[rip + 0x..]"), compute the
// effective address and annotate it with its symbol and the value it points at
// (as a string if printable, otherwise an int32) — CE-style inline comments.
// Effective address of an instruction's RIP-relative memory operand
// ("[rip + 0x..]"), or 0 if it has none.
static uintptr_t ripEffectiveAddress(const ce::Instruction& inst) {
    // The Disassembler now resolves RIP-relative operands and stores the absolute
    // effective address on the instruction (and rewrites the operand text to
    // "[0x<abs>]"), so read it directly rather than re-parsing "rip + disp".
    return inst.ripTarget;
}

// Operand text split into runs, each marked when it is a register name (x86
// and ARM64), so the disassembler can draw registers in their own color.
static std::vector<std::pair<QString, bool>> splitOperandRegisters(const QString& operands) {
    static const QRegularExpression registerName(QStringLiteral(
        "\\b(?:r(?:[89]|1[0-5])[dwb]?|[re]?(?:ax|bx|cx|dx|si|di|sp|bp|ip)|[abcd][lh]|(?:si|di|sp|bp)l"
        "|[xyz]mm(?:[12]?[0-9]|3[01])|k[0-7]|st\\([0-7]\\)|[cdefgs]s|[cd]r[0-9]"
        "|[xw](?:[12]?[0-9]|30)|wzr|xzr|wsp|[bhsdqv](?:[12]?[0-9]|3[01]))\\b"));
    std::vector<std::pair<QString, bool>> runs;
    qsizetype at = 0;
    for (auto it = registerName.globalMatch(operands); it.hasNext();) {
        const auto match = it.next();
        if (match.capturedStart() > at) runs.emplace_back(operands.mid(at, match.capturedStart() - at), false);
        runs.emplace_back(match.captured(), true);
        at = match.capturedEnd();
    }
    if (at < operands.size()) runs.emplace_back(operands.mid(at), false);
    return runs;
}

static QString ripRefAnnotation(const ce::Instruction& inst,
                                ce::SymbolResolver* resolver,
                                ce::ProcessHandle* proc) {
    uintptr_t eff = ripEffectiveAddress(inst);
    if (!eff) return {};
    // The operand is already rewritten to "[0x<eff>]", so don't repeat the address;
    // annotate only with the extra info: the target symbol and the live value/string.
    QString a;
    if (resolver) {
        auto s = resolver->resolve(eff);
        if (!s.empty()) a += " " + QString::fromStdString(s);
    }
    if (proc) {
        uint8_t vb[24] = {};
        auto r = proc->read(eff, vb, sizeof(vb));
        if (r && *r >= 1) {
            size_t n = *r, printable = 0;
            for (size_t k = 0; k < n && vb[k]; ++k) {
                if (vb[k] >= 0x20 && vb[k] < 0x7f) ++printable; else break;
            }
            if (printable >= 3 && (printable == n || vb[printable] == 0)) {
                a += QString(" = \"%1\"").arg(QString::fromLatin1(
                    reinterpret_cast<const char*>(vb), static_cast<int>(printable)));
            } else if (n >= 8) {
                // If the target holds a pointer that resolves to a symbol (e.g. a
                // GOT slot holding a function pointer), follow it — CE-style.
                uintptr_t ptr; std::memcpy(&ptr, vb, 8);
                std::string ps = (resolver && ptr > 0x1000) ? resolver->resolve(ptr) : std::string();
                if (!ps.empty()) a += " -> " + QString::fromStdString(ps);
                else { int32_t iv; std::memcpy(&iv, vb, 4); a += QString(" = %1").arg(iv); }
            } else if (n >= 4) {
                int32_t iv; std::memcpy(&iv, vb, 4);
                a += QString(" = %1").arg(iv);
            }
        }
    }
    if (a.isEmpty()) return {};   // nothing beyond the address the operand already shows
    return " ;" + a;
}

// ── Jump/branch arrows ──
// For each visible direct jmp/jcc whose target is also on screen, draw a
// line in the arrow strip from the source row to the target row (with an
// arrowhead at the target). Lanes are assigned greedily so nested/adjacent
// arrows don't overlap. Unconditional jmp = blue, conditional = peach.
void DisasmView::paintBranchArrows(QPainter& p, int arrowW, int contentX) {
        struct Arrow { int src, dst; bool cond, call; };
        std::vector<Arrow> arrows;
        int nvis = std::min((int)instructions_.size(), visibleRows());
        for (int i = 0; i < nvis; ++i) {
            const auto& in = instructions_[i];
            bool isJmp = in.mnemonic == "jmp";
            bool isCond = in.mnemonic.size() > 1 && in.mnemonic[0] == 'j' && !isJmp;
            bool isCall = in.mnemonic == "call";
            if (!isJmp && !isCond && !isCall) continue;
            uintptr_t t = parseImmediate(in.operands);
            if (!t) continue;
            int dst = -2;
            for (int d = 0; d < nvis; ++d)
                if (instructions_[d].address == t) { dst = d; break; }
            if (dst == -2 && nvis > 0) {
                // Target isn't an on-screen instruction: mark which edge it lies
                // beyond so we can draw an arrow running off the top/bottom (the
                // branch goes somewhere outside the visible window).
                if (t < instructions_[0].address)             dst = -1;    // off-top
                else if (t > instructions_[nvis - 1].address) dst = nvis;  // off-bottom
            }
            // A call only gets a line to a target on screen: most calls leave
            // the function, and a line off the edge for each would bury the jumps.
            if (dst != -2 && (!isCall || (dst >= 0 && dst < nvis)))
                arrows.push_back({i, dst, isCond, isCall});
        }
        // Greedy lane assignment by ascending span.
        std::sort(arrows.begin(), arrows.end(), [](const Arrow& a, const Arrow& b) {
            return std::abs(a.src - a.dst) < std::abs(b.src - b.dst);
        });
        std::vector<std::vector<std::pair<int,int>>> lanes; // occupied [lo,hi] per lane
        auto laneOf = [&](int lo, int hi) {
            for (size_t L = 0; L < lanes.size(); ++L) {
                bool clash = false;
                for (auto& r : lanes[L]) if (!(hi < r.first || lo > r.second)) { clash = true; break; }
                if (!clash) { lanes[L].push_back({lo, hi}); return (int)L; }
            }
            lanes.push_back({{lo, hi}});
            return (int)lanes.size() - 1;
        };
        p.setRenderHint(QPainter::Antialiasing, true);
        for (auto& ar : arrows) {
            bool offTop = ar.dst < 0;
            bool offBottom = ar.dst >= nvis;
            int dstRow = offTop ? 0 : (offBottom ? nvis - 1 : ar.dst);
            int lo = std::min(ar.src, dstRow), hi = std::max(ar.src, dstRow);
            int lane = laneOf(lo, hi);
            const int laneStep = jumpLineSpacing_ > 0 ? jumpLineSpacing_ : charW_;
            int maxLane = std::max(0, arrowW / std::max(1, laneStep) - 1);
            int laneX = contentX - 3 - std::min(lane, maxLane) * laneStep;
            int ySrc = ar.src * charH_ + charH_ / 2;
            QColor col = ar.call ? callColor_ : ar.cond ? condJumpColor_ : jumpColor_;
            p.setPen(QPen(col, jumpLineWidth_));
            p.drawLine(contentX - 2, ySrc, laneX, ySrc);   // out from source
            if (offTop || offBottom) {
                // Runs off the visible edge — arrowhead at the edge signals the
                // branch target lies beyond the window.
                int ay = offTop ? 0 : nvis * charH_;
                int wing = offTop ? 4 : -4;
                p.drawLine(laneX, ySrc, laneX, ay);            // vertical to the edge
                p.drawLine(laneX, ay, laneX - 3, ay + wing);
                p.drawLine(laneX, ay, laneX + 3, ay + wing);
            } else {
                int yDst = ar.dst * charH_ + charH_ / 2;
                p.drawLine(laneX, ySrc, laneX, yDst);          // vertical run
                p.drawLine(laneX, yDst, contentX - 2, yDst);   // in to target
                p.drawLine(contentX - 2, yDst, contentX - 6, yDst - 3);
                p.drawLine(contentX - 2, yDst, contentX - 6, yDst + 3);
            }
        }
        p.setRenderHint(QPainter::Antialiasing, false);
}

void DisasmView::paintEvent(QPaintEvent*) {
    QPainter p(viewport());
    p.setFont(monoFont_);
    const MvColors mv = mvColors();
    p.fillRect(viewport()->rect(), mv.bg);
    int horizontalOffset = horizontalScrollBar()->value();
    p.translate(-horizontalOffset, 0);
    int contentWidth = 0;

    // Nothing decoded: explain why rather than showing a blank pane.
    if (instructions_.empty()) {
        p.resetTransform();
        if (horizontalScrollBar()->maximum() != 0)
            QMetaObject::invokeMethod(this, [this]() { horizontalScrollBar()->setRange(0, 0); }, Qt::QueuedConnection);
        p.setPen(mv.ascii);
        p.drawText(viewport()->rect().adjusted(24, 24, -24, -24),
                   Qt::AlignCenter | Qt::TextWordWrap,
                   emptyReason_.isEmpty() ? tr("No data at this address.")
                                          : emptyReason_);
        return;
    }

    int arrowW = charW_ * 6;              // strip for jump/branch arrows
    int contentX = gutterW_ + arrowW;     // address/bytes/mnemonic start here
    int addrColW = addrColumnWidth();
    int bytesColW = charW_ * 25;
    int mnemonicX = contentX + addrColW + bytesColW;

    paintBranchArrows(p, arrowW, contentX);   // jump/branch arrows in their strip

    // If the selected instruction is a direct branch, find its on-screen target
    // row so we can tint it — shows where the selected jump/call lands (like CE).
    int targetRow = -1;
    if (selectedRow_ >= 0 && selectedRow_ < (int)instructions_.size()) {
        const auto& sel = instructions_[selectedRow_];
        bool selBranch = sel.mnemonic == "call" || sel.mnemonic == "jmp" ||
                         (sel.mnemonic.size() > 1 && sel.mnemonic[0] == 'j');
        uintptr_t t = selBranch ? parseImmediate(sel.operands) : 0;
        if (t)
            for (int d = 0; d < (int)instructions_.size() && d < visibleRows(); ++d)
                if (instructions_[d].address == t) { targetRow = d; break; }
    }

    int selLo = -1, selHi = -1;
    const bool haveSel = selRange(selLo, selHi);
    auto inSel = [&](int i) { return haveSel && i >= selLo && i <= selHi; };

    std::string prevDwarfFunc;  // last DWARF function label drawn (once per function)
    for (int i = 0; i < (int)instructions_.size() && i < visibleRows(); ++i) {
        auto& inst = instructions_[i];
        int rowTop = i * charH_;
        int y = rowTop + charH_ - 2 - spaceBelow_;  // text baseline

        // Highlight order: the debugger's current instruction (green, like CE's
        // Memory Viewer when paused) wins over the selection, which wins over the
        // selected branch's target tint. When the current line is also selected,
        // keep the selection readable as an outline over the green fill. The
        // selection can span several rows (Shift+Up/Down or Shift+click range).
        const bool isCurrentIp = currentIp_ != 0 && inst.address == currentIp_;
        if (isCurrentIp) {
            p.fillRect(horizontalOffset, rowTop, viewport()->width(), charH_, mv.currentIp);
            if (inSel(i)) {
                p.setPen(QPen(mv.selection, 1));
                p.drawRect(horizontalOffset, rowTop, viewport()->width() - 1, charH_ - 1);
            }
        } else if (inSel(i)) {
            p.fillRect(horizontalOffset, rowTop, viewport()->width(), charH_, mv.selection);
        } else if (i == targetRow) {
            p.fillRect(horizontalOffset, rowTop, viewport()->width(), charH_, mv.targetTint);
        }

        // Breakpoint glyph in the gutter. Breakpoint red, but brighter on the dark
        // theme and deeper on the light theme so it reads clearly on either ground.
        if (breakpoints_.contains(inst.address)) {
            int margin = 3;
            p.setBrush(mv.bg.lightness() < 128 ? QColor(0xf3, 0x8b, 0xa8) : QColor(0xd2, 0x0f, 0x39));
            p.setPen(Qt::NoPen);
            p.drawEllipse(margin, rowTop + spaceAbove_ + margin, gutterW_ - 2 * margin, gutterW_ - 2 * margin);
        }

        // Current-instruction ► marker (green), at the left of the arrow strip so it
        // never collides with the breakpoint glyph in the gutter.
        if (isCurrentIp) {
            int cy = rowTop + charH_ / 2, mx = gutterW_ + 2;
            QColor arrowCol = mv.bg.lightness() < 128 ? QColor(0xa6, 0xe3, 0xa1) : QColor(0x1f, 0x7a, 0x33);
            p.setBrush(arrowCol);
            p.setPen(Qt::NoPen);
            QPolygon tri; tri << QPoint(mx, cy - 4) << QPoint(mx, cy + 4) << QPoint(mx + 6, cy);
            p.setRenderHint(QPainter::Antialiasing, true);
            p.drawPolygon(tri);
            p.setRenderHint(QPainter::Antialiasing, false);
        }

        // Symbol label (if this address has a symbol). Try the ELF symbol
        // table first; fall back to DWARF subprogram names for binaries
        // that were stripped of .symtab but still carry .debug_info.
        // Function names annotate the instruction; they must never replace
        // its address, bytes and mnemonic (including the first hooked opcode).
        QString functionLabel;
        std::string rsym = resolver_ ? resolver_->resolve(inst.address) : std::string();
        if (!rsym.empty() && rsym.find('+') == std::string::npos)
            functionLabel = QString::fromStdString(rsym);
        if (dwarf_ && rsym.empty()) {
            if (auto fn = dwarf_->functionName(inst.address); fn && !fn->empty() && *fn != prevDwarfFunc) {
                prevDwarfFunc = *fn;
                functionLabel = QString::fromStdString(*fn);
            }
        }

        // Address
        p.setPen(addrColor_);
        {
            QString as = QString("%1").arg(inst.address, addrDigits_, 16, QChar('0'));
            p.drawText(contentX, y, hexUpper_ ? as.toUpper() : as);
        }

        // Bytes
        p.setPen(mv.dim);
        QString bytes;
        for (auto b : inst.bytes) bytes += QString("%1 ").arg(b, 2, 16, QChar('0'));
        p.drawText(contentX + addrColW, y, bytes.left(24));

        // Mnemonic
        p.setPen(defaultColor_); // instruction text (Default color)
        p.drawText(mnemonicX, y, QString::fromStdString(inst.mnemonic));

        // Operands — try to annotate with symbol name
        auto operands = QString::fromStdString(inst.operands);
        QString annotation;
        if (resolver_ && (inst.mnemonic == "call" || inst.mnemonic == "jmp" || inst.mnemonic.substr(0, 1) == "j")) {
            uintptr_t target = parseImmediate(inst.operands);
            if (target) {
                auto sym = resolver_->resolve(target);
                if (!sym.empty()) annotation = " ; " + QString::fromStdString(sym);
                else if (inst.mnemonic == "call" || inst.mnemonic == "jmp") {
                    // No symbol (stripped game binary): fall back to the target's
                    // module+offset, the stable cross-restart identity CE shows
                    // (e.g. "GameAssembly.so+0x1234"). Restricted to call/jmp so
                    // short conditional jumps within a function stay uncluttered.
                    std::string mo = ce::moduleOffsetString(moduleCache_, target);
                    if (!mo.empty()) annotation = " ; " + QString::fromStdString(mo);
                }
            }
        }
        // RIP-relative data reference (mov/lea/cmp/…): show effective address,
        // symbol, and the value/string it points at.
        if (annotation.isEmpty())
            annotation = ripRefAnnotation(inst, resolver_, proc_);

        // Extra hints for the paused instruction, from the live registers (rflags is
        // non-zero on a real stop; reserved bit 1 is always set). CE shows these in the
        // memory-view disassembler too.
        if (inst.address == currentIp_ && currentCtx_.rflags) {
            // A register-relative memory operand ([rax+8]) resolves to a live effective
            // address; show where it lands AND the value there (RIP-relative was handled
            // above and already shows the value), so both operand kinds read the same.
            if (annotation.isEmpty() && inst.memory.present && !inst.memory.ripRelative) {
                uintptr_t eff = ce::computeEffectiveAddress(inst, currentCtx_);
                if (eff) {
                    std::string s = resolver_ ? resolver_->resolve(eff) : std::string();
                    if (s.empty()) s = ce::moduleOffsetString(moduleCache_, eff);
                    QString where = s.empty() ? QStringLiteral("0x%1").arg(eff, 0, 16)
                        : QStringLiteral("0x%1 %2").arg(eff, 0, 16).arg(QString::fromStdString(s));
                    // Value at eff, sized by the operand's ptr width (default ptr-sized).
                    QString valPart;
                    if (proc_) {
                        const int sz = inst.operands.find("qword") != std::string::npos ? 8
                                     : inst.operands.find("dword") != std::string::npos ? 4
                                     : inst.operands.find("word")  != std::string::npos ? 2
                                     : inst.operands.find("byte")  != std::string::npos ? 1 : 8;
                        uint64_t u = 0;
                        if (auto r = proc_->read(eff, &u, sz); r && *r == (size_t)sz) {
                            int64_t sv = sz == 1 ? (int8_t)u : sz == 2 ? (int16_t)u
                                       : sz == 4 ? (int32_t)u : (int64_t)u;
                            valPart = QStringLiteral(" = %1").arg((qlonglong)sv);
                        }
                    }
                    annotation = QStringLiteral("  ; -> %1%2").arg(where, valPart);
                }
            }
            // Conditional branch: will it be taken given the flags?
            if (inst.mnemonic != "jmp") {
                if (auto jt = ce::conditionalJumpTaken(inst.mnemonic, currentCtx_.rflags))
                    annotation += QStringLiteral("  ") + (*jt ? tr("(will jump)") : tr("(no jump)"));
            }
        }

        int opX = mnemonicX + charW_ * 8;
        int endX = opX;
        // Registers in the Register color, the rest in the operand color.
        for (const auto& [piece, isRegister] : splitOperandRegisters(operands)) {
            p.setPen(isRegister ? registerColor_ : mv.operand);
            p.drawText(endX, y, piece);
            endX += p.fontMetrics().horizontalAdvance(piece);
        }

        // User-defined comment first (green), immediately after the operands so
        // it's always visible even when an auto-annotation is long.
        if (auto cit = comments_.find(inst.address); cit != comments_.end()) {
            QString c = "  ; " + QString::fromStdString(cit->second);
            p.setPen(mv.comment); // theme-aware green for user comments
            p.drawText(endX, y, c);
            endX += p.fontMetrics().horizontalAdvance(c);
        }

        if (!annotation.isEmpty()) {
            p.setPen(mv.dim); // muted for auto-annotations (module+offset, rip refs)
            p.drawText(endX, y, annotation);
            endX += p.fontMetrics().horizontalAdvance(annotation);
        }

        if (!functionLabel.isEmpty()) {
            QString text = "  ; " + functionLabel;
            p.setPen(symbolColor_);
            p.drawText(endX, y, text);
            endX += p.fontMetrics().horizontalAdvance(text);
        }

        // DWARF source-line annotation, appended after symbol annotation.
        if (dwarf_) {
            if (auto src = dwarf_->lookup(inst.address); src && src->line > 0) {
                QString srcAnno = QString("  ; %1:%2")
                    .arg(QString::fromStdString(src->file).section('/', -1))
                    .arg(src->line);
                p.setPen(mv.srcAnno); // theme-aware teal (darker cyan on light bg)
                p.drawText(endX, y, srcAnno);
                endX += p.fontMetrics().horizontalAdvance(srcAnno);
            }
        }
        contentWidth = std::max(contentWidth, endX + charW_ * 2);
    }
    int maximum = std::max(0, contentWidth - viewport()->width());
    if (horizontalScrollBar()->maximum() != maximum) {
        QMetaObject::invokeMethod(this, [this, maximum]() {
            horizontalScrollBar()->setRange(0, maximum);
            horizontalScrollBar()->setPageStep(viewport()->width());
            horizontalScrollBar()->setSingleStep(charW_);
        }, Qt::QueuedConnection);
    }
}


// Try to find a valid instruction boundary `count` instructions before `addr`
uintptr_t DisasmView::scrollBack(uintptr_t addr, int count) {
    if (!proc_ || count <= 0) return addr;
    // Read a chunk before the address and disassemble forward to find boundaries.
    // x86 self-synchronises, so mid-section this aligns correctly.
    constexpr int LOOKBACK = 128;
    uintptr_t startAddr = (addr > LOOKBACK) ? addr - LOOKBACK : 0;
    size_t readSize = addr - startAddr;
    if (readSize > 0) {
        std::vector<uint8_t> buf(readSize);
        auto r = proc_->read(startAddr, buf.data(), readSize);
        if (r && *r > 0) {
            auto insns = disasm_->disassemble(startAddr, {buf.data(), *r}, 0);
            if (!insns.empty()) {
                int targetIdx = -1;
                for (int i = 0; i < (int)insns.size(); ++i)
                    if (insns[i].address >= addr) { targetIdx = i; break; }
                if (targetIdx < 0) targetIdx = insns.size();
                if (targetIdx > 0) {  // at least one instruction started before addr
                    int newIdx = targetIdx - count;
                    if (newIdx < 0) newIdx = 0;
                    return insns[newIdx].address;
                }
            }
        }
    }
    // Region boundary or unreadable lookback: step back one instruction at a time
    // with the bounded, region-safe previousInstruction (reads only each
    // candidate's own bytes, so it never touches unmapped memory before a section).
    uintptr_t a = addr;
    auto read = [&](uintptr_t p, uint8_t* b, size_t n) {
        auto rr = proc_->read(p, b, n);
        return rr && *rr >= n;
    };
    for (int i = 0; i < count && a > 0; ++i) {
        uintptr_t prev = disasm_->previousInstruction(a, read);
        if (prev >= a) break;
        a = prev;
    }
    return a;
}

void DisasmView::keyPressEvent(QKeyEvent* e) {
    // Shift extends a multi-instruction range selection (Shift+Up/Down); a plain move
    // collapses it back to a single line. The anchor stays put while the cursor moves.
    const bool shift = e->modifiers() & Qt::ShiftModifier;
    if (e->key() == Qt::Key_Down && !instructions_.empty()) {
        // Move the selection cursor down (CE-style); scroll one instruction when
        // it's already at the bottom so the selection keeps advancing.
        int lastVisible = std::min((int)instructions_.size(), visibleRows()) - 1;
        if (selectedRow_ < 0) { selectedRow_ = 0; selAnchorRow_ = -1; viewport()->update(); }
        else if (selectedRow_ < lastVisible) {
            if (shift) { if (selAnchorRow_ < 0) selAnchorRow_ = selectedRow_; } else selAnchorRow_ = -1;
            selectedRow_++; viewport()->update();
        }
        else {
            // At the bottom: scroll one instruction. Shift keeps the range's anchor
            // on its instruction, now a row higher (held at the top row once it
            // scrolls off, since the range is kept in visible rows).
            const int anchor = shift ? (selAnchorRow_ < 0 ? selectedRow_ : selAnchorRow_) : -1;
            address_ = instructions_.size() > 1 ? instructions_[1].address : address_ + 1; refresh();
            selAnchorRow_ = anchor < 0 ? -1 : std::max(0, anchor - 1);
        }
    } else if (e->key() == Qt::Key_Up) {
        if (selectedRow_ < 0) { selectedRow_ = 0; selAnchorRow_ = -1; viewport()->update(); }
        else if (selectedRow_ > 0) {
            if (shift) { if (selAnchorRow_ < 0) selAnchorRow_ = selectedRow_; } else selAnchorRow_ = -1;
            selectedRow_--; viewport()->update();
        }
        else {
            // At the top: scroll, keep the cursor at row 0; Shift keeps the anchor
            // on its instruction, now a row lower.
            const int anchor = shift ? (selAnchorRow_ < 0 ? selectedRow_ : selAnchorRow_) : -1;
            const uintptr_t before = address_;
            address_ = scrollBack(address_, 1); refresh();
            const int last = std::max(0, std::min((int)instructions_.size(), visibleRows()) - 1);
            selAnchorRow_ = anchor < 0 ? -1 : std::min(last, anchor + (address_ != before ? 1 : 0));
        }
    } else if (e->key() == Qt::Key_PageDown && !instructions_.empty()) {
        int rows = visibleRows();
        if (rows > 0 && (int)instructions_.size() > rows)
            address_ = instructions_[rows - 1].address;
        refresh();
    } else if (e->key() == Qt::Key_PageUp) {
        address_ = scrollBack(address_, visibleRows());
        refresh();
    } else if (e->key() == Qt::Key_Home && !instructions_.empty()) {
        // Move the cursor to the first visible instruction (Shift extends the range).
        if (shift) { if (selAnchorRow_ < 0) selAnchorRow_ = (selectedRow_ < 0 ? 0 : selectedRow_); }
        else selAnchorRow_ = -1;
        selectedRow_ = 0; viewport()->update();
    } else if (e->key() == Qt::Key_End && !instructions_.empty()) {
        // Move the cursor to the last visible instruction (Shift extends the range).
        if (shift) { if (selAnchorRow_ < 0) selAnchorRow_ = (selectedRow_ < 0 ? 0 : selectedRow_); }
        else selAnchorRow_ = -1;
        selectedRow_ = std::min((int)instructions_.size(), visibleRows()) - 1; viewport()->update();
    } else if (e->key() == Qt::Key_Escape && selAnchorRow_ >= 0) {
        selAnchorRow_ = -1; viewport()->update();   // collapse a range back to the cursor line
    } else if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter ||
               e->key() == Qt::Key_Space) {
        // Follow the selected instruction's branch/data target (CE keyboard nav).
        if (!followRow(selectedRow_)) QAbstractScrollArea::keyPressEvent(e);
    } else if (e->matches(QKeySequence::SelectAll) && !instructions_.empty()) {
        // Select every visible instruction (then Copy/NOP acts on the whole block).
        selAnchorRow_ = 0;
        selectedRow_ = std::min((int)instructions_.size(), visibleRows()) - 1;
        viewport()->update();
    } else if (int lo, hi; e->matches(QKeySequence::Copy) && selRange(lo, hi)) {
        // Ctrl+C copies every selected line ("addr - bytes - mnemonic ops"), one per
        // line, so a Shift-selected range copies as a block (same format as "Copy line").
        QStringList lines;
        for (int r = lo; r <= hi && r < (int)instructions_.size(); ++r) {
            const auto& inst = instructions_[r];
            QString bytes;
            for (auto b : inst.bytes) bytes += QString("%1 ").arg(b, 2, 16, QChar('0'));
            QString text = QString::fromStdString(inst.operands.empty()
                ? inst.mnemonic : inst.mnemonic + " " + inst.operands);
            lines << QString("%1 - %2 - %3").arg(inst.address, 0, 16).arg(bytes.trimmed(), text);
        }
        QApplication::clipboard()->setText(lines.join('\n'));
    } else {
        QAbstractScrollArea::keyPressEvent(e);
    }
}

void DisasmView::wheelEvent(QWheelEvent* e) {
    // Touchpads and fine wheels send steps smaller than a notch: add them up.
    wheelRemainder_ += e->angleDelta().y();
    const int delta = wheelRemainder_ / 40;   // three rows a notch, one at a time
    wheelRemainder_ %= 40;
    if (delta == 0) return;
    // Wheel-up (delta>0) scrolls to lower addresses (negative rows). scrollRows()
    // is region-safe: it won't strand the pane in an unmapped gap on the way up,
    // and down-scroll always makes progress so a blank address is escapable.
    scrollRows(-delta);
}

// ═══════════════════════════════════════════════════════════════
// MemoryBrowser
// ═══════════════════════════════════════════════════════════════

// CE MemoryBrowserFormUnit menu bar: File · Search · View · Debug · Tools. The
// browser-internal items are wired here; View/Debug/Tools are also exposed via
// viewMenu()/toolsMenu()/debugMenu() so MainWindow can add the actions that need
// its context (process, address list) — matching CE, where these tools live in the
// Memory Viewer's menus rather than the main window.
void MemoryBrowser::buildMenuBar() {
    auto* mb = menuBar();

    auto* file = mb->addMenu(tr("&File"));
    file->addAction(tr("New window"), this, [this]() {
        // Prefer the owner's opener so the new viewer is tracked (and frozen on
        // target exit); the raw fallback is only for a browser opened standalone.
        if (newWindowOpener_) { newWindowOpener_(shownAddress()); return; }
        if (!proc_) return;   // detached: a new window would have nothing to show
        auto* b = new MemoryBrowser(proc_, parentWidget());
        b->setAttribute(Qt::WA_DeleteOnClose);
        b->gotoAddress(currentAddr_);
        b->show();
    });
    file->addSeparator();
    // CE keeps Save/Load memory region in the File menu too (also on the right-click);
    // these act at the address currently in view.
    file->addAction(icon(IconId::Save), tr("Save region to file…"), this, [this]() { saveRegionToFile(shownAddress()); });
    file->addAction(icon(IconId::Open), tr("Load region from file…"), this, [this]() { loadRegionFromFile(shownAddress()); });

    auto* search = mb->addMenu(tr("&Search"));
    searchMenu_ = search;
    { auto* a = search->addAction(icon(IconId::Scan), tr("Find memory..."), this, [this]() { findInMemory(false); });
      a->setShortcut(QKeySequence::Find); }
    { auto* a = search->addAction(tr("Find next"), this, [this]() { findInMemory(true); });
      a->setShortcut(QKeySequence("F3")); }
    { auto* a = search->addAction(tr("Find previous"), this, [this]() { findInMemory(true, /*backward=*/true); });
      a->setShortcut(QKeySequence("Shift+F3")); }

    viewMenu_ = mb->addMenu(tr("&View"));
    ownViewActions_.push_back(viewMenu_->addAction(icon(IconId::Settings), tr("Disassembler preferences..."), this, [this]() {
        auto* dlg = new ce::gui::MemviewPreferences(this);
        connect(dlg, &ce::gui::MemviewPreferences::applied, this,
                [this]() { disasmView_->reloadPreferences(); });
        dlg->setAttribute(Qt::WA_DeleteOnClose);
        dlg->show();
    }));
    viewMenu_->addSeparator();

    debugMenu_ = mb->addMenu(tr("&Debug"));
    // Triggers the toolbar's Toggle BP (below), which owns F5: two actions with
    // the same key in one window make Qt run neither.
    toggleBreakpointMenu_ = debugMenu_->addAction(icon(IconId::Breakpoint), tr("Toggle breakpoint\tF5"));   // the hint only
    debugMenu_->addSeparator();
    // Step / run controls (CE parity: the Memory Viewer drives the debug session).
    // Each delegates to the Debugger window that owns the session; a no-op when the
    // target is not paused. The current line re-highlights via MainWindow on stop.
    { auto* a = debugMenu_->addAction(icon(IconId::Run), tr("Run"), this, [this]() { if (runFn_) runFn_(); });
      a->setShortcut(QKeySequence("F9")); }
    { auto* a = debugMenu_->addAction(icon(IconId::StepInto), tr("Step into"), this, [this]() { if (stepIntoFn_) stepIntoFn_(); });
      a->setShortcut(QKeySequence("F7")); }
    { auto* a = debugMenu_->addAction(icon(IconId::StepOver), tr("Step over"), this, [this]() { if (stepOverFn_) stepOverFn_(); });
      a->setShortcut(QKeySequence("F8")); }
    { auto* a = debugMenu_->addAction(icon(IconId::StepOut), tr("Execute till return"), this, [this]() { if (stepOutFn_) stepOutFn_(); });
      a->setShortcut(QKeySequence("Shift+F8")); }
    { auto* a = debugMenu_->addAction(icon(IconId::RunToCursor), tr("Run to cursor"), this, [this]() {
          uintptr_t addr = disasmView_->selectedAddress();
          if (!addr) addr = currentAddr_;
          if (addr && runToCursorFn_) runToCursorFn_(addr);
      });
      a->setShortcut(QKeySequence("F4")); }

    toolsMenu_ = mb->addMenu(tr("&Tools"));
    toolsMenu_->addAction(icon(IconId::Code), tr("Auto Assemble..."), this, [this]() {
        if (autoAssembleOpener_) {
            auto [address, size] = injectionSelection();
            autoAssembleOpener_(QString(), address, size);
        }
    });
    toolsMenu_->addAction(icon(IconId::Structure), tr("Dissect data/structures..."), this, [this]() {
        if (dissectOpener_) dissectOpener_(shownAddress());
    });
}

bool MemoryBrowser::triggerToolActionForTest(const QString& text) {
    if (!toolsMenu_) return false;
    for (QAction* a : toolsMenu_->actions()) {
        if (a->text().startsWith(text)) { a->trigger(); return true; }
    }
    return false;
}

bool MemoryBrowser::triggerDebugActionForTest(const QString& text) {
    if (!debugMenu_) return false;
    for (QAction* a : debugMenu_->actions()) {
        if (!a->isSeparator() && a->text().startsWith(text)) { a->trigger(); return true; }
    }
    return false;
}

bool MemoryBrowser::runToCursorForTest(uintptr_t addr) {
    if (!runToCursorFn_) return false;
    runToCursorFn_(addr);
    return true;
}

MemoryBrowser::MemoryBrowser(ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), proc_(proc) {

    if (proc_) modules_ = proc_->modules();   // for module+offset in the status bar
    setWindowTitle(tr("Memory Viewer"));
    resize(900, 600);
    buildMenuBar();   // CE keeps the memory/debug tools in this window's menu bar

    buildToolbars();
    loadTargetInfo();
    buildPanels();
    wireViews();
    finishSetup();
}

// The navigation and debug toolbars and the preferences action.
void MemoryBrowser::buildToolbars() {
    // Toolbar
    auto* toolbar = new QToolBar;
    toolbar->setMovable(false);
    backAct_ = toolbar->addAction(icon(IconId::Back), tr("Back"));
    backAct_->setToolTip(tr("Back (Alt+Left)"));
    backAct_->setEnabled(false);
    connect(backAct_, &QAction::triggered, this, &MemoryBrowser::goBack);
    fwdAct_ = toolbar->addAction(icon(IconId::Forward), tr("Forward"));
    fwdAct_->setToolTip(tr("Forward (Alt+Right)"));
    fwdAct_->setEnabled(false);
    connect(fwdAct_, &QAction::triggered, this, &MemoryBrowser::goForward);
    toolbar->addSeparator();
    toolbar->addWidget(new QLabel(tr(" Address: ")));
    addressEdit_ = new QLineEdit;
    addressEdit_->setFont(monospaceFont());
    addressEdit_->setMinimumWidth(220);
    addressEdit_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    addressEdit_->setPlaceholderText("0x0000000000000000");
    connect(addressEdit_, &QLineEdit::returnPressed, this, &MemoryBrowser::onGotoAddress);
    toolbar->addWidget(addressEdit_);

    toolbar->setIconSize(QSize(20, 20));
    toolbar->addAction(icon(IconId::Go), tr("Go"), this, &MemoryBrowser::onGotoAddress);
    toolbar->addAction(icon(IconId::Refresh), tr("Refresh"), this, &MemoryBrowser::onRefresh);

    toolbar->addSeparator();
    toolbar->addAction(icon(IconId::Bookmark), tr("Toggle bookmark at current address (Ctrl+B)"),
                       this, &MemoryBrowser::toggleBookmark);
    auto* bmBtn = new QToolButton;
    bmBtn->setText(tr("Bookmarks"));
    bmBtn->setPopupMode(QToolButton::InstantPopup);
    bookmarksMenu_ = new QMenu(bmBtn);
    bmBtn->setMenu(bookmarksMenu_);
    toolbar->addWidget(bmBtn);
    rebuildBookmarksMenu();  // eager: kept current on every bookmark change
    addToolBar(toolbar);

    // Debug toolbar (CE MemoryBrowserFormUnit.tbDebug): breakpoint + step controls
    // on their own row. Toggle-breakpoint uses the same setter as the disasm
    // context menu. The Run/Step buttons drive the debug session that the Debugger
    // window owns (CE parity: the Memory Viewer controls stepping); each is a no-op
    // until the target is paused, and the "Debugger" button opens/raises that window.
    addToolBarBreak();
    auto* dbgBar = new QToolBar(tr("Debug"));
    debugBar_ = dbgBar;
    dbgBar->setMovable(false);
    // Icons only, as debuggers show them (Cheat Engine's included); each
    // tooltip names the action and its key. With labels the row did not fit
    // the window's default width.
    dbgBar->setToolButtonStyle(Qt::ToolButtonIconOnly);
    dbgBar->setIconSize(QSize(20, 20));
    auto* bpAct = dbgBar->addAction(icon(IconId::Breakpoint), tr("Toggle BP"));
    bpAct->setToolTip(tr("Toggle breakpoint at the selected instruction (F5)"));
    bpAct->setShortcut(QKeySequence("F5"));
    if (toggleBreakpointMenu_) connect(toggleBreakpointMenu_, &QAction::triggered, bpAct, &QAction::trigger);
    connect(bpAct, &QAction::triggered, this, [this]() {
        uintptr_t a = disasmView_->selectedAddress();
        if (!a) a = currentAddr_;
        if (!a) return;
        // Actually toggle: remove an existing breakpoint at this address, else add
        // one. Previously it only ever added, so the button just re-enabled.
        if (bpQuery_ && bpQuery_().contains(a)) {
            if (bpRemover_) bpRemover_(a);
        } else if (bpSetter_) {
            bpSetter_(a, /*hardware=*/false);
        }
        refreshBreakpoints();
    });
    dbgBar->addSeparator();
    // Step / run the paused target from the Memory Viewer (F9/F7/F8). These delegate
    // to the debug session in the Debugger window; the current line re-highlights
    // here on each stop. Harmless no-ops when nothing is paused.
    { auto* a = dbgBar->addAction(icon(IconId::Run), tr("Run"));
      a->setToolTip(tr("Continue the paused target (F9)"));
      connect(a, &QAction::triggered, this, [this]() { if (runFn_) runFn_(); }); }
    { auto* a = dbgBar->addAction(icon(IconId::StepInto), tr("Step"));
      a->setToolTip(tr("Step into one instruction (F7)"));
      connect(a, &QAction::triggered, this, [this]() { if (stepIntoFn_) stepIntoFn_(); }); }
    { auto* a = dbgBar->addAction(icon(IconId::StepOver), tr("Step over"));
      a->setToolTip(tr("Step over one instruction (F8)"));
      connect(a, &QAction::triggered, this, [this]() { if (stepOverFn_) stepOverFn_(); }); }
    { auto* a = dbgBar->addAction(icon(IconId::StepOut), tr("Execute till return"));
      a->setToolTip(tr("Run until the current function returns (Shift+F8)"));
      connect(a, &QAction::triggered, this, [this]() { if (stepOutFn_) stepOutFn_(); }); }
    { auto* a = dbgBar->addAction(icon(IconId::RunToCursor), tr("Run to cursor"));
      a->setToolTip(tr("Continue until the selected instruction (F4)"));
      connect(a, &QAction::triggered, this, [this]() {
          uintptr_t addr = disasmView_->selectedAddress();
          if (!addr) addr = currentAddr_;
          if (addr && runToCursorFn_) runToCursorFn_(addr);
      }); }
    dbgBar->addSeparator();
    // The full Debugger window owns the debug session; this opens/raises it at the
    // selected address so breakpoints, watches, and the register view are available.
    auto* dbgAct = dbgBar->addAction(icon(IconId::Debugger), tr("Debugger"));
    dbgAct->setToolTip(tr("Open the Debugger here to run, step, and set breakpoints"));
    connect(dbgAct, &QAction::triggered, this, [this]() {
        uintptr_t addr = disasmView_->selectedAddress();
        if (!addr) addr = currentAddr_;
        if (debuggerLauncher_) debuggerLauncher_(addr);
    });
    dbgBar->addSeparator();
    // Disassembler Preferences (CE frmMemviewPreferencesUnit): font + colors.
    auto* prefsAct = dbgBar->addAction(icon(IconId::Settings), tr("Preferences"));
    ownViewActions_.push_back(prefsAct);
    prefsAct->setToolTip(tr("Disassembler Preferences: font and colors"));
    connect(prefsAct, &QAction::triggered, this, [this]() {
        auto* dlg = new ce::gui::MemviewPreferences(this);
        connect(dlg, &ce::gui::MemviewPreferences::applied, this,
                [this]() { disasmView_->reloadPreferences(); });
        dlg->setAttribute(Qt::WA_DeleteOnClose);
        dlg->show();
    });
    addToolBar(dbgBar);

}

// Symbols, DWARF, the code bitness and the persisted view settings.
void MemoryBrowser::loadTargetInfo() {
    // Load symbols + DWARF (if libdw is compiled in and modules have debug info).
    if (proc_) {
        resolver_.loadProcess(*proc_);
        dwarf_.loadFromProcess(*proc_);
    }

    disasmView_ = new DisasmView;
    disasmView_->setProcess(proc_);
    disasmView_->setResolver(&resolver_);
    disasmView_->setDwarf(&dwarf_);
    disasmView_->setModuleCache(modules_);  // reuse the browser's already-loaded map
    // Disassemble in the target's code bitness (32-bit for a native-32 or WoW64
    // target, so registers read eax/ecx rather than rax/rcx).
    if (proc_) {
        auto architecture = ce::disassemblerArchFor(*proc_);
        if (architecture) disasmView_->setArch(*architecture);
    }

    hexView_ = new HexView;
    // Persisted default width from the Settings dialog (was ignored; the view
    // always opened at 16 bytes per row).
    hexView_->setBytesPerRow(QSettings().value("memview/bytesPerRow", 16).toInt());
    // Persisted "Display type" (Byte/Word/Dword/... from the hex context menu). Clamp
    // to the valid enum range so a stale/corrupt setting can't select an invalid type.
    int dtSaved = QSettings().value("memview/displayType", 0).toInt();
    if (dtSaved < 0 || dtSaved > static_cast<int>(HexView::DisplayType::Double)) dtSaved = 0;
    hexView_->setDisplayType(static_cast<HexView::DisplayType>(dtSaved));
    hexView_->setProcess(proc_);
    hexView_->setWriteCheck([this](uintptr_t addr, size_t len) { return breakpointConflict(addr, len); });
    connect(hexView_, &HexView::writeRefused, this,
            [this](const QString& reason) { statusBar()->showMessage(reason, 5000); });

}

// Cheat Engine's layout: disassembly and registers above, hex view and stack below.
void MemoryBrowser::buildPanels() {
    // Cheat-Engine layout: the disassembler with a register panel on its right,
    // and the hex view below (CE's memory viewer). The register panel lists the
    // target's registers; values populate from an active debug stop (updateRegisters).
    registerPanel_ = new QTableWidget;
    registerPanel_->setColumnCount(2);
    registerPanel_->horizontalHeader()->setVisible(false);
    registerPanel_->verticalHeader()->setVisible(false);
    registerPanel_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    registerPanel_->setSelectionMode(QAbstractItemView::NoSelection);
    registerPanel_->setProperty("monospace", true);   // font from the theme sheet
    const bool is32 = proc_ && proc_->runs32BitCode();
    const QStringList regs = is32
        ? QStringList{"EAX","EBX","ECX","EDX","ESI","EDI","EBP","ESP","EIP","EFLAGS"}
        : QStringList{"RAX","RBX","RCX","RDX","RSI","RDI","RBP","RSP","RIP",
                      "R8","R9","R10","R11","R12","R13","R14","R15","RFLAGS"};
    registerPanel_->setRowCount(regs.size());
    for (int i = 0; i < regs.size(); ++i) {
        registerPanel_->setItem(i, 0, new QTableWidgetItem(regs[i]));
        registerPanel_->setItem(i, 1, new QTableWidgetItem(QStringLiteral("-")));
    }
    registerPanel_->resizeColumnsToContents();
    registerPanel_->setToolTip(tr("Registers (populated at a debug breakpoint)"));

    auto* topSplit = new QSplitter(Qt::Horizontal);
    topSplit->setObjectName("memTopSplit");   // persisted across runs
    topSplit->addWidget(disasmView_);
    topSplit->addWidget(registerPanel_);
    topSplit->setStretchFactor(0, 6);
    topSplit->setStretchFactor(1, 1);
    // Give the disassembly the lion's share by default: the register panel only
    // shows placeholders here (live registers are in the Debugger window), and the
    // extra width stops the module+offset branch annotations from truncating.
    topSplit->setSizes({760, 150});

    // CE's bottom row (Panel4) is the hex view with a stacktrace panel on its
    // right (Address | QWORD/DWORD | Value). Values populate from an active debug
    // stop, walking the target's stack from RSP/ESP.
    stacktracePanel_ = new QTableWidget;
    stacktracePanel_->setColumnCount(3);
    stacktracePanel_->setHorizontalHeaderLabels(
        {tr("Address"), is32 ? "DWORD" : "QWORD", tr("Value")});
    stacktracePanel_->verticalHeader()->setVisible(false);
    stacktracePanel_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    stacktracePanel_->setSelectionBehavior(QAbstractItemView::SelectRows);
    stacktracePanel_->setProperty("monospace", true);   // font from the theme sheet
    stacktracePanel_->horizontalHeader()->setStretchLastSection(true);
    stacktracePanel_->setToolTip(tr("Call stack (populated at a debug breakpoint)"));
    // Double-clicking a stack entry follows its return address in the disassembler.
    connect(stacktracePanel_, &QAbstractItemView::activated, this,
            [this](const QModelIndex& activatedIndex) {
        const int row = activatedIndex.row();
        auto* it = stacktracePanel_->item(row, 0);
        if (!it) return;
        bool ok = false;
        uintptr_t a = it->text().toULongLong(&ok, 16);
        if (ok) navigateTo(a);
    });

    auto* bottomSplit = new QSplitter(Qt::Horizontal);
    bottomSplit->setObjectName("memBottomSplit");   // persisted across runs
    bottomSplit->addWidget(hexView_);
    bottomSplit->addWidget(stacktracePanel_);
    bottomSplit->setStretchFactor(0, 6);
    bottomSplit->setStretchFactor(1, 1);
    bottomSplit->setSizes({760, 150});   // match the hex pane to the disassembly above

    auto* splitter = new QSplitter(Qt::Vertical);
    splitter->setObjectName("memVSplit");   // persisted across runs
    splitter->addWidget(topSplit);
    splitter->addWidget(bottomSplit);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 1);
    setCentralWidget(splitter);

    // The register and stack panels only populate during a live debug session,
    // which runs in the separate Debugger window, so here they just showed dead
    // "-" placeholders. Hide them by default (the disassembly and hex get the full
    // width, cleaner); a persisted View toggle brings them back for CE's layout.
    if (viewMenu_ && registerPanel_ && stacktracePanel_) {
        bool showCpu = QSettings().value("memview/cpuPanels", false).toBool();
        registerPanel_->setVisible(showCpu);
        stacktracePanel_->setVisible(showCpu);
        auto* cpuAct = viewMenu_->addAction(tr("CPU registers && stack panels"));
        ownViewActions_.push_back(cpuAct);
        cpuAct->setCheckable(true);
        cpuAct->setChecked(showCpu);
        connect(cpuAct, &QAction::toggled, this, [this](bool on) {
            registerPanel_->setVisible(on);
            stacktracePanel_->setVisible(on);
            QSettings().setValue("memview/cpuPanels", on);
        });
        viewMenu_->addSeparator();
    }

}

// The hex view, data inspector and disassembly signals.
void MemoryBrowser::wireViews() {
    // Wire HexView signals.
    connect(hexView_, &HexView::requestFindWhatAccesses, this, [this](uintptr_t addr, bool writesOnly) {
        if (!proc_) return;   // detached: the launcher is gone with the target
        if (cfLauncher_) cfLauncher_(addr, writesOnly);
        else QMessageBox::information(this, tr("Code finder unavailable"),
            tr("No code-finder launcher is wired to this memory browser instance."));
    });
    connect(hexView_, &HexView::requestAddToList, this, [this](uintptr_t addr, ce::ValueType type) {
        if (addToList_) addToList_(addr, type);
    });
    connect(disasmView_, &DisasmView::requestAddToList, this, [this](uintptr_t addr, ce::ValueType type) {
        if (addToList_) addToList_(addr, type);
    });
    connect(hexView_, &HexView::requestGoto, this, [this](uintptr_t addr) {
        gotoAddress(addr);
    });
    // Data inspector: interpret the byte(s) at the hex cursor as scalar types.
    connect(hexView_, &HexView::cursorMoved, this, [this](uintptr_t addr) {
        if (!proc_) return;
        uint8_t b[8] = {};
        auto r = proc_->read(addr, b, sizeof(b));
        size_t got = r ? *r : 0;
        // Prefix with the module-relative address ("libc.so.6+0x1234") when the
        // cursor is inside a module, matching the cheat table's display.
        std::string modOff = ce::moduleOffsetString(modules_, addr);
        QString head = modOff.empty()
            ? QString("0x%1  ").arg(addr, 0, 16)
            : QString("%1  (0x%2)  ").arg(QString::fromStdString(modOff)).arg(addr, 0, 16);
        if (got < 1) { statusBar()->showMessage(head + tr("<unreadable>")); return; }
        QString msg = head;
        int8_t i8; std::memcpy(&i8, b, 1);
        msg += QString("i8=%1  u8=%2").arg(i8).arg((unsigned)b[0]);
        if (got >= 2) { int16_t v; std::memcpy(&v, b, 2); msg += QString("  i16=%1").arg(v); }
        if (got >= 4) {
            int32_t v; std::memcpy(&v, b, 4);
            float f; std::memcpy(&f, b, 4);
            msg += QString("  i32=%1  float=%2").arg(v).arg((double)f, 0, 'g', 7);
        }
        if (got >= 8) {
            int64_t v; std::memcpy(&v, b, 8);
            double d; std::memcpy(&d, b, 8);
            msg += QString("  i64=%1  double=%2").arg(v).arg(d, 0, 'g', 10);
        }
        statusBar()->showMessage(msg);
    });

    // Wire DisasmView signals to MemoryBrowser actions.
    connect(disasmView_, &DisasmView::requestSetSoftBreakpoint, this, [this](uintptr_t addr) {
        if (bpSetter_) { bpSetter_(addr, /*hardware=*/false); refreshBreakpoints(); }
    });
    connect(disasmView_, &DisasmView::requestSetHwExecBreakpoint, this, [this](uintptr_t addr) {
        if (bpSetter_) { bpSetter_(addr, /*hardware=*/true); refreshBreakpoints(); }
    });
    connect(disasmView_, &DisasmView::requestRemoveBreakpoint, this, [this](uintptr_t addr) {
        if (bpRemover_) { bpRemover_(addr); refreshBreakpoints(); }
    });
    connect(disasmView_, &DisasmView::requestNop, this, [this](uintptr_t addr, int size) {
        writeNop(addr, size);
    });
    connect(disasmView_, &DisasmView::requestAssemble, this,
        [this](uintptr_t addr, int size, const QString& current) {
            assembleAt(addr, size, current);
        });
    connect(disasmView_, &DisasmView::requestXrefs, this,
        [this](uintptr_t addr) { showXrefs(addr); });
    connect(disasmView_, &DisasmView::requestInstructionAccess, this,
        [this](uintptr_t addr) { if (instrAccessLauncher_) instrAccessLauncher_(addr); });
    connect(disasmView_, &DisasmView::requestChangeRegisters, this,
        [this](uintptr_t addr) { if (changeRegistersLauncher_) changeRegistersLauncher_(addr); });
    connect(disasmView_, &DisasmView::requestSetComment, this, [this](uintptr_t addr) {
        bool ok = false;
        QString cur = QString::fromStdString(disasmView_->comment(addr));
        QString text = QInputDialog::getText(this, tr("Comment"),
            tr("Comment for 0x%1 (blank to clear):").arg(addr, 0, 16),
            QLineEdit::Normal, cur, &ok);
        if (ok) editComment(addr, text.trimmed().toStdString());
    });
    connect(disasmView_, &DisasmView::requestSetSymbol, this, [this](uintptr_t addr) {
        // Name (or clear the name of) an address. The label then shows in the
        // disassembler wherever this address is referenced.
        // Only this address's own label: resolve() gives display text such as
        // "libgame.so!update+0x1a", which OK would store as a bogus name.
        const auto& labels = resolver_.userSymbols();
        const auto label = labels.find(addr);
        std::string existing = label != labels.end() ? label->second : std::string();
        bool ok = false;
        QString name = QInputDialog::getText(this, tr("Label address"),
            tr("Name for 0x%1 (blank to clear):").arg(addr, 0, 16),
            QLineEdit::Normal, QString::fromStdString(existing), &ok);
        if (!ok) return;
        const std::string trimmed = name.trimmed().toStdString();
        if (trimmed.empty()) resolver_.removeUserSymbol(addr);
        else { resolver_.removeUserSymbol(addr); resolver_.addUserSymbol(addr, trimmed); }
        // Mirror into the app-wide symbol table so the label resolves in records/Lua too.
        if (userSymbolCb_) userSymbolCb_(addr, trimmed);
        saveAnnotation(addr, /*label=*/true, trimmed);
        onRefresh();
    });
    connect(disasmView_, &DisasmView::requestSaveRegion, this, [this](uintptr_t addr) {
        saveRegionToFile(addr);
    });
    connect(disasmView_, &DisasmView::requestLoadRegion, this, [this](uintptr_t addr) {
        loadRegionFromFile(addr);
    });
    connect(disasmView_, &DisasmView::requestInjection, this, [this](uintptr_t addr, bool aob, size_t size) {
        if (!proc_ || !autoAssembleOpener_) return;
        std::string err;
        std::string script = ce::generateInjectionScript(*proc_, addr, aob, err, size);
        if (script.empty()) {
            QMessageBox::warning(this, tr("Auto Assemble"),
                err.empty() ? tr("Could not generate a template here.")
                            : QString::fromStdString(err));
            return;
        }
        // Hand the pre-filled script to MainWindow, which opens a script editor
        // with an AutoAssembler; the cave has a "// your code here" line to fill in.
        autoAssembleOpener_(QString::fromStdString(script), addr, size);
    });
    connect(disasmView_, &DisasmView::addressChanged, this, [this](uintptr_t addr) {
        // A follow (double-click / "Follow operand") already moved the disasm;
        // record it in history and sync the rest. Back returns to the followed
        // instruction, wherever the user had scrolled since the last goto.
        navigateTo(addr, disasmView_->takeFollowOrigin());
    });

}

// Shortcuts, auto-refresh, the first address shown and the saved sizes.
void MemoryBrowser::finishSetup() {
    // Keyboard shortcuts
    auto* backSc = new QShortcut(QKeySequence("Alt+Left"), this);
    connect(backSc, &QShortcut::activated, this, &MemoryBrowser::goBack);
    auto* fwdSc = new QShortcut(QKeySequence("Alt+Right"), this);
    connect(fwdSc, &QShortcut::activated, this, &MemoryBrowser::goForward);
    auto* bmSc = new QShortcut(QKeySequence("Ctrl+B"), this);
    connect(bmSc, &QShortcut::activated, this, &MemoryBrowser::toggleBookmark);
    // Ctrl+F, F3 and Shift+F3 belong to the Search menu's actions; a second
    // binding of the same key would make Qt run neither.
    auto* gotoShortcut = new QShortcut(QKeySequence("Ctrl+G"), this);
    connect(gotoShortcut, &QShortcut::activated, this, [this]() {
        bool ok;
        auto text = QInputDialog::getText(this, tr("Goto Address"),
            tr("Address, symbol, or expression (e.g. worker, target2+0x100):"),
            QLineEdit::Normal, addressEdit_->text(), &ok);
        if (ok && !text.isEmpty()) {
            addressEdit_->setText(text);
            onGotoAddress();
        }
    });

    // Auto-refresh — honour the persisted interval and the on/off toggle (both
    // were saved by the Settings dialog but only the interval was applied).
    refreshTimer_ = new QTimer(this);
    connect(refreshTimer_, &QTimer::timeout, this, &MemoryBrowser::onRefresh);
    if (QSettings().value("memview/autoRefresh", true).toBool())
        refreshTimer_->start(QSettings().value("memview/refreshMs", 2000).toInt());

    // Navigate to first executable region
    if (proc_) {
        auto regions = proc_->queryRegions();
        for (auto& r : regions) {
            if (r.protection & ce::MemProt::Exec) {
                gotoAddress(r.base);
                break;
            }
        }
    }

    // Restore the last viewer size and the three panel splits (no-ops on the
    // first run, keeping the 900x600 + default splits above). Saved in closeEvent.
    {
        QSettings s;
        if (auto g = s.value("memview/geometry").toByteArray(); !g.isEmpty())
            restoreGeometry(g);
        for (auto* sp : findChildren<QSplitter*>())
            if (!sp->objectName().isEmpty())
                if (auto st = s.value("memview/splitter/" + sp->objectName()).toByteArray();
                    !st.isEmpty())
                    sp->restoreState(st);
    }
}


void MemoryBrowser::closeEvent(QCloseEvent* ev) {
    QSettings s;
    s.setValue("memview/geometry", saveGeometry());
    for (auto* sp : findChildren<QSplitter*>())
        if (!sp->objectName().isEmpty())
            s.setValue("memview/splitter/" + sp->objectName(), sp->saveState());
    QMainWindow::closeEvent(ev);
}

QString MemoryBrowser::addressBarText(uintptr_t addr) const {
    // CE shows the current location symbolically in the address box. Prefer the
    // "module+offset" form (e.g. "libc.so.6+0x1234"): it names where you are and
    // round-trips back through the expression parser on Enter (both sides key off
    // ModuleInfo::name). Off-module addresses (heap, stack, anonymous) fall back to hex.
    if (addr) {
        std::string mo = ce::moduleOffsetString(modules_, addr);
        if (!mo.empty()) return QString::fromStdString(mo);
    }
    return QString("0x%1").arg(addr, 16, 16, QChar('0'));
}

std::pair<uintptr_t, size_t> MemoryBrowser::injectionSelection() const {
    auto selection = disasmView_->injectionSelection();
    if (!selection.first) selection.first = currentAddr_;
    return selection;
}

// Where the user is looking: scrolling moves the panes, not currentAddr_, which
// stays at the last place gone to.
uintptr_t MemoryBrowser::shownAddress() const {
    if (hexView_ && hexView_->hasFocus()) return hexView_->cursorAddress() ? hexView_->cursorAddress() : hexView_->currentAddress();
    if (!disasmView_) return currentAddr_;
    if (const auto selected = disasmView_->selectedAddress()) return selected;
    return disasmView_->currentAddress() ? disasmView_->currentAddress() : currentAddr_;
}

void MemoryBrowser::syncViews(uintptr_t addr) {
    currentAddr_ = addr;
    addressEdit_->setText(addressBarText(addr));
    disasmView_->setAddress(addr);
    hexView_->setAddress(addr);
    // When a deliberate jump (Go, follow, back/forward) lands on memory we can't
    // read, say so, instead of leaving the user staring at a pane full of "??"
    // wondering whether the view is broken.
    if (proc_) {
        uint8_t probe = 0;
        auto pr = proc_->read(addr, &probe, 1);
        if (!pr || *pr != 1)
            statusBar()->showMessage(
                tr("0x%1 is not readable (unmapped or protected page)").arg(addr, 0, 16), 5000);
    }
}

void MemoryBrowser::navigateTo(uintptr_t addr, uintptr_t from) {
    if (addr == currentAddr_) { syncViews(addr); return; }
    // History keeps where the user was looking: the followed instruction, or
    // the top of the listing (scrolling moves it away from the last goto).
    if (!from) from = disasmView_ && disasmView_->currentAddress() ? disasmView_->currentAddress() : currentAddr_;
    if (from != 0) {
        backStack_.push_back(from);
        forwardStack_.clear();
    }
    syncViews(addr);
    updateNavActions();
}

void MemoryBrowser::goBack() {
    if (backStack_.empty()) return;
    forwardStack_.push_back(disasmView_ && disasmView_->currentAddress() ? disasmView_->currentAddress() : currentAddr_);
    uintptr_t a = backStack_.back();
    backStack_.pop_back();
    syncViews(a);
    updateNavActions();
}

void MemoryBrowser::goForward() {
    if (forwardStack_.empty()) return;
    backStack_.push_back(disasmView_ && disasmView_->currentAddress() ? disasmView_->currentAddress() : currentAddr_);
    uintptr_t a = forwardStack_.back();
    forwardStack_.pop_back();
    syncViews(a);
    updateNavActions();
}

void MemoryBrowser::updateNavActions() {
    if (backAct_) backAct_->setEnabled(!backStack_.empty());
    if (fwdAct_)  fwdAct_->setEnabled(!forwardStack_.empty());
}

void MemoryBrowser::gotoAddress(uintptr_t addr) {
    navigateTo(addr);
}

void MemoryBrowser::focusPane(Pane p) {
    lastFocusedPane_ = p;
    // Both panes already show currentAddr_ (syncViews); giving one keyboard focus is
    // what "show in the disassembler" / "show in the memory view" means here, so the
    // arrow keys drive the pane the user asked for.
    if (p == Pane::Disassembler) {
        if (disasmView_) { disasmView_->setFocus(Qt::OtherFocusReason); disasmView_->raise(); }
    } else {
        if (hexView_) { hexView_->setFocus(Qt::OtherFocusReason); hexView_->raise(); }
    }
}

void MemoryBrowser::showCurrentInstruction(uintptr_t rip, bool follow, const ce::CpuContext& ctx) {
    if (!disasmView_) return;
    disasmView_->setCurrentInstruction(rip, ctx);
    // Follow execution like CE, but via syncViews (not navigateTo) so single-stepping
    // doesn't flood the back/forward history with one entry per instruction.
    // A step that stays on screen only moves the marker and the cursor, so the
    // code just executed stays in view; the listing re-bases when RIP leaves it.
    if (follow && rip && !disasmView_->selectVisibleInstruction(rip)) syncViews(rip);
}

void MemoryBrowser::clearCurrentInstruction() {
    if (disasmView_) disasmView_->setCurrentInstruction(0);
}

int MemoryBrowser::currentIpHighlightPixelsForTest() {
    if (!disasmView_) return 0;
    QWidget* vp = disasmView_->viewport();
    if (vp->width() <= 0 || vp->height() <= 0) return 0;
    QImage img(vp->size(), QImage::Format_ARGB32);
    img.fill(Qt::transparent);
    vp->render(&img);
    const QRgb want = mvColors().currentIp.rgb() | 0xff000000u;
    int n = 0;
    for (int y = 0; y < img.height(); ++y)
        for (int x = 0; x < img.width(); ++x)
            if ((img.pixel(x, y) | 0xff000000u) == want) ++n;
    return n;
}

void MemoryBrowser::detachFromTarget() {
    if (refreshTimer_) refreshTimer_->stop();
    proc_ = nullptr;
    // The disasm/hex views hold their own copy of the process pointer and guard
    // every read with `if (proc_)`, so nulling it makes them inert (last frame
    // stays on screen), not crash.
    if (disasmView_) disasmView_->setProcess(nullptr);
    if (hexView_)    hexView_->setProcess(nullptr);
    // The owner's callbacks act on whichever process it has open now: in a
    // frozen viewer F5 would plant a breakpoint in the next game at this
    // game's address, and a comment would replace the next table's store.
    bpSetter_ = {}; bpRemover_ = {}; bpQuery_ = {};
    cfLauncher_ = {}; instrAccessLauncher_ = {}; changeRegistersLauncher_ = {}; addToList_ = {}; userSymbolCb_ = {};
    debuggerLauncher_ = {}; stepIntoFn_ = {}; stepOverFn_ = {}; runFn_ = {}; stepOutFn_ = {}; runToCursorFn_ = {};
    autoAssembleOpener_ = {}; dissectOpener_ = {}; newWindowOpener_ = {};
    annotationSaver_ = {};
    if (disasmView_) { disasmView_->setActiveBreakpoints({}); disasmView_->setCurrentInstruction(0); }
    for (QMenu* menu : {searchMenu_, debugMenu_, toolsMenu_})
        if (menu) for (QAction* a : menu->actions()) a->setEnabled(false);
    auto needsTarget = [this](QAction* a) {
        return std::find(ownViewActions_.begin(), ownViewActions_.end(), a) == ownViewActions_.end();
    };
    for (QWidget* host : {static_cast<QWidget*>(viewMenu_), static_cast<QWidget*>(debugBar_)})
        if (host) for (QAction* a : host->actions()) if (needsTarget(a)) a->setEnabled(false);
    setWindowTitle(tr("Memory Viewer (target exited)"));
    statusBar()->showMessage(tr("Target process exited; this view is frozen."), 0);
}

void MemoryBrowser::addUserSymbols(const std::map<uintptr_t, std::string>& syms) {
    // Seed this view's resolver with labels defined elsewhere so they display here too.
    for (const auto& [addr, name] : syms) resolver_.addUserSymbol(addr, name);
    if (!syms.empty()) onRefresh();
}

void MemoryBrowser::setUserSymbol(uintptr_t addr, const std::string& name) {
    if (name.empty()) resolver_.removeUserSymbol(addr);
    else { resolver_.removeUserSymbol(addr); resolver_.addUserSymbol(addr, name); }
    onRefresh();   // persistence is the originating view's job; here we only mirror + repaint
}

void MemoryBrowser::toggleBookmark() {
    // Bookmark the selected instruction if one is selected, else the current view.
    uintptr_t addr = disasmView_->selectedAddress();
    if (!addr) addr = currentAddr_;
    if (!addr) return;
    if (!bookmarks_.insert(addr).second) bookmarks_.erase(addr);
    rebuildBookmarksMenu();
}

void MemoryBrowser::rebuildBookmarksMenu() {
    bookmarksMenu_->clear();
    if (bookmarks_.empty()) {
        bookmarksMenu_->addAction(tr("(no bookmarks; Ctrl+B to add)"))->setEnabled(false);
        return;
    }
    for (uintptr_t a : bookmarks_) {
        QString label = QString("0x%1").arg(a, 0, 16);
        auto sym = resolver_.resolve(a);
        if (!sym.empty()) label += "  " + QString::fromStdString(sym);
        bookmarksMenu_->addAction(label, this, [this, a]() { navigateTo(a); });
    }
    bookmarksMenu_->addSeparator();
    bookmarksMenu_->addAction(tr("Clear all bookmarks"), this, [this]() {
        bookmarks_.clear();
        rebuildBookmarksMenu();
    });
}

void MemoryBrowser::onGotoAddress() {
    QString text = addressEdit_->text().trimmed();
    if (text.isEmpty()) return;
    // Accept full CE-style expressions: symbols ("worker"), module+offset
    // ("target2+0x100"), pointer derefs ("[rax+8]"), decimal ("#1234"), or hex.
    ce::ExpressionParser parser(proc_, &resolver_);
    if (auto addr = parser.parse(text.toStdString()); addr && *addr) {
        gotoAddress(*addr);
        return;
    }
    bool ok;
    uintptr_t addr = text.toULongLong(&ok, 16);
    if (ok) gotoAddress(addr);
    else QMessageBox::warning(this, tr("Goto"), tr("Could not resolve \"%1\".").arg(text));
}

void MemoryBrowser::onRefresh() {
    disasmView_->refresh();
    hexView_->refresh();
    refreshBreakpoints();
}

void MemoryBrowser::refreshBreakpoints() {
    if (!bpQuery_) return;
    disasmView_->setActiveBreakpoints(bpQuery_());
}

QString MemoryBrowser::breakpointConflict(uintptr_t addr, size_t len) const {
    // Over a planted debugger breakpoint the trap byte would be overwritten:
    // removing the breakpoint then finds neither the trap nor the original and
    // fails, and the debugger cannot be detached cleanly.
    if (bpQuery_)
        for (uintptr_t bp : bpQuery_())
            if (bp >= addr && bp - addr < len)
                return tr("A breakpoint is set at 0x%1: remove it before changing these bytes").arg(bp, 0, 16);
    return {};
}

bool MemoryBrowser::patchBytes(uintptr_t addr, const std::vector<uint8_t>& bytes, QString* error) {
    if (!proc_ || bytes.empty()) return false;
    if (QString conflict = breakpointConflict(addr, bytes.size()); !conflict.isEmpty()) {
        if (error) *error = conflict;
        return false;
    }
    auto patched=ce::patchInstructionBytes(*proc_,addr,bytes);
    if (!patched && error) *error=QString::fromStdString(patched.error());
    return patched.has_value();
}

void MemoryBrowser::writeNop(uintptr_t addr, int size) {
    if (!proc_ || size <= 0) return;
    auto nops=ce::nopBytesFor(*proc_,addr,static_cast<size_t>(size));
    QString error;
    if (!nops) error=QString::fromStdString(nops.error());
    if (!nops || !patchBytes(addr, *nops, &error)) {
        QMessageBox::warning(this, tr("NOP failed"),
            size == 1
                ? tr("Could not write %1 NOP byte to 0x%2.\n%3").arg(size).arg(addr, 0, 16).arg(error)
                : tr("Could not write %1 NOP bytes to 0x%2.\n%3").arg(size).arg(addr, 0, 16).arg(error));
        return;
    }
    onRefresh();
}

void MemoryBrowser::assembleAt(uintptr_t addr, int origSize, const QString& current) {
    if (!proc_) return;
    bool ok = false;
    QString text = QInputDialog::getText(this, tr("Assemble"),
        tr("Instruction to assemble at 0x%1:").arg(addr, 0, 16),
        QLineEdit::Normal, current, &ok);
    if (!ok || text.trimmed().isEmpty()) return;
    if (!proc_) return;   // detached while the dialog was open

    auto architecture = ce::disassemblerArchFor(*proc_, addr);
    if (!architecture) {
        QMessageBox::warning(this, tr("Assemble failed"), QString::fromStdString(architecture.error()));
        return;
    }
    auto assemblerArch = ce::assemblerArchFor(*architecture);
    if (!assemblerArch) {
        QMessageBox::warning(this, tr("Assemble failed"), QString::fromStdString(assemblerArch.error()));
        return;
    }
    ce::Assembler asmr(*assemblerArch);
    auto res = asmr.assemble(text.toStdString(), addr);
    if (!res) {
        QMessageBox::warning(this, tr("Assemble failed"),
            tr("Could not assemble \"%1\":\n%2").arg(text, QString::fromStdString(res.error())));
        return;
    }
    std::vector<uint8_t> bytes = *res;
    if (bytes.empty()) {
        QMessageBox::warning(this, tr("Assemble failed"),
            tr("\"%1\" assembled to no bytes; not writing.").arg(text));
        return;
    }
    if ((int)bytes.size() > origSize) {
        auto ans = QMessageBox::question(this, tr("Longer instruction"),
            tr("The new instruction is %1 bytes but the original was %2. Writing it will "
               "overwrite the following instruction(s). Continue?")
                .arg(bytes.size()).arg(origSize),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (ans != QMessageBox::Yes) return;
        // Pad to the next instruction boundary: the rest of a partly
        // overwritten instruction would otherwise run as garbage opcodes.
        uint8_t original[64] = {};
        auto got = proc_ ? proc_->read(addr, original, sizeof original) : ce::Result<size_t>(0);
        size_t boundary = 0;
        if (got && *got) {
            ce::Disassembler decoder(*architecture);
            for (const auto& instruction : decoder.disassemble(addr, {original, *got}, 0)) {
                boundary += instruction.size;
                if (boundary >= bytes.size()) break;
            }
        }
        if (boundary > bytes.size()) {
            auto nops = ce::nopBytesFor(*proc_, addr + bytes.size(), boundary - bytes.size());
            if (!nops) { QMessageBox::warning(this, tr("Assemble failed"), QString::fromStdString(nops.error())); return; }
            bytes.insert(bytes.end(), nops->begin(), nops->end());
        }
    } else {
        // Pad the remainder of the original instruction with NOPs so the next
        // instruction boundary is preserved.
        if ((int)bytes.size()<origSize) {
            auto nops=ce::nopBytesFor(*proc_,addr+bytes.size(),static_cast<size_t>(origSize)-bytes.size());
            if (!nops) {
                QMessageBox::warning(this,tr("Assemble failed"),QString::fromStdString(nops.error()));return;
            }
            bytes.insert(bytes.end(),nops->begin(),nops->end());
        }
    }
    QString error;
    if (!patchBytes(addr, bytes, &error)) {
        QMessageBox::warning(this, tr("Write failed"),
            tr("Assembled %1 bytes but could not write to 0x%2.\n%3").arg(bytes.size()).arg(addr, 0, 16).arg(error));
        return;
    }
    onRefresh();
}

uintptr_t MemoryBrowser::searchMemory(const std::vector<uint8_t>& pat, uintptr_t start,
                                      bool inclusive, const std::vector<char>& mask,
                                      bool backward) {
    if (pat.empty() || !proc_) return 0;
    const bool masked = mask.size() == pat.size();   // else treat as an exact match
    uintptr_t best = 0;   // backward: the largest match strictly below `start`
    // Walk readable regions in order, searching each for the pattern from `start`.
    // A first Find is inclusive (a match sitting exactly at the cursor counts); a
    // Find-Next is exclusive so it advances past the current match.
    auto regions = proc_->queryRegions();
    // Read each region in bounded chunks rather than one giant buffer — a real
    // game can have multi-GB regions (a big heap or a mapped file), and
    // buf.resize(r.size) on those would OOM. Chunks overlap by pat.size()-1 so a
    // match straddling a chunk boundary is still found.
    constexpr size_t CHUNK = 16 * 1024 * 1024;
    const size_t overlap = pat.size() > 1 ? pat.size() - 1 : 0;
    std::vector<uint8_t> buf;
    for (auto& r : regions) {
        // Forward: skip regions ending before `start`. Backward: skip regions starting at
        // or after `start` (a match there can't be strictly below the cursor).
        if (backward ? (r.base >= start) : (r.base + r.size <= start)) continue;
        if (!(r.protection & ce::MemProt::Read)) continue;
        uintptr_t regionEnd = r.base + r.size;
        uintptr_t pos = r.base;
        while (pos < regionEnd) {
            size_t want = (size_t)std::min<uintptr_t>(CHUNK, regionEnd - pos);
            buf.resize(want);
            auto rr = proc_->read(pos, buf.data(), want);
            size_t got = rr ? *rr : 0;
            for (size_t off = 0; off + pat.size() <= got; ++off) {
                uintptr_t found = pos + off;
                if (backward) { if (found >= start) break; }   // ascending scan: done past start
                else if (!(inclusive ? (found >= start) : (found > start))) continue;
                bool match;
                if (!masked) {
                    match = std::memcmp(buf.data() + off, pat.data(), pat.size()) == 0;
                } else {
                    match = true;
                    for (size_t i = 0; i < pat.size(); ++i)
                        if (mask[i] && buf[off + i] != pat[i]) { match = false; break; }
                }
                if (match) { if (backward) best = found; else return found; }
            }
            if (got < want) break;               // short read → rest of region unreadable
            if (pos + want >= regionEnd) break;  // reached region end
            pos += (want > overlap) ? (want - overlap) : want;  // advance, keep overlap
        }
    }
    return best;   // forward left `best` at 0
}

void MemoryBrowser::findInMemory(bool findNext, bool backward) {
    if (!proc_) return;
    std::vector<uint8_t> pat;
    std::vector<char> mask;   // empty = exact; else 1=must-match, 0=wildcard ("??")
    if (findNext && !lastSearch_.empty()) {
        pat = lastSearch_;
        mask = lastSearchMask_;
    } else {
        bool ok = false;
        QString s = QInputDialog::getText(this, tr("Find in memory"),
            tr("Bytes (e.g. 48 8B ?? 05) or \"text\":"), QLineEdit::Normal, "", &ok);
        if (!ok || s.trimmed().isEmpty()) return;
        s = s.trimmed();
        if (s.startsWith('"') && s.endsWith('"') && s.size() >= 2) {
            QByteArray ba = s.mid(1, s.size() - 2).toUtf8();
            pat.assign(ba.begin(), ba.end());
        } else {
            // AOB with optional "??" wildcards (48 8B ?? 05 / 488b??05).
            auto bytes = parseAob(s);
            if (bytes.empty()) {
                QMessageBox::warning(this, tr("Find"),
                    tr("Enter hex bytes (48 8B 05), a wildcard AOB (48 8B ?? 05), or a quoted \"string\"."));
                return;
            }
            for (int b : bytes) {
                pat.push_back(b < 0 ? 0 : static_cast<uint8_t>(b));
                mask.push_back(b < 0 ? char(0) : char(1));
            }
        }
        lastSearch_ = pat;
        lastSearchMask_ = mask;
    }
    // First Find is inclusive of the current address; Find Next advances past it.
    // Backward search always finds the closest match strictly below the cursor.
    uintptr_t hit = searchMemory(pat, findNext ? currentAddr_ : shownAddress(), /*inclusive=*/!findNext, mask, backward);
    if (hit) {
        navigateTo(hit);
        if (hexView_) hexView_->selectBytes(hit, static_cast<int>(pat.size()));  // highlight the match
    } else {
        // A status line, not a box: F3 is pressed repeatedly.
        statusBar()->showMessage(backward ? tr("Not found searching backward from the current address.")
                                          : tr("Not found searching forward from the current address."), 5000);
    }
}

void MemoryBrowser::showXrefs(uintptr_t addr) {
    if (!proc_) return;
    // Find the module containing this address.
    ce::ModuleInfo mod{};
    bool found = false;
    for (const auto& m : proc_->modules()) {
        if (addr >= m.base && addr < m.base + m.size) { mod = m; found = true; break; }
    }
    if (!found) {
        QMessageBox::information(this, tr("References"),
            tr("This address is not inside a known module, so its references can't be scanned."));
        return;
    }

    auto architecture = ce::disassemblerArchFor(*proc_, mod.base);
    if (!architecture) {
        QMessageBox::warning(this, tr("References"), QString::fromStdString(architecture.error()));
        return;
    }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    ce::CodeAnalyzer analyzer(*architecture);
    auto refs = analyzer.findReferencesTo(*proc_, mod, addr);
    QApplication::restoreOverrideCursor();

    auto* dlg = new QDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(tr("References to 0x%1: %2 found").arg(addr, 0, 16).arg(refs.size()));
    dlg->resize(640, 360);
    auto* lay = new QVBoxLayout(dlg);
    auto* table = new QTableWidget(dlg);
    table->setColumnCount(3);
    table->setHorizontalHeaderLabels({tr("From"), tr("Type"), tr("Instruction")});
    table->horizontalHeader()->setStretchLastSection(true);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setRowCount((int)refs.size());
    auto typeName = [](ce::RefType t) -> QString {
        switch (t) {
            case ce::RefType::Call: return tr("call");
            case ce::RefType::Jump: return tr("jump");
            case ce::RefType::String: return tr("string");
            case ce::RefType::RipRelative: return tr("data");
            default: return tr("ref");
        }
    };
    for (int i = 0; i < (int)refs.size(); ++i) {
        const auto& r = refs[i];
        auto* a = new QTableWidgetItem(QString("0x%1").arg(r.address, 0, 16));
        a->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(r.address));
        table->setItem(i, 0, a);
        table->setItem(i, 1, new QTableWidgetItem(typeName(r.type)));
        table->setItem(i, 2, new QTableWidgetItem(QString::fromStdString(r.text)));
    }
    table->setProperty("monospace", true);   // font from the theme sheet
    lay->addWidget(table);
    // Double-click a reference to navigate the disassembler there.
    connect(table, &QAbstractItemView::activated, this, [this, table, dlg](const QModelIndex& activatedIndex) {
        const int row = activatedIndex.row();
        auto* it = table->item(row, 0);
        if (!it) return;
        // Through navigateTo, so the current address and Back/Forward follow.
        navigateTo(it->data(Qt::UserRole).toULongLong());
        dlg->raise();
    });
    dlg->show();
}

void MemoryBrowser::saveRegionToFile(uintptr_t addr) {
    if (!proc_) return;
    bool ok = false;
    int size = QInputDialog::getInt(this, tr("Save region"), tr("Bytes to save:"), 4096, 1, 1 << 28, 1, &ok);
    if (!ok) return;
    auto path = QFileDialog::getSaveFileName(this, tr("Save region"),
        QString("region_%1_%2.bin").arg(addr, 0, 16).arg(size), tr("Binary (*.bin);;All (*)"));
    if (path.isEmpty()) return;
    if (!proc_) return;   // detached while the dialog was open

    std::vector<uint8_t> buf(size);
    auto r = proc_->read(addr, buf.data(), size);
    if (!r) {
        QMessageBox::warning(this, tr("Read failed"),
            tr("Could not read %1 bytes at 0x%2.").arg(size).arg(addr, 0, 16));
        return;
    }
    const qint64 got = (qint64)std::min<size_t>(*r, buf.size());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        QMessageBox::warning(this, tr("Save failed"), f.errorString());
        return;
    }
    if (f.write(reinterpret_cast<const char*>(buf.data()), got) != got || !f.flush()) {
        QMessageBox::warning(this, tr("Save failed"), f.errorString());
        return;
    }
    // The region can end inside the request (an unmapped page): say the file
    // is shorter than asked rather than leave the user to find out.
    if (got < size)
        QMessageBox::information(this, tr("Save region"),
            tr("Only %1 of %2 bytes at 0x%3 were readable; the file holds those %1 bytes.")
                .arg(got).arg(size).arg(addr, 0, 16));
}

void MemoryBrowser::loadRegionFromFile(uintptr_t addr) {
    if (!proc_) return;
    auto path = QFileDialog::getOpenFileName(this, tr("Load region into memory"), QString(),
                                             tr("Binary (*.bin);;All (*)"));
    if (path.isEmpty()) return;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, tr("Load failed"), f.errorString());
        return;
    }
    // Cap the load like the save side (256 MB) so a huge/wrong file can't exhaust memory
    // or blanket-overwrite the target before the confirmation.
    constexpr qint64 kMaxLoad = 1 << 28;
    if (f.size() > kMaxLoad) {
        QMessageBox::warning(this, tr("File too large"),
            tr("The file is %1 bytes; the maximum region load is %2 bytes.")
                .arg(f.size()).arg((qint64)kMaxLoad));
        return;
    }
    QByteArray data = f.readAll();
    if (data.isEmpty()) return;

    // Writing to the target's memory is destructive, so confirm the byte count and
    // destination before patching (CE-style "are you sure").
    if (QMessageBox::question(this, tr("Load region"),
            tr("Write %1 bytes from\n%2\nto 0x%3?")
                .arg(data.size()).arg(path).arg(addr, 0, 16),
            QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
        return;
    if (!proc_) return;   // detached while the dialog was open
    if (QString conflict = breakpointConflict(addr, static_cast<size_t>(data.size())); !conflict.isEmpty()) {
        QMessageBox::warning(this, tr("Load region"), conflict);
        return;
    }

    auto w = proc_->write(addr, data.constData(), static_cast<size_t>(data.size()));
    if (!w || *w < static_cast<size_t>(data.size())) {
        QMessageBox::warning(this, tr("Write failed"),
            tr("Wrote %1 of %2 bytes at 0x%3 (memory may be protected).")
                .arg(w ? (qulonglong)*w : 0).arg(data.size()).arg(addr, 0, 16));
    }
    if (hexView_) hexView_->refresh();       // re-read so the patched bytes show now
    if (disasmView_) disasmView_->refresh();
}

std::string MemoryBrowser::addrToExpr(uintptr_t addr) const {
    // Prefer a module-relative expression ("libgame.so+0x1234") so the comment
    // survives ASLR; fall back to an absolute hex address outside any module.
    if (proc_) {
        for (const auto& m : proc_->modules()) {
            if (addr >= m.base && addr < m.base + m.size) {
                char buf[64];
                snprintf(buf, sizeof(buf), "+0x%lx", (unsigned long)(addr - m.base));
                return m.name + buf;
            }
        }
    }
    char buf[32]; snprintf(buf, sizeof(buf), "0x%lx", (unsigned long)addr);
    return buf;
}

uintptr_t MemoryBrowser::exprToAddr(const std::string& expr) const {
    // "module+0xoff" -> module base + off; "0x..." -> absolute. Returns 0 if the
    // module is not loaded (comment simply not shown until it is).
    auto plus = expr.rfind('+');
    if (plus != std::string::npos && proc_) {
        std::string name = expr.substr(0, plus);
        uintptr_t off = strtoull(expr.c_str() + plus + 1, nullptr, 0);
        for (const auto& m : proc_->modules())
            if (m.name == name) return m.base + off;
        return 0;
    }
    return (uintptr_t)strtoull(expr.c_str(), nullptr, 0);
}

void MemoryBrowser::saveAnnotation(uintptr_t addr, bool label, const std::string& text) {
    if (!annotationSaver_ || !proc_) return;
    annotationSaver_({addr, addrToExpr(addr), label, text});
}

void MemoryBrowser::editComment(uintptr_t addr, const std::string& text) {
    disasmView_->setComment(addr, text);
    saveAnnotation(addr, /*label=*/false, text);
}

void MemoryBrowser::setComment(uintptr_t addr, const std::string& text) {
    if (disasmView_) disasmView_->setComment(addr, text);
}

void MemoryBrowser::replaceAnnotations(const std::vector<ce::DisassemblerComment>& previous,
                                       const std::vector<ce::DisassemblerComment>& next) {
    for (const auto& c : previous)
        if (!c.label.empty())
            if (uintptr_t addr = exprToAddr(c.address)) resolver_.removeUserSymbol(addr);
    disasmView_->clearComments();
    for (const auto& c : next) {
        uintptr_t addr = exprToAddr(c.address);
        if (!addr) continue;
        if (!c.comment.empty()) disasmView_->setComment(addr, c.comment);
        if (!c.label.empty())   resolver_.addUserSymbol(addr, c.label);
    }
    disasmView_->viewport()->update();
}

void MemoryBrowser::setAnnotationStore(
    const std::vector<ce::DisassemblerComment>& initial,
    std::function<void(const AnnotationChange&)> saver) {
    annotationSaver_ = std::move(saver);
    for (const auto& c : initial) {
        uintptr_t addr = exprToAddr(c.address);
        if (!addr) continue;
        if (!c.comment.empty()) disasmView_->setComment(addr, c.comment);
        if (!c.label.empty())   resolver_.addUserSymbol(addr, c.label);
    }
}

} // namespace ce::gui
