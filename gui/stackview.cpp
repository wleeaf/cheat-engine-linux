#include "gui/stackview.hpp"
#include "gui/theme.hpp"
#include "core/local_target.hpp"
#include <QHBoxLayout>
#include <QLabel>

#include "debug/stack_trace.hpp"
#include "debug/thread_inspection.hpp"
#include "symbols/elf_symbols.hpp"

#include <QFont>
#include <QHeaderView>
#include <QPushButton>
#include <QVBoxLayout>
#include <QSignalBlocker>

namespace ce::gui {

// The address shown in a cell ("0x..." or bare hex), 0 if it holds none.
static uintptr_t cellAddress(QTableWidget* table, int row, int column) {
    auto* item = table->item(row, column);
    if (!item) return 0;
    QString text = item->text().trimmed();
    if (text.startsWith("0x", Qt::CaseInsensitive)) text = text.mid(2);
    bool ok = false;
    const uintptr_t value = text.toULongLong(&ok, 16);
    return ok ? value : 0;
}

StackViewWindow::StackViewWindow(ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Stack Trace"));
    resize(850, 560);

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);

    auto* threadRow = new QHBoxLayout;
    threadRow->addWidget(new QLabel(tr("Thread:")));
    threadCombo_ = new QComboBox;
    threadCombo_->setObjectName("stackViewThreads");
    threadCombo_->setMinimumWidth(220);
    threadRow->addWidget(threadCombo_, 1);
    auto* refreshButton = new QPushButton(tr("Refresh"));
    connect(refreshButton, &QPushButton::clicked, this, &StackViewWindow::refreshStack);
    threadRow->addSpacing(8);
    threadRow->addWidget(refreshButton);
    layout->addLayout(threadRow);

    statusLabel_ = new QLabel;
    statusLabel_->setObjectName("stackViewStatus");
    statusLabel_->setWordWrap(true);
    layout->addWidget(statusLabel_);

    tabs_ = new QTabWidget;

    stackTable_ = new QTableWidget;
    stackTable_->setObjectName("stackViewRaw");
    stackTable_->setColumnCount(3);
    stackTable_->setHorizontalHeaderLabels({tr("Address"), tr("Value"), tr("Offset")});
    // Address and Value are 16-digit hex; fit them so they aren't clipped, let
    // the Offset column take the slack.
    stackTable_->horizontalHeader()->setStretchLastSection(true);
    stackTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    stackTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    styleDataTable(stackTable_);
    tabs_->addTab(stackTable_, tr("Raw Stack"));

    traceTable_ = new QTableWidget;
    traceTable_->setObjectName("stackViewFrames");
    traceTable_->setColumnCount(5);
    traceTable_->setHorizontalHeaderLabels({tr("Frame"), tr("Instruction"), tr("Return"), tr("Frame Pointer"), tr("Symbol")});
    // Fit the frame/address columns to content; Symbol (last) takes the slack.
    traceTable_->horizontalHeader()->setStretchLastSection(true);
    for (int c = 0; c < 4; ++c)
        traceTable_->horizontalHeader()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
    styleDataTable(traceTable_);
    tabs_->addTab(traceTable_, tr("Stack Trace"));
    // Raw stack: the value (often a return address or a pointer), else the slot.
    connect(stackTable_, &QAbstractItemView::activated, this, [this](const QModelIndex& index) {
        uintptr_t addr = index.column() == 1 ? cellAddress(stackTable_, index.row(), 1) : 0;
        if (!addr) addr = cellAddress(stackTable_, index.row(), 0);
        if (addr) emit navigateTo(addr);
    });
    // Frames: the clicked address column, else the frame's instruction.
    connect(traceTable_, &QAbstractItemView::activated, this, [this](const QModelIndex& index) {
        uintptr_t addr = index.column() >= 1 && index.column() <= 3 ? cellAddress(traceTable_, index.row(), index.column()) : 0;
        if (!addr) addr = cellAddress(traceTable_, index.row(), 1);
        if (addr) emit navigateTo(addr);
    });

    layout->addWidget(tabs_);

    setCentralWidget(central);
    populateThreads();
    connect(threadCombo_, &QComboBox::currentIndexChanged, this, &StackViewWindow::refreshStack);
    refreshStack();
}

void StackViewWindow::populateThreads() {
    const QSignalBlocker blocker(threadCombo_);
    const auto selected = threadCombo_->currentData();
    threadCombo_->clear();
    if (!proc_) return;

    for (const auto& thread : proc_->threads())
        threadCombo_->addItem(threadLabel(ce::localTargetPid(proc_).value_or(0), thread.tid),
                              QVariant::fromValue((qlonglong)thread.tid));
    const auto previous = threadCombo_->findData(selected);
    if (previous >= 0) threadCombo_->setCurrentIndex(previous);
}

void StackViewWindow::refreshStack() {
    populateThreads();
    stackTable_->setRowCount(0);
    traceTable_->setRowCount(0);
    if (!proc_ || threadCombo_->currentIndex() < 0) {
        statusLabel_->setText(tr("No thread selected"));
        return;
    }

    auto tid = (pid_t)threadCombo_->currentData().toLongLong();

    auto snapshot = ce::inspectThread(*proc_, tid, true);
    if (!snapshot) { statusLabel_->setText(QString::fromStdString(snapshot.error())); return; }
    const auto& context = snapshot->context;
    const unsigned digits = context.architecture == CpuArchitecture::X86_32 ? 8 : 16;
    stackTable_->setRowCount(static_cast<int>(snapshot->stack.size()));
    for (size_t row = 0; row < snapshot->stack.size(); ++row) {
        const auto& value = snapshot->stack[row];
        stackTable_->setItem(row, 0, new QTableWidgetItem(QString("%1").arg(value.address, digits, 16, QChar('0'))));
        stackTable_->setItem(row, 1, new QTableWidgetItem(value.available ?
            QString("%1").arg(value.value, value.width * 2, 16, QChar('0')) : "??"));
        stackTable_->setItem(row, 2, new QTableWidgetItem(QString("+0x%1").arg(value.address - context.stackPointer(), 0, 16)));
    }

    // Resolve symbols after releasing the stop; parsing debug files can be slow.
    // Loaded again only when the modules change, not on every refresh.
    if (const auto modules = proc_->modules(); modules.size() != symbolModules_) {
        symbols_.clear();
        symbols_.loadProcess(*proc_);
        symbolModules_ = modules.size();
    }
    auto& frames = snapshot->frames;
    for (auto& frame : frames)
        if (frame.instructionPointer) frame.symbol = symbols_.resolve(frame.instructionPointer);
    traceTable_->setRowCount((int)frames.size());
    for (int row = 0; row < (int)frames.size(); ++row) {
        const auto& frame = frames[(size_t)row];
        traceTable_->setItem(row, 0, new QTableWidgetItem(QString::number(frame.index)));
        traceTable_->setItem(row, 1, new QTableWidgetItem(QString("%1").arg(frame.instructionPointer, digits, 16, QChar('0'))));
        traceTable_->setItem(row, 2, new QTableWidgetItem(frame.returnAddress
            ? QString("%1").arg(frame.returnAddress, digits, 16, QChar('0'))
            : QString()));
        traceTable_->setItem(row, 3, new QTableWidgetItem(QString("%1").arg(frame.framePointer, digits, 16, QChar('0'))));
        traceTable_->setItem(row, 4, new QTableWidgetItem(QString::fromStdString(frame.symbol)));
    }

    statusLabel_->setText(tr("Thread %1    %2 0x%3    %4 0x%5    %6 frames")
        .arg(tid)
        .arg(context.architecture == CpuArchitecture::Arm64 ? "SP" : digits == 8 ? "ESP" : "RSP")
        .arg(context.stackPointer(), 0, 16)
        .arg(context.architecture == CpuArchitecture::Arm64 ? "X29" : digits == 8 ? "EBP" : "RBP")
        .arg(context.framePointer(), 0, 16)
        .arg(frames.size()));
}

} // namespace ce::gui
