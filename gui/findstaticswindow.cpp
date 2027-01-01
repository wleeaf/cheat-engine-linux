/// Find Statics window — list static addresses referenced from a module
/// sorted by reference count.

#include "gui/findstaticswindow.hpp"
#include "gui/theme.hpp"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QFont>
#include <QApplication>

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

FindStaticsWindow::FindStaticsWindow(ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Find Statics"));
    resize(720, 540);

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);

    auto* row = new QHBoxLayout;
    row->addWidget(new QLabel(tr("Module:")));
    moduleCombo_ = new QComboBox;
    if (proc_) {
        modules_ = proc_->modules();
        for (const auto& m : modules_) {
            moduleCombo_->addItem(
                QString("%1  @ 0x%2").arg(QString::fromStdString(m.name)).arg(m.base, 0, 16));
        }
    }
    row->addWidget(moduleCombo_, 1);
    scanBtn_ = new QPushButton(tr("Scan"));
    connect(scanBtn_, &QPushButton::clicked, this, &FindStaticsWindow::onScan);
    row->addWidget(scanBtn_);
    layout->addLayout(row);

    statusLabel_ = new QLabel(tr("Pick a module and click Scan."));
    layout->addWidget(statusLabel_);

    table_ = new QTableWidget;
    table_->setColumnCount(3);
    table_->setHorizontalHeaderLabels({tr("Static address"), tr("Symbol"), tr("References")});
    // Fit the address and symbol columns to content; References (last) takes the rest.
    auto* hh = table_->horizontalHeader();
    hh->setStretchLastSection(true);
    hh->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    hh->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    connect(table_, &QAbstractItemView::activated, this, [this](const QModelIndex& index) {
        if (const uintptr_t addr = cellAddress(table_, index.row(), 0)) emit navigateTo(addr);
    });
    styleDataTable(table_);
    setEmptyHint(table_, tr("Static addresses in the module's data, and the code that references them, appear here."));
    table_->setProperty("monospace", true);   // font from the theme sheet
    layout->addWidget(table_, 1);

    setCentralWidget(central);
}

void FindStaticsWindow::onScan() {
    if (!proc_) return;
    int idx = moduleCombo_->currentIndex();
    // The list the combo was filled from: a fresh modules() call may be ordered
    // differently once libraries load or unload.
    const auto& mods = modules_;
    if (idx < 0 || idx >= (int)mods.size()) return;

    statusLabel_->setText(tr("Scanning…"));
    scanBtn_->setEnabled(false);
    statusLabel_->repaint();   // not processEvents(): that could close this window under the scan

    if (!symbolsLoaded_) {
        resolver_.loadProcess(*proc_);
        symbolsLoaded_ = true;
    }
    // Decode as the module's own instruction set: a 32-bit Wine game read as
    // x86-64 turns every [abs32] access into a bogus RIP-relative "static".
    auto architecture = ce::disassemblerArchFor(*proc_, mods[idx].base);
    if (!architecture) {
        statusLabel_->setText(QString::fromStdString(architecture.error()));
        scanBtn_->setEnabled(true);
        return;
    }
    auto statics = ce::CodeAnalyzer(*architecture).findStatics(*proc_, mods[idx]);

    table_->setRowCount((int)statics.size());
    for (size_t i = 0; i < statics.size(); ++i) {
        const auto& s = statics[i];
        table_->setItem((int)i, 0, new QTableWidgetItem(
            QString("0x%1").arg(s.address, 16, 16, QChar('0'))));
        QString sym;
        if (symbolsLoaded_) {
            auto resolved = resolver_.resolve(s.address);
            if (!resolved.empty()) sym = QString::fromStdString(resolved);
        }
        table_->setItem((int)i, 1, new QTableWidgetItem(sym));
        table_->setItem((int)i, 2, new QTableWidgetItem(QString::number(s.references)));
    }
    statusLabel_->setText(tr("Done: %1 static addresses found.").arg(statics.size()));
    scanBtn_->setEnabled(true);
}

} // namespace ce::gui
