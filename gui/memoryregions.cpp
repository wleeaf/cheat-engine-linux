#include "gui/memoryregions.hpp"
#include "gui/theme.hpp"
#include <QLineEdit>
#include <QVBoxLayout>
#include <QHeaderView>
#include <QFont>

namespace ce::gui {

MemoryRegionsWindow::MemoryRegionsWindow(ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Memory Regions"));
    resize(800, 500);

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);

    table_ = new QTableWidget;
    table_->setColumnCount(5);
    table_->setHorizontalHeaderLabels({tr("Start"), tr("End"), tr("Size"), tr("Perm"), tr("Path")});
    // Fit the fixed-width columns (16-digit hex addresses, size, perms) to their
    // content so the addresses aren't clipped, and let Path (variable) take the rest.
    auto* hh = table_->horizontalHeader();
    hh->setStretchLastSection(true);
    for (int c = 0; c < 4; ++c)
        hh->setSectionResizeMode(c, QHeaderView::ResizeToContents);
    styleDataTable(table_);
    table_->setToolTip(tr("Double-click a region to browse it"));
    connect(table_, &QAbstractItemView::activated, this, [this](const QModelIndex& activatedIndex) {
        const int row = activatedIndex.row();
        bool ok;
        uintptr_t addr = table_->item(row, 0)->text().toULongLong(&ok, 16);
        if (ok) emit navigateTo(addr);
    });
    layout->addWidget(makeTableFilter(table_, tr("Filter by address, permissions or path")));
    layout->addWidget(table_);
    setCentralWidget(central);
    populate();
}

void MemoryRegionsWindow::populate() {
    if (!proc_) return;
    auto regions = proc_->queryRegions();
    table_->setRowCount(regions.size());
    size_t totalReadable = 0;
    for (size_t i = 0; i < regions.size(); ++i) {
        auto& r = regions[i];
        table_->setItem(i, 0, new QTableWidgetItem(QString("%1").arg(r.base, 16, 16, QChar('0'))));
        table_->setItem(i, 1, new QTableWidgetItem(QString("%1").arg(r.base + r.size, 16, 16, QChar('0'))));
        table_->setItem(i, 2, new QTableWidgetItem(formatByteSize(r.size)));
        table_->item(i, 2)->setToolTip(tr("%1 bytes (0x%2)").arg(r.size).arg(r.size, 0, 16));
        table_->item(i, 2)->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        char perms[4] = "---";
        if (r.protection & MemProt::Read) perms[0] = 'r';
        if (r.protection & MemProt::Write) perms[1] = 'w';
        if (r.protection & MemProt::Exec) perms[2] = 'x';
        table_->setItem(i, 3, new QTableWidgetItem(perms));
        table_->setItem(i, 4, new QTableWidgetItem(QString::fromStdString(r.path)));
        table_->item(i, 4)->setToolTip(table_->item(i, 4)->text());
        if (r.protection & MemProt::Read) totalReadable += r.size;
    }
    setWindowTitle(tr("Memory Regions: %1 regions, %2 readable")
        .arg(regions.size()).arg(formatByteSize(totalReadable)));
}

} // namespace ce::gui
