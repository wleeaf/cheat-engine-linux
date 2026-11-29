#include "gui/modulelist.hpp"
#include "gui/theme.hpp"
#include <QLineEdit>

#include <QFont>
#include <QHeaderView>
#include <QVBoxLayout>

namespace ce::gui {

ModuleListWindow::ModuleListWindow(ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Module List"));
    resize(850, 500);

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);

    table_ = new QTableWidget;
    table_->setColumnCount(4);
    table_->setHorizontalHeaderLabels({tr("Base"), tr("Size"), tr("Name"), tr("Path")});
    // Fit Base (hex), Size and Name to content so the base address isn't clipped;
    // Path (last) takes the remaining width.
    auto* hh = table_->horizontalHeader();
    hh->setStretchLastSection(true);
    for (int c = 0; c < 3; ++c)
        hh->setSectionResizeMode(c, QHeaderView::ResizeToContents);
    styleDataTable(table_);
    table_->setToolTip(tr("Double-click a module to browse its base address"));
    connect(table_, &QAbstractItemView::activated, this, [this](const QModelIndex& activatedIndex) {
        const int row = activatedIndex.row();
        bool ok = false;
        auto addr = table_->item(row, 0)->text().toULongLong(&ok, 16);
        if (ok) emit navigateTo(addr);
    });

    layout->addWidget(makeTableFilter(table_, tr("Filter by name or path")));
    layout->addWidget(table_);
    setCentralWidget(central);
    populate();
}

void ModuleListWindow::populate() {
    if (!proc_) return;

    auto modules = proc_->modules();
    table_->setRowCount((int)modules.size());
    for (int i = 0; i < (int)modules.size(); ++i) {
        const auto& module = modules[i];
        table_->setItem(i, 0, new QTableWidgetItem(QString("%1").arg(module.base, 16, 16, QChar('0'))));
        table_->setItem(i, 1, new QTableWidgetItem(formatByteSize(module.size)));
        table_->item(i, 1)->setToolTip(tr("%1 bytes (0x%2)").arg(module.size).arg(module.size, 0, 16));
        table_->item(i, 1)->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        table_->setItem(i, 2, new QTableWidgetItem(QString::fromStdString(module.name)));
        table_->setItem(i, 3, new QTableWidgetItem(QString::fromStdString(module.path)));
        for (int column : {2, 3}) table_->item(i, column)->setToolTip(table_->item(i, column)->text());
    }
    setWindowTitle(tr("Module List: %1 modules").arg(modules.size()));
}

} // namespace ce::gui
