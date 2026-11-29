#include "gui/breakpointlist.hpp"
#include "gui/theme.hpp"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QFont>
#include <QShortcut>
#include <QItemSelectionModel>
#include <algorithm>

namespace ce::gui {

BreakpointListWindow::BreakpointListWindow(BreakpointManager* mgr, QWidget* parent)
    : QMainWindow(parent), mgr_(mgr) {
    setWindowTitle(tr("Breakpoint List"));
    resize(700, 300);

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);

    table_ = new QTableWidget;
    table_->setColumnCount(6);
    table_->setHorizontalHeaderLabels(
        {tr("ID"), tr("Address"), tr("Type"), tr("Action"), tr("Hits"), tr("Enabled")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setProperty("monospace", true);   // font from the theme sheet
    styleDataTable(table_);
    setEmptyHint(table_, tr("No breakpoints. Set one in the Memory Viewer (F5) or the Debugger."));
    layout->addWidget(table_);
    connect(table_, &QAbstractItemView::activated, this, [this](const QModelIndex& index) {
        auto* item = table_->item(index.row(), 1);
        if (!item) return;
        bool ok = false;
        const uintptr_t addr = item->text().mid(2).toULongLong(&ok, 16);
        if (ok && addr) emit navigateTo(addr);
    });
    auto* deleteKey = new QShortcut(QKeySequence::Delete, table_);
    deleteKey->setContext(Qt::WidgetShortcut);
    connect(deleteKey, &QShortcut::activated, this, &BreakpointListWindow::onRemove);

    auto* btnRow = new QHBoxLayout;
    auto* removeBtn = new QPushButton(tr("Remove"));
    connect(removeBtn, &QPushButton::clicked, this, &BreakpointListWindow::onRemove);
    auto* toggleBtn = new QPushButton(tr("Enable/Disable"));
    connect(toggleBtn, &QPushButton::clicked, this, &BreakpointListWindow::onToggle);
    btnRow->addWidget(removeBtn);
    btnRow->addWidget(toggleBtn);
    btnRow->addStretch();
    layout->addLayout(btnRow);

    setCentralWidget(central);

    refreshTimer_ = new QTimer(this);
    connect(refreshTimer_, &QTimer::timeout, this, &BreakpointListWindow::refresh);
    refreshTimer_->start(500);
    refresh();
}

void BreakpointListWindow::refresh() {
    auto bps = mgr_->list();
    // Rebuilt every 500 ms: keep the selection on its breakpoints by id.
    const auto keep = selectedIds();
    table_->setRowCount(bps.size());
    for (size_t i = 0; i < bps.size(); ++i) {
        auto& bp = bps[i];
        table_->setItem(i, 0, new QTableWidgetItem(QString::number(bp.id)));
        table_->setItem(i, 1, new QTableWidgetItem(QString("0x%1").arg(bp.address, 0, 16)));

        QString type;
        switch (bp.type) {
            case BpType::Execute: type = tr("Execute"); break;
            case BpType::Write:   type = tr("Write"); break;
            case BpType::Read:    type = tr("Read"); break;
            case BpType::Access:  type = tr("Access"); break;
        }
        table_->setItem(i, 2, new QTableWidgetItem(type));

        QString action;
        switch (bp.action) {
            case BpAction::Break:      action = tr("Break"); break;
            case BpAction::FindCode:   action = tr("Find Code"); break;
            case BpAction::FindAccess: action = tr("Find Access"); break;
            case BpAction::Trace:      action = tr("Trace"); break;
            default: action = "?"; break;
        }
        table_->setItem(i, 3, new QTableWidgetItem(action));
        table_->setItem(i, 4, new QTableWidgetItem(QString::number(bp.hitCount)));
        table_->setItem(i, 5, new QTableWidgetItem(bp.enabled ? tr("Yes") : tr("No")));
    }
    if (!keep.empty()) table_->clearSelection();
    for (int row = 0; row < table_->rowCount(); ++row) {
        auto* item = table_->item(row, 0);
        if (item && std::find(keep.begin(), keep.end(), item->text().toInt()) != keep.end())
            table_->selectionModel()->select(table_->model()->index(row, 0),
                                             QItemSelectionModel::Select | QItemSelectionModel::Rows);
    }
}

std::vector<int> BreakpointListWindow::selectedIds() const {
    std::vector<int> ids;
    for (const auto& index : table_->selectionModel()->selectedRows())
        if (auto* item = table_->item(index.row(), 0)) ids.push_back(item->text().toInt());
    if (ids.empty() && table_->currentRow() >= 0)
        if (auto* item = table_->item(table_->currentRow(), 0)) ids.push_back(item->text().toInt());
    return ids;
}

// Both act on every selected breakpoint, not only the current row.
void BreakpointListWindow::onRemove() {
    for (int id : selectedIds()) mgr_->remove(id);
    refresh();
}

void BreakpointListWindow::onToggle() {
    for (int id : selectedIds())
        if (auto bp = mgr_->get(id)) mgr_->setEnabled(id, !bp->enabled);
    refresh();
}

} // namespace ce::gui
