/// Branch Mapper window — LBR sample collector + frequency view.

#include "gui/branchmapper.hpp"
#include <set>
#include <QItemSelectionModel>
#include "gui/theme.hpp"
#include <limits>
#include "core/local_target.hpp"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QHeaderView>
#include <QFont>
#include <QMessageBox>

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

BranchMapper::BranchMapper(ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Branch Mapper (LBR)"));
    resize(900, 600);

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);

    auto* form = new QFormLayout;
    tidSpin_ = new QSpinBox;
    tidSpin_->setObjectName("branchMapperThread");
    tidSpin_->setRange(1,std::numeric_limits<pid_t>::max());
    if (proc_) {
        auto threads = proc_->threads();
        if (!threads.empty()) tidSpin_->setValue(threads.front().tid);
        else if (auto pid=ce::localTargetPid(proc_)) tidSpin_->setValue(*pid);
    }
    tidSpin_->setMaximumWidth(160);
    tidSpin_->setGroupSeparatorShown(false);
    form->addRow(tr("Thread ID:"), tidSpin_);

    auto* btnRow = new QHBoxLayout;
    startBtn_ = new QPushButton(tr("Start sampling"));
    startBtn_->setObjectName("branchMapperStart");
    stopBtn_  = new QPushButton(tr("Stop"));
    stopBtn_->setEnabled(false);
    clearBtn_ = new QPushButton(tr("Clear"));
    const bool local=ce::localTargetPid(proc_).has_value();
    statusLabel_ = new QLabel(!local ? tr("Branch sampling requires a live local process target") :
        LbrTracer::available() ? tr("Idle") :
        tr("Branch-stack sampling unavailable; requires kernel perf permission and a supported CPU/PMU."));
    statusLabel_->setObjectName("branchMapperStatus");statusLabel_->setWordWrap(true);
    if (!local) {startBtn_->setEnabled(false);tidSpin_->setEnabled(false);}
    btnRow->addWidget(startBtn_);
    btnRow->addWidget(stopBtn_);
    btnRow->addWidget(clearBtn_);
    btnRow->addStretch();
    btnRow->addWidget(statusLabel_, 1);

    layout->addLayout(form);
    layout->addLayout(btnRow);

    table_ = new QTableWidget;
    table_->setColumnCount(6);
    table_->setHorizontalHeaderLabels(
        {tr("From"), tr("From symbol"), tr("To"), tr("To symbol"), tr("Hits"), tr("% of total")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setProperty("monospace", true);   // font from the theme sheet
    styleDataTable(table_);
    setEmptyHint(table_, tr("Click Start sampling to record the branches this thread takes."));
    // The To side (or From when that column is clicked): where the branch went.
    connect(table_, &QAbstractItemView::activated, this, [this](const QModelIndex& index) {
        const int column = index.column() <= 1 ? 0 : 2;
        if (const uintptr_t addr = cellAddress(table_, index.row(), column)) emit navigateTo(addr);
    });
    layout->addWidget(table_);

    setCentralWidget(central);

    connect(startBtn_, &QPushButton::clicked, this, &BranchMapper::onStart);
    connect(stopBtn_,  &QPushButton::clicked, this, &BranchMapper::onStop);
    connect(clearBtn_, &QPushButton::clicked, this, &BranchMapper::onClear);

    pollTimer_ = new QTimer(this);
    connect(pollTimer_, &QTimer::timeout, this, &BranchMapper::onPoll);
}

BranchMapper::~BranchMapper() {
    tracer_.stop();
}

void BranchMapper::onStart() {
    if (!ce::localTargetPid(proc_)) {
        statusLabel_->setText(tr("Branch sampling requires a live local process target"));
        startBtn_->setEnabled(false);tidSpin_->setEnabled(false);return;
    }
    pid_t tid = (pid_t)tidSpin_->value();
    if (!tracer_.start(tid)) {
        QMessageBox::warning(this, tr("Start failed"),
            QString::fromStdString(tracer_.lastError()));
        return;
    }
    // One-shot symbol load so the table can show fn names alongside addrs.
    if (proc_ && !symbolsLoaded_) {
        resolver_.loadProcess(*proc_);
        symbolsLoaded_ = true;
    }
    startBtn_->setEnabled(false);
    stopBtn_->setEnabled(true);
    tidSpin_->setEnabled(false);
    statusLabel_->setText(tr("Sampling…"));
    pollTimer_->start(250);
}

void BranchMapper::onStop() {
    pollTimer_->stop();
    tracer_.stop();
    const bool local=ce::localTargetPid(proc_).has_value();
    startBtn_->setEnabled(local);
    stopBtn_->setEnabled(false);
    tidSpin_->setEnabled(local);
    statusLabel_->setText(tr("Stopped. %1 samples total.").arg(totalSamples_));
}

void BranchMapper::onClear() {
    counts_.clear();
    totalSamples_ = 0;
    table_->setRowCount(0);
    statusLabel_->setText(ce::localTargetPid(proc_) ? tr("Cleared.") : tr("Branch sampling requires a live local process target"));
}

void BranchMapper::onPoll() {
    auto entries = tracer_.drain();
    if (entries.empty()) return;
    for (const auto& e : entries) {
        counts_[e.from][e.to] += 1;
        ++totalSamples_;
    }

    // Flatten for display, sorted by hit count descending. Cap to top 500
    // to keep the table responsive.
    struct Row { uint64_t from; uint64_t to; size_t hits; };
    std::vector<Row> flat;
    flat.reserve(256);
    for (const auto& [from, tos] : counts_)
        for (const auto& [to, n] : tos)
            flat.push_back({from, to, n});
    std::sort(flat.begin(), flat.end(),
        [](const Row& a, const Row& b) { return a.hits > b.hits; });
    if (flat.size() > 500) flat.resize(500);

    auto sym = [&](uint64_t addr) {
        if (!symbolsLoaded_) return QString();
        auto s = resolver_.resolve(addr);
        return s.empty() ? QString() : QString::fromStdString(s);
    };
    // The rows re-sort every poll: keep the selection on its branches, not on
    // row numbers that now hold other ones.
    std::set<std::pair<uint64_t, uint64_t>> selected;
    std::pair<uint64_t, uint64_t> current{};
    for (const auto& index : table_->selectionModel()->selectedRows())
        selected.insert({cellAddress(table_, index.row(), 0), cellAddress(table_, index.row(), 2)});
    if (table_->currentRow() >= 0)
        current = {cellAddress(table_, table_->currentRow(), 0), cellAddress(table_, table_->currentRow(), 2)};
    table_->setRowCount((int)flat.size());
    for (size_t i = 0; i < flat.size(); ++i) {
        const auto& r = flat[i];
        table_->setItem((int)i, 0, new QTableWidgetItem(QString("0x%1").arg(r.from, 16, 16, QChar('0'))));
        table_->setItem((int)i, 1, new QTableWidgetItem(sym(r.from)));
        table_->setItem((int)i, 2, new QTableWidgetItem(QString("0x%1").arg(r.to,   16, 16, QChar('0'))));
        table_->setItem((int)i, 3, new QTableWidgetItem(sym(r.to)));
        table_->setItem((int)i, 4, new QTableWidgetItem(QString::number(r.hits)));
        double pct = totalSamples_ ? (100.0 * r.hits / totalSamples_) : 0.0;
        table_->setItem((int)i, 5, new QTableWidgetItem(QString::number(pct, 'f', 2) + "%"));
    }
    if (!selected.empty() || current.first) {
        table_->clearSelection();
        for (int row = 0; row < table_->rowCount(); ++row) {
            const std::pair<uint64_t, uint64_t> key{cellAddress(table_, row, 0), cellAddress(table_, row, 2)};
            if (key == current)
                table_->selectionModel()->setCurrentIndex(table_->model()->index(row, 0), QItemSelectionModel::NoUpdate);
            if (selected.contains(key))
                table_->selectionModel()->select(table_->model()->index(row, 0),
                                                 QItemSelectionModel::Select | QItemSelectionModel::Rows);
        }
    }
    statusLabel_->setText(tr("Sampling… %1 total / %2 unique pairs")
        .arg(totalSamples_).arg(flat.size()));
}

} // namespace ce::gui
