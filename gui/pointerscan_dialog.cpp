#include "gui/pointerscan_dialog.hpp"
#include <cstring>
#include <optional>
#include "gui/theme.hpp"
#include "core/expression.hpp"
#include <QRegularExpression>
#include <QGridLayout>
#include <QGroupBox>
#include <QCheckBox>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QFont>
#include <QInputDialog>
#include <QFileDialog>
#include <QMessageBox>

namespace ce::gui {

// A target typed as hex, module+offset, a symbol or a [pointer] path.
static std::optional<uintptr_t> parseTargetAddress(ProcessHandle* proc, const QString& text) {
    const QString t = text.trimmed();
    if (t.isEmpty()) return std::nullopt;
    if (auto a = ExpressionParser(proc, nullptr).parse(t.toStdString()); a && *a) return *a;
    bool ok = false;
    const uintptr_t a = t.toULongLong(&ok, 16);
    return ok ? std::optional<uintptr_t>(a) : std::nullopt;
}

PointerScanDialog::PointerScanDialog(ProcessHandle* proc, QWidget* parent)
    : QDialog(parent), proc_(proc) {
    setWindowTitle(tr("Pointer Scanner"));
    resize(820, 500);

    auto* layout = new QVBoxLayout(this);

    // Give address expressions a full row; keep options and actions together below.
    auto* configRow = new QHBoxLayout;
    configRow->addWidget(new QLabel(tr("Target Address:")));
    targetEdit_ = new QLineEdit;
    targetEdit_->setFont(monospaceFont());
    targetEdit_->setPlaceholderText("0x7f1234");
    configRow->addWidget(targetEdit_, 1);
    layout->addLayout(configRow);
    auto* optionsRow = new QHBoxLayout;

    optionsRow->addWidget(new QLabel(tr("Depth:")));
    depthSpin_ = new QSpinBox;
    depthSpin_->setRange(1, 7);
    depthSpin_->setValue(4);
    optionsRow->addWidget(depthSpin_);

    optionsRow->addWidget(new QLabel(tr("Max Offset:")));
    offsetSpin_ = new QSpinBox;
    offsetSpin_->setRange(64, 65536);
    offsetSpin_->setValue(2048);
    offsetSpin_->setSingleStep(256);
    optionsRow->addWidget(offsetSpin_);
    optionsRow->addStretch();

    scanBtn_ = new QPushButton(tr("Scan"));
    scanBtn_->setObjectName("primaryButton");
    connect(scanBtn_, &QPushButton::clicked, this, &PointerScanDialog::onScan);
    optionsRow->addWidget(scanBtn_);

    // Rescan filters the current paths against a new target address (after the
    // dynamic value has moved) — the key to finding a stable pointer path.
    rescanBtn_ = new QPushButton(tr("Rescan…"));
    rescanBtn_->setToolTip(tr("Filter current paths to those that still point at a new target address"));
    rescanBtn_->setEnabled(false);
    connect(rescanBtn_, &QPushButton::clicked, this, &PointerScanDialog::onRescan);
    optionsRow->addWidget(rescanBtn_);

    saveBtn_ = new QPushButton(tr("Save…"));
    saveBtn_->setEnabled(false);
    connect(saveBtn_, &QPushButton::clicked, this, &PointerScanDialog::onSave);
    optionsRow->addWidget(saveBtn_);

    loadBtn_ = new QPushButton(tr("Load…"));
    connect(loadBtn_, &QPushButton::clicked, this, &PointerScanDialog::onLoad);
    optionsRow->addWidget(loadBtn_);
    layout->addLayout(optionsRow);

    advancedCheck_ = new QCheckBox(tr("Show advanced options"));
    layout->addWidget(advancedCheck_);
    advancedBox_ = new QGroupBox;
    auto* advanced = new QGridLayout(advancedBox_);
    staticOnlyCheck_ = new QCheckBox(tr("Only find paths with a static address"));
    staticOnlyCheck_->setChecked(true);
    alignedCheck_ = new QCheckBox(tr("Addresses must be pointer aligned"));
    alignedCheck_->setChecked(true);
    negativeCheck_ = new QCheckBox(tr("Also scan for negative offsets"));
    advanced->addWidget(staticOnlyCheck_, 0, 0, 1, 2);
    advanced->addWidget(alignedCheck_, 0, 2, 1, 2);
    advanced->addWidget(negativeCheck_, 1, 0, 1, 2);
    advanced->addWidget(new QLabel(tr("Maximum paths:")), 1, 2);
    maxResultsSpin_ = new QSpinBox;
    maxResultsSpin_->setRange(1, 10'000'000);
    maxResultsSpin_->setValue(100000);
    maxResultsSpin_->setSingleStep(10000);
    advanced->addWidget(maxResultsSpin_, 1, 3);
    baseRangeCheck_ = new QCheckBox(tr("Base address must be in specific range"));
    baseFromEdit_ = new QLineEdit;
    baseFromEdit_->setPlaceholderText(tr("From"));
    baseToEdit_ = new QLineEdit;
    baseToEdit_->setPlaceholderText(tr("To"));
    advanced->addWidget(baseRangeCheck_, 2, 0, 1, 2);
    advanced->addWidget(baseFromEdit_, 2, 2);
    advanced->addWidget(baseToEdit_, 2, 3);
    endOffsetsCheck_ = new QCheckBox(tr("Pointers must end with specific offsets"));
    endOffsetsEdit_ = new QLineEdit;
    endOffsetsEdit_->setPlaceholderText(tr("hex, last offset last: 10 8"));
    advanced->addWidget(endOffsetsCheck_, 3, 0, 1, 2);
    advanced->addWidget(endOffsetsEdit_, 3, 2, 1, 2);
    for (QLineEdit* edit : {baseFromEdit_, baseToEdit_, endOffsetsEdit_}) edit->setFont(monospaceFont());
    advancedBox_->setVisible(false);
    connect(advancedCheck_, &QCheckBox::toggled, advancedBox_, &QWidget::setVisible);
    layout->addWidget(advancedBox_);

    statusLabel_ = new QLabel(tr("Ready"));
    layout->addWidget(statusLabel_);

    // Results table
    resultsTable_ = new QTableWidget;
    resultsTable_->setColumnCount(3);
    resultsTable_->setHorizontalHeaderLabels({tr("Path"), tr("Current Address"), tr("Value")});
    // The pointer path is the long, variable-length column, so let it absorb the
    // slack. Size the address/value columns to their contents (and never narrower
    // than the header text, so "Current Address" isn't clipped to "Current Addres").
    auto* hh = resultsTable_->horizontalHeader();
    hh->setStretchLastSection(false);
    hh->setSectionResizeMode(0, QHeaderView::Stretch);
    hh->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    hh->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    hh->setMinimumSectionSize(48);
    resultsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    resultsTable_->setProperty("monospace", true);   // font from the theme sheet
    styleDataTable(resultsTable_);
    setEmptyHint(resultsTable_, tr("Enter the address of a value and click Scan to find pointer paths that lead to it."));
    // activated is a double-click and Enter on a row alike.
    connect(resultsTable_, &QAbstractItemView::activated, this,
            [this](const QModelIndex& index) { onResultDoubleClicked(index.row(), index.column()); });
    layout->addWidget(resultsTable_);
    // Enter in the results must not reach a default button, which wiped them
    // with a new scan (or cancelled the running one). Enter in the target
    // field starts a scan.
    for (auto* button : findChildren<QPushButton*>()) { button->setAutoDefault(false); button->setDefault(false); }
    connect(targetEdit_, &QLineEdit::returnPressed, this, [this]() { if (!worker_.joinable()) onScan(); });
}

PointerScanDialog::~PointerScanDialog() {
    // The process handle outlives this window (it is closed first on a
    // target change), but not this worker: stop and join it here.
    if (scanner_) scanner_->cancel();
    rescanCancel_ = true;
    if (worker_.joinable()) worker_.join();
}

void PointerScanDialog::onScan() {
    if (worker_.joinable()) {   // the button reads Cancel while a scan or rescan runs
        if (job_ == Job::Scan) scanner_->cancel();
        else rescanCancel_ = true;
        statusLabel_->setText(tr("Cancelling..."));
        return;
    }
    if (!proc_) return;

    const auto parsed = parseTargetAddress(proc_, targetEdit_->text());
    if (!parsed) { statusLabel_->setText(tr("Invalid address")); targetEdit_->setFocus(); targetEdit_->selectAll(); return; }
    const uintptr_t target = *parsed;

    statusLabel_->setText(tr("Scanning..."));
    resultsTable_->setRowCount(0);

    PointerScanConfig config;
    config.targetAddress = target;
    config.maxDepth = depthSpin_->value();
    config.maxOffset = offsetSpin_->value();
    config.staticOnly = staticOnlyCheck_->isChecked();
    config.alignedOnly = alignedCheck_->isChecked();
    config.negativeOffsets = negativeCheck_->isChecked();
    config.maxResults = static_cast<size_t>(maxResultsSpin_->value());
    filter_ = {};
    if (baseRangeCheck_->isChecked()) {
        bool fromOk = false, toOk = false;
        filter_.baseFrom = baseFromEdit_->text().trimmed().toULongLong(&fromOk, 16);
        filter_.baseTo = baseToEdit_->text().trimmed().toULongLong(&toOk, 16);
        if (!fromOk || !toOk || filter_.baseTo < filter_.baseFrom) {
            statusLabel_->setText(tr("The base address range needs two hexadecimal addresses, From not above To"));
            return;
        }
    }
    if (endOffsetsCheck_->isChecked()) {
        for (const QString& part : endOffsetsEdit_->text().split(QRegularExpression("[\\s,]+"), Qt::SkipEmptyParts)) {
            QString digits = part;
            const bool negative = digits.startsWith('-');
            if (negative) digits.remove(0, 1);
            bool ok = false;
            const long long value = digits.toLongLong(&ok, 16);
            if (!ok || value > INT32_MAX) {
                statusLabel_->setText(tr("Invalid offset: %1").arg(part));
                return;
            }
            filter_.endOffsets.push_back(static_cast<int32_t>(negative ? -value : value));
        }
    }

    scanner_ = std::make_unique<PointerScanner>();
    scanned_.clear();
    startJob(Job::Scan, [this, config] { scanned_ = scanner_->scan(*proc_, config); });
}

void PointerScanDialog::startJob(Job job, std::function<void()> work) {
    job_ = job;
    scanDone_ = false;
    jobError_.clear();
    rescanBtn_->setEnabled(false);
    saveBtn_->setEnabled(false);
    loadBtn_->setEnabled(false);
    scanBtn_->setText(tr("Cancel"));
    worker_ = std::thread([this, work = std::move(work)] {
        // A scan throws for a target of unknown pointer width, or when memory
        // runs out: report it instead of terminating the application.
        try { work(); }
        catch (const std::exception& e) { jobError_ = e.what(); }
        catch (...) { jobError_ = tr("unexpected error").toStdString(); }
        scanDone_ = true;
    });
    if (!scanPoll_) {
        scanPoll_ = new QTimer(this);
        connect(scanPoll_, &QTimer::timeout, this, [this] {
            if (!scanDone_) {
                if (job_ == Job::Scan)
                    statusLabel_->setText(tr("Scanning... %1%").arg(int(scanner_->progress() * 100)));
                else
                    statusLabel_->setText(tr("Rescanning... %1%").arg(int(rescanProgress_ * 100)));
                return;
            }
            scanPoll_->stop();
            finishJob();
        });
    }
    scanPoll_->start(100);
}

void PointerScanDialog::finishJob() {
    worker_.join();
    const Job job = job_;
    job_ = Job::None;
    if (job == Job::Scan) finishScan();
    else finishRescan();
    scanBtn_->setText(tr("Scan"));
    loadBtn_->setEnabled(true);
}

void PointerScanDialog::finishScan() {
    const bool cancelled = scanner_->wasCancelled();
    results_ = ce::filterPointerPaths(std::move(scanned_), filter_);
    populateResults();
    QString status = results_.size() > 1000 ? tr("Found %1 paths (showing first 1000)").arg(results_.size())
                                            : tr("Found %1 paths").arg(results_.size());
    if (!jobError_.empty())
        status = tr("Scan failed: %1").arg(QString::fromStdString(jobError_));
    else if (cancelled)
        status = tr("Cancelled; %1 paths found so far").arg(results_.size());
    else switch (scanner_->limitReached()) {
        case ce::PointerScanLimit::Results:
            status += tr(". The scan stopped at its path limit, so longer paths may be missing: lower Max offset and scan again.");
            break;
        case ce::PointerScanLimit::Work:
            status += tr(". The scan stopped at its work limit, so longer paths may be missing: lower Depth or Max offset and scan again.");
            break;
        case ce::PointerScanLimit::MapEntries:
            status += tr(". Memory held more pointer-like values than the scan keeps, so some paths may be missing.");
            break;
        case ce::PointerScanLimit::None:
            break;
    }
    // The map can be cut as well as the search.
    if (jobError_.empty() && !cancelled && scanner_->mapTruncated() &&
        scanner_->limitReached() != ce::PointerScanLimit::MapEntries)
        status += " " + tr("Memory also held more pointer-like values than the scan keeps.");
    statusLabel_->setText(status);
}

void PointerScanDialog::finishRescan() {
    const size_t before = results_.size();
    if (!jobError_.empty() || rescanCancel_) {
        // Keep the paths the rescan started from.
        rescanBtn_->setEnabled(!results_.empty());
        saveBtn_->setEnabled(!results_.empty());
        statusLabel_->setText(jobError_.empty() ? tr("Rescan cancelled; the paths are unchanged")
            : tr("Rescan failed: %1").arg(QString::fromStdString(jobError_)));
        return;
    }
    results_ = std::move(rescanned_);
    targetEdit_->setText(QString("0x%1").arg(rescanTarget_, 0, 16));
    populateResults();
    statusLabel_->setText(tr("Rescan: %1 → %2 paths still reach 0x%3")
        .arg(before).arg(results_.size()).arg(rescanTarget_, 0, 16));
}

void PointerScanDialog::populateResults() {
    size_t shown = std::min(results_.size(), size_t(1000));
    resultsTable_->setRowCount((int)shown);
    // One module list for every row: each lookup parses the target's maps.
    const auto modules = proc_ ? proc_->modules() : std::vector<ce::ModuleInfo>{};
    for (size_t i = 0; i < shown; ++i) {
        auto& p = results_[i];
        resultsTable_->setItem(i, 0, new QTableWidgetItem(QString::fromStdString(p.toString())));
        resultsTable_->item(i, 0)->setToolTip(resultsTable_->item(i, 0)->text());
        auto addr = proc_ ? PointerScanner::dereference(*proc_, modules, p) : 0;
        resultsTable_->setItem(i, 1, new QTableWidgetItem(
            addr ? QString("0x%1").arg(addr, 0, 16) : "??"));
        if (addr) {
            uint8_t bytes[4] = {};
            auto vr = proc_->read(addr, bytes, 4);
            // In the target's byte order: a big-endian guest's value read in host
            // order showed byte-swapped.
            std::optional<uint64_t> raw;
            if (vr && *vr == 4)
                if (auto decoded = ce::decodeTargetUnsigned({bytes, 4}, proc_->byteOrder(addr))) raw = *decoded;
            resultsTable_->setItem(i, 2, new QTableWidgetItem(
                raw ? QString::number(static_cast<int32_t>(static_cast<uint32_t>(*raw))) : QStringLiteral("??")));
        } else {
            // Rows are reused: an unresolved path must not keep the previous scan's value.
            resultsTable_->setItem(i, 2, new QTableWidgetItem());
        }
    }
    bool have = !results_.empty();
    rescanBtn_->setEnabled(have);
    saveBtn_->setEnabled(have);
}

void PointerScanDialog::onRescan() {
    if (!proc_ || results_.empty() || worker_.joinable()) return;
    bool ok = false;
    QString text = QInputDialog::getText(this, tr("Rescan pointer paths"),
        tr("New target address (hex) the paths should now resolve to:"),
        QLineEdit::Normal, targetEdit_->text(), &ok);
    if (!ok) return;
    const uintptr_t newTarget = parseTargetAddress(proc_, text).value_or(0);
    if (!newTarget) { statusLabel_->setText(tr("Invalid address")); return; }
    rescanTo(newTarget);
}

void PointerScanDialog::rescanTo(uintptr_t newTarget) {
    if (!proc_ || results_.empty() || worker_.joinable()) return;
    rescanTarget_ = newTarget;
    rescanCancel_ = false;
    rescanProgress_ = 0;
    rescanned_.clear();
    statusLabel_->setText(tr("Rescanning..."));
    // The worker walks its own copy: the table keeps showing (and double-click
    // keeps reading) results_ meanwhile.
    startJob(Job::Rescan, [this, paths = results_, newTarget] {
        rescanned_ = ce::rescanPointerPaths(*proc_, paths, newTarget, &rescanCancel_, &rescanProgress_);
    });
}

void PointerScanDialog::onSave() {
    if (results_.empty()) return;
    auto path = QFileDialog::getSaveFileName(this, tr("Save pointer paths"), "pointers.ptr",
        tr("Pointer scan (*.ptr);;All (*)"));
    if (path.isEmpty()) return;
    if (!ce::savePointerPaths(path.toStdString(), results_))
        QMessageBox::warning(this, tr("Save failed"), tr("Could not write the pointer paths."));
    else
        statusLabel_->setText(tr("Saved %1 paths").arg(results_.size()));
}

void PointerScanDialog::onLoad() {
    auto path = QFileDialog::getOpenFileName(this, tr("Load pointer paths"), "",
        tr("Pointer scan (*.ptr);;All (*)"));
    if (path.isEmpty()) return;
    std::string err;
    auto loaded = ce::loadPointerPaths(path.toStdString(), &err);
    if (loaded.empty() && !err.empty()) {
        QMessageBox::warning(this, tr("Load failed"), QString::fromStdString(err));
        return;
    }
    results_ = std::move(loaded);
    populateResults();
    statusLabel_->setText(tr("Loaded %1 paths").arg(results_.size()));
}

void PointerScanDialog::onResultDoubleClicked(int row, int) {
    if (!proc_ || row < 0 || row >= (int)results_.size()) return;
    auto addr = PointerScanner::dereference(*proc_, results_[row]);
    if (addr)
        emit addressSelected(addr, QString::fromStdString(results_[row].toString()));
}

} // namespace ce::gui
