#include "gui/codefinder.hpp"
#include "gui/theme.hpp"
#include <QDialogButtonBox>
#include "debug/patch.hpp"
#include <QVBoxLayout>
#include <QHeaderView>
#include <QFont>
#include <QDialog>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QMessageBox>
#include <QTextStream>
#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QMenu>
#include "debug/instruction_access.hpp"
#include <QClipboard>
#include <QApplication>
#include <QItemSelection>
#include <QCoreApplication>
#include <optional>
#include <set>

namespace ce::gui {

static QString hexQ(uint64_t v) { return QString("0x%1").arg(v, 0, 16); }

// Pointer-path hint: which register at the writing instruction holds the target
// address (a direct pointer) or a base such that target == [reg + offset] -- the
// struct base to pointer-scan for a stable address. Empty when no register lines up.
static QString pointerHint(const ce::CpuContext& c, uintptr_t target) {
    if (!target) return {};
    if (c.architecture==ce::CpuArchitecture::Arm64) {
        for (size_t i=0;i<c.x.size();++i) if (c.x[i]==target) return QCoreApplication::translate("CodeFinderWindow", "x%1 (direct)").arg(i);
        for (size_t i=0;i<c.x.size();++i) if (c.x[i]<target && target-c.x[i]<=0x1000)
            return QString("[x%1+0x%2]").arg(i).arg(target-c.x[i],0,16);
        return {};
    }
    const struct { const char* n; uint64_t v; } gp[] = {   // rsp excluded (stack is not a pointer path)
        {"rax",c.rax},{"rbx",c.rbx},{"rcx",c.rcx},{"rdx",c.rdx},
        {"rsi",c.rsi},{"rdi",c.rdi},{"rbp",c.rbp},
        {"r8", c.r8}, {"r9", c.r9}, {"r10",c.r10},{"r11",c.r11},
        {"r12",c.r12},{"r13",c.r13},{"r14",c.r14},{"r15",c.r15},
    };
    for (const auto& r : gp) if (r.v == target) return QCoreApplication::translate("CodeFinderWindow", "%1 (direct)").arg(r.n);
    for (const auto& r : gp)
        if (r.v < target && target - r.v <= 0x1000)
            return QString("[%1+0x%2]").arg(r.n).arg(target - r.v, 0, 16);
    return {};
}

static QString fullRegisterDump(const ce::CpuContext& ctx) {
    QString s;
    if (ctx.architecture==ce::CpuArchitecture::Arm64) {
        for (size_t i=0;i<ctx.x.size();++i) s+=QString("x%1 = %2\n").arg(i).arg(hexQ(ctx.x[i]));
        s+=QString("sp = %1\npc = %2\npstate = %3\n").arg(hexQ(ctx.sp),hexQ(ctx.pc),hexQ(ctx.pstate));
        return s;
    }
    if (ctx.architecture==ce::CpuArchitecture::X86_32) {
        s+=QString("eax = %1   ebx = %2\necx = %3   edx = %4\n")
            .arg(hexQ(ctx.rax),hexQ(ctx.rbx),hexQ(ctx.rcx),hexQ(ctx.rdx));
        s+=QString("esi = %1   edi = %2\nebp = %3   esp = %4\n")
            .arg(hexQ(ctx.rsi),hexQ(ctx.rdi),hexQ(ctx.rbp),hexQ(ctx.rsp));
        s+=QString("eip = %1\neflags = %2\n").arg(hexQ(ctx.rip),hexQ(ctx.rflags));
        return s;
    }
    s += QString("rax = %1   rbx = %2\n").arg(hexQ(ctx.rax), hexQ(ctx.rbx));
    s += QString("rcx = %1   rdx = %2\n").arg(hexQ(ctx.rcx), hexQ(ctx.rdx));
    s += QString("rsi = %1   rdi = %2\n").arg(hexQ(ctx.rsi), hexQ(ctx.rdi));
    s += QString("rbp = %1   rsp = %2\n").arg(hexQ(ctx.rbp), hexQ(ctx.rsp));
    s += QString("r8  = %1   r9  = %2\n").arg(hexQ(ctx.r8),  hexQ(ctx.r9));
    s += QString("r10 = %1   r11 = %2\n").arg(hexQ(ctx.r10), hexQ(ctx.r11));
    s += QString("r12 = %1   r13 = %2\n").arg(hexQ(ctx.r12), hexQ(ctx.r13));
    s += QString("r14 = %1   r15 = %2\n").arg(hexQ(ctx.r14), hexQ(ctx.r15));
    s += QString("rip = %1\n").arg(hexQ(ctx.rip));
    s += QString("rflags = %1\n").arg(hexQ(ctx.rflags));
    s += QString("cs=%1 ss=%2 ds=%3 es=%4 fs=%5 gs=%6\n")
            .arg(hexQ(ctx.cs)).arg(hexQ(ctx.ss)).arg(hexQ(ctx.ds))
            .arg(hexQ(ctx.es)).arg(hexQ(ctx.fs)).arg(hexQ(ctx.gs));
    s += QString("dr0=%1 dr1=%2 dr2=%3 dr3=%4 dr6=%5 dr7=%6\n")
            .arg(hexQ(ctx.dr0)).arg(hexQ(ctx.dr1)).arg(hexQ(ctx.dr2))
            .arg(hexQ(ctx.dr3)).arg(hexQ(ctx.dr6)).arg(hexQ(ctx.dr7));
    return s;
}

CodeFinderWindow::CodeFinderWindow(CodeFinder* finder, const QString& title,
                                   ce::ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), finder_(finder), proc_(proc) {
    // Load symbols once so exact-store recovery can anchor at the enclosing function.
    if (proc_) symbols_.loadProcess(*proc_);
    setWindowTitle(title);
    resize(1100, 500);

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);

    statusLabel_ = new QLabel(tr("Monitoring..."));
    layout->addWidget(statusLabel_);

    table_ = new QTableWidget;
    table_->setColumnCount(9);
    table_->setHorizontalHeaderLabels({tr("Address"), tr("Instruction"), tr("Hits"), tr("Pointer path"),
                                       "RAX", "RBX", "RCX", "RDX", "RIP"});
    table_->horizontalHeader()->setStretchLastSection(false);
    // Fit the address, hit count and 64-bit register columns to content (they
    // clipped at the 100px default); the disassembly text takes the slack.
    for (int c = 0; c < 9; ++c)
        table_->horizontalHeader()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setProperty("monospace", true);   // font from the theme sheet
    styleDataTable(table_);
    setEmptyHint(table_, tr("Waiting for an instruction to touch the address. Let the game run."));
    connect(table_, &QTableWidget::itemDoubleClicked, this, [this](QTableWidgetItem* item) {
        if (!item) return;
        auto results = finder_->results();
        const int row = resultIndexOfRow(item->row(), results);
        if (row < 0) return;

        auto* dlg = new QDialog(this);
        dlg->setWindowTitle(tr("Hit context @ 0x%1").arg(results[row].instructionAddress, 0, 16));
        dlg->resize(520, 360);
        auto* dlgLayout = new QVBoxLayout(dlg);
        auto* hdr = new QLabel(tr("<b>%1</b>  hits=%2")
            .arg(QString::fromStdString(results[row].instructionText))
            .arg(results[row].hitCount));
        dlgLayout->addWidget(hdr);

        auto* firstLabel = new QLabel(tr("<b>First hit:</b>"));
        dlgLayout->addWidget(firstLabel);
        auto* firstDump = new QPlainTextEdit(fullRegisterDump(results[row].firstContext));
        firstDump->setReadOnly(true);
        firstDump->setFont(monospaceFont(-1));
        dlgLayout->addWidget(firstDump);

        auto* lastLabel = new QLabel(tr("<b>Last hit:</b>"));
        dlgLayout->addWidget(lastLabel);
        auto* lastDump = new QPlainTextEdit(fullRegisterDump(results[row].lastContext));
        lastDump->setReadOnly(true);
        lastDump->setFont(monospaceFont(-1));
        dlgLayout->addWidget(lastDump);

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        connect(buttons, &QDialogButtonBox::rejected, dlg, &QDialog::accept);
        dlgLayout->addWidget(buttons);
        dlg->exec();
        dlg->deleteLater();
    });
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(table_, &QTableWidget::customContextMenuRequested,
            this, &CodeFinderWindow::onContextMenu);
    layout->addWidget(table_);

    auto* btnRow = new QHBoxLayout;
    stopBtn_ = new QPushButton(tr("Stop"));
    connect(stopBtn_, &QPushButton::clicked, this, &CodeFinderWindow::onStop);
    btnRow->addWidget(stopBtn_);
    btnRow->addStretch();
    auto* addBtn = new QPushButton(tr("Add to Address List"));
    addBtn->setToolTip(tr("Add the selected instructions (or all, if none selected) to the address list."));
    connect(addBtn, &QPushButton::clicked, this, &CodeFinderWindow::onAddToList);
    btnRow->addWidget(addBtn);
    saveBtn_ = new QPushButton(tr("Save to File..."));
    saveBtn_->setToolTip(tr("Export the found instructions, hit counts, and registers to a text file."));
    connect(saveBtn_, &QPushButton::clicked, this, &CodeFinderWindow::onExportToFile);
    btnRow->addWidget(saveBtn_);
    layout->addLayout(btnRow);

    setCentralWidget(central);

    refreshTimer_ = new QTimer(this);
    connect(refreshTimer_, &QTimer::timeout, this, &CodeFinderWindow::refresh);
    refreshTimer_->start(500);
}

void CodeFinderWindow::refresh() {
    auto results = finder_->results();
    statusLabel_->setText(finder_->running()
        ? tr("Monitoring... %1 unique instructions found (double-click a row for full register state)").arg(results.size())
        : tr("Stopped. %1 unique instructions found").arg(results.size()));
    if (auto error=finder_->lastError()) statusLabel_->setText(QString("%1: %2")
        .arg(finder_->hasPendingRecovery() ? tr("Recovering") : finder_->running() ? tr("Monitoring") : tr("Stopped"))
        .arg(QString::fromStdString(error.message())));

    auto architecture=results.empty() ? ce::CpuArchitecture::Unknown : results.front().lastContext.architecture;
    table_->setHorizontalHeaderLabels(architecture==ce::CpuArchitecture::Arm64 ?
        QStringList{tr("Address"),tr("Instruction"),tr("Hits"),tr("Pointer path"),"X0","X1","X2","X3","PC"} :
        architecture==ce::CpuArchitecture::X86_32 ?
        QStringList{tr("Address"),tr("Instruction"),tr("Hits"),tr("Pointer path"),"EAX","EBX","ECX","EDX","EIP"} :
        QStringList{tr("Address"),tr("Instruction"),tr("Hits"),tr("Pointer path"),"RAX","RBX","RCX","RDX","RIP"});

    // Rows re-sort by hit count on every refresh: remember the selection by result
    // key and select the same results again afterwards, not the same row numbers.
    std::set<qulonglong> selectedKeys;
    for (const auto& idx : table_->selectionModel()->selectedRows())
        if (auto* it = table_->item(idx.row(), 0)) selectedKeys.insert(it->data(Qt::UserRole).toULongLong());
    std::optional<qulonglong> currentKey;
    if (auto* it = table_->item(table_->currentRow(), 0)) currentKey = it->data(Qt::UserRole).toULongLong();

    table_->setRowCount(results.size());
    for (size_t i = 0; i < results.size(); ++i) {
        auto& r = results[i];
        const auto& c = r.lastContext;
        QString ptr = pointerHint(c, finder_->targetAddress());
        auto* ptrItem = new QTableWidgetItem(ptr);
        if (!ptr.isEmpty())
            ptrItem->setToolTip(tr("This instruction addresses the value via this register; "
                                "pointer-scan the base for a stable address."));
        // A hardware watchpoint traps one instruction past the store, so recover the
        // exact writer from the trap rip (software page-guard already stops on it).
        uintptr_t insAddr = r.instructionAddress;
        QString insText = QString::fromStdString(r.instructionText);
        if (proc_ && !finder_->softwareWatch() &&
            (r.firstContext.architecture==ce::CpuArchitecture::X86_64 || r.firstContext.architecture==ce::CpuArchitecture::X86_32)) {
            auto rec = ce::recoverStoreInstruction(*proc_, symbols_, r.firstContext.rip,
                                                   r.firstContext.architecture==ce::CpuArchitecture::X86_64);
            if (rec.ok) { insAddr = rec.address; insText = QString::fromStdString(rec.text); }
        }
        if (noppedOriginals_.contains(insAddr)) insText = "[NOP] " + insText;   // patched to NOPs
        auto* addrItem = new QTableWidgetItem(hexQ(insAddr));
        // Results are re-sorted by hit count on every fetch, so a row index names
        // a different result a moment later: key the row by its result.
        addrItem->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(r.instructionAddress));
        table_->setItem(i, 0, addrItem);
        table_->setItem(i, 1, new QTableWidgetItem(insText));
        table_->setItem(i, 2, new QTableWidgetItem(QString::number(r.hitCount)));
        table_->setItem(i, 3, ptrItem);
        bool arm=c.architecture==ce::CpuArchitecture::Arm64;
        table_->setItem(i, 4, new QTableWidgetItem(hexQ(arm ? c.x[0] : c.rax)));
        table_->setItem(i, 5, new QTableWidgetItem(hexQ(arm ? c.x[1] : c.rbx)));
        table_->setItem(i, 6, new QTableWidgetItem(hexQ(arm ? c.x[2] : c.rcx)));
        table_->setItem(i, 7, new QTableWidgetItem(hexQ(arm ? c.x[3] : c.rdx)));
        table_->setItem(i, 8, new QTableWidgetItem(hexQ(c.instructionPointer())));
    }
    if (selectedKeys.empty() && !currentKey) return;
    QItemSelection selection;
    auto* model = table_->model();
    for (int row = 0; row < table_->rowCount(); ++row) {
        const qulonglong key = table_->item(row, 0)->data(Qt::UserRole).toULongLong();
        if (currentKey && key == *currentKey)
            table_->selectionModel()->setCurrentIndex(model->index(row, 0), QItemSelectionModel::NoUpdate);
        if (selectedKeys.contains(key))
            selection.select(model->index(row, 0), model->index(row, model->columnCount() - 1));
    }
    table_->selectionModel()->select(selection, QItemSelectionModel::ClearAndSelect);
}

void CodeFinderWindow::onStop() {
    finder_->stop();
    stopBtn_->setEnabled(false);
    statusLabel_->setText(tr("Stopped. %1 unique instructions found").arg(finder_->results().size()));
}

void CodeFinderWindow::onAddToList() {
    if (!addToList_) return;
    // Use the selected rows, or all rows if the user selected none.
    std::vector<int> rows;
    for (const auto& idx : table_->selectionModel()->selectedRows())
        rows.push_back(idx.row());
    if (rows.empty())
        for (int i = 0; i < table_->rowCount(); ++i) rows.push_back(i);

    // Add what the rows show: the recovered writing instruction, not the raw
    // trap address one instruction past it.
    int added = 0;
    for (int row : rows) {
        const uintptr_t addr = addressOfRow(row);
        auto* textItem = table_->item(row, 1);
        if (!addr || !textItem) continue;
        QString text = textItem->text();
        if (text.startsWith("[NOP] ")) text = text.mid(6);
        addToList_(addr, text);
        ++added;
    }
    statusLabel_->setText(tr("Added %1 instruction(s) to the address list.").arg(added));
}

void CodeFinderWindow::onExportToFile() {
    auto results = finder_->results();
    QString path = QFileDialog::getSaveFileName(this, tr("Save findings"),
        "code-finder.txt", tr("Text files (*.txt);;All files (*)"));
    if (path.isEmpty()) return;
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::warning(this, tr("Save failed"), f.errorString());
        return;
    }
    QTextStream out(&f);
    out << windowTitle() << "\n";
    out << tr("%1 unique instruction(s)\n\n").arg(results.size());
    for (const auto& r : results) {
        out << tr("0x%1  hits=%2  %3\n")
                   .arg(r.instructionAddress, 0, 16)
                   .arg(r.hitCount)
                   .arg(QString::fromStdString(r.instructionText));
        out << tr("First hit:\n") << fullRegisterDump(r.firstContext)
            << tr("Last hit:\n") << fullRegisterDump(r.lastContext) << '\n';
    }
    statusLabel_->setText(tr("Saved %1 instruction(s) to %2").arg(results.size()).arg(path));
}

int CodeFinderWindow::resultIndexOfRow(int row, const std::vector<ce::CodeFinderResult>& results) const {
    auto* it = (row >= 0) ? table_->item(row, 0) : nullptr;
    if (!it) return -1;
    const auto key = static_cast<uintptr_t>(it->data(Qt::UserRole).toULongLong());
    for (size_t i = 0; i < results.size(); ++i)
        if (results[i].instructionAddress == key) return static_cast<int>(i);
    return -1;
}

uintptr_t CodeFinderWindow::addressOfRow(int row) const {
    // Column 0 holds the (recovery-adjusted) instruction address exactly as shown, so
    // NOP/show act on the real writing instruction, not the raw pre-recovery address.
    auto* it = (row >= 0) ? table_->item(row, 0) : nullptr;
    if (!it) return 0;
    bool ok = false;
    uintptr_t a = it->text().toULongLong(&ok, 0);   // "0x..." -> hex
    return ok ? a : 0;
}

bool CodeFinderWindow::nopInstructionAt(uintptr_t addr) {
    if (!proc_ || !addr) return false;
    auto orig = ce::nopInstruction(*proc_, addr);   // returns the replaced bytes (empty on failure)
    if (orig.empty()) return false;
    noppedOriginals_.emplace(addr, std::move(orig));   // keep the original for Restore
    return true;
}

bool CodeFinderWindow::restoreInstructionAt(uintptr_t addr) {
    if (!proc_) return false;
    auto it = noppedOriginals_.find(addr);
    if (it == noppedOriginals_.end()) return false;
    if (!ce::restoreBytes(*proc_, addr, it->second)) return false;
    noppedOriginals_.erase(it);
    return true;
}

void CodeFinderWindow::onContextMenu(const QPoint& pos) {
    int row = table_->rowAt(pos.y());
    if (row < 0) return;
    uintptr_t addr = addressOfRow(row);
    if (!addr) return;
    // The menu's event loop lets refresh() re-sort the rows: act on the rows as
    // they are now (the selection when the clicked row is in it, else that row),
    // not on whatever rows hold those numbers afterwards.
    std::vector<std::pair<uintptr_t, QString>> entries;
    auto entryOf = [this](int r) {
        QString text = table_->item(r, 1) ? table_->item(r, 1)->text() : QString();
        if (text.startsWith("[NOP] ")) text = text.mid(6);
        return std::pair{addressOfRow(r), text};
    };
    if (table_->selectionModel()->isRowSelected(row, {}))
        for (const auto& idx : table_->selectionModel()->selectedRows()) entries.push_back(entryOf(idx.row()));
    else
        entries.push_back(entryOf(row));

    const bool isNopped = noppedOriginals_.contains(addr);
    QMenu menu(this);
    QAction* showAct = showInDisasm_ ? menu.addAction(tr("Show in the disassembler")) : nullptr;
    QAction* nopAct  = proc_ && !isNopped
                       ? menu.addAction(tr("Replace with code that does nothing (NOP)")) : nullptr;
    QAction* restoreAct = proc_ && isNopped ? menu.addAction(tr("Restore with original code")) : nullptr;
    QAction* addAct  = addToList_ ? menu.addAction(tr("Add to the address list")) : nullptr;
    QAction* infoAct = menu.addAction(tr("More Info"));
    menu.addSeparator();
    QAction* accessesAct = findAccesses_ ? menu.addAction(tr("Find out what addresses this code accesses")) : nullptr;
    QAction* othersAct = proc_ ? menu.addAction(tr("Check if found opcodes also access other addresses (max 8)")) : nullptr;
    menu.addSeparator();
    QAction* selectAllAct = menu.addAction(tr("Select all"));
    menu.addSeparator();
    QAction* copyAct = menu.addAction(tr("Copy selection to clipboard"));

    QAction* picked = menu.exec(table_->viewport()->mapToGlobal(pos));
    if (!picked) return;
    if (picked == showAct) {
        showInDisasm_(addr);
    } else if (picked == nopAct || picked == restoreAct) {
        // Every chosen row, like Add and Check others; by address, since the
        // rows may have been re-sorted while the menu was open.
        const bool nop = picked == nopAct;
        int done = 0, failed = 0;
        for (const auto& [entryAddr, text] : entries) {
            if (!entryAddr || noppedOriginals_.contains(entryAddr) != !nop) continue;
            if (nop ? nopInstructionAt(entryAddr) : restoreInstructionAt(entryAddr)) ++done; else ++failed;
        }
        refresh();
        if (entries.size() == 1)
            statusLabel_->setText(failed ? (nop ? tr("Could not patch 0x%1.") : tr("Could not restore 0x%1.")).arg(addr, 0, 16)
                                         : (nop ? tr("Patched 0x%1 to NOPs.") : tr("Restored the original code at 0x%1.")).arg(addr, 0, 16));
        else
            statusLabel_->setText((nop ? tr("Patched %1 instructions to NOPs") : tr("Restored %1 instructions")).arg(done)
                                  + (failed ? tr(", %1 failed.").arg(failed) : QStringLiteral(".")));
    } else if (picked == infoAct) {
        // The row that holds the clicked instruction now, not the old row number.
        for (int r = 0; r < table_->rowCount(); ++r)
            if (addressOfRow(r) == addr) { if (auto* item = table_->item(r, 0)) emit table_->itemDoubleClicked(item); break; }
    } else if (picked == accessesAct) {
        onStop();   // one tracer at a time
        findAccesses_(addr);
    } else if (picked == othersAct) {
        // Each found instruction is watched briefly for the data addresses it
        // touches; the finder stops first, as only one tracer can hold the game.
        onStop();
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QStringList report;
        int checked = 0;
        for (const auto& [entryAddr, text] : entries) {
            if (!entryAddr || checked++ == 8) continue;
            std::string error;
            const auto accesses = ce::findInstructionAccesses(*proc_, entryAddr, 64, 1500, {}, &error);
            QStringList where;
            for (const auto& access : accesses) where << QString("0x%1 (%2)").arg(access.address, 0, 16).arg(access.hitCount);
            report << QString("0x%1  %2\n    %3").arg(entryAddr, 0, 16).arg(text,
                          !error.empty() ? QString::fromStdString(error)
                          : where.isEmpty() ? tr("no access recorded") : where.join(", "));
        }
        QApplication::restoreOverrideCursor();
        QMessageBox box(QMessageBox::Information, tr("Addresses accessed by the found opcodes"),
                        report.join("\n\n"), QMessageBox::Close, this);
        box.setTextInteractionFlags(Qt::TextSelectableByMouse);
        box.exec();
    } else if (picked == selectAllAct) {
        table_->selectAll();
    } else if (picked == copyAct) {
        QStringList lines;
        for (const auto& index : table_->selectionModel()->selectedRows()) {
            QStringList cells;
            for (int c = 0; c < table_->columnCount(); ++c)
                cells << (table_->item(index.row(), c) ? table_->item(index.row(), c)->text() : QString());
            lines << cells.join('\t');
        }
        QApplication::clipboard()->setText(lines.join('\n'));
    } else if (picked == addAct) {
        int added = 0;
        for (const auto& [entryAddr, text] : entries)
            if (entryAddr) { addToList_(entryAddr, text); ++added; }
        statusLabel_->setText(tr("Added %1 instruction(s) to the address list.").arg(added));
    }
}

} // namespace ce::gui
