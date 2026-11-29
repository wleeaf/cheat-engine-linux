#pragma once
/// Find Statics window — runs CodeAnalyzer::findStatics on a chosen module
/// and presents the most-referenced static addresses in a sortable table.
/// Equivalent of CE's frmFindstaticsUnit.

#include "platform/process_api.hpp"
#include "analysis/code_analysis.hpp"
#include "symbols/elf_symbols.hpp"

#include <QMainWindow>
#include <QTableWidget>
#include <QComboBox>
#include <QPushButton>
#include <QLabel>

namespace ce::gui {

class FindStaticsWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit FindStaticsWindow(ce::ProcessHandle* proc, QWidget* parent = nullptr);

signals:
    /// Double-click or Enter on an address: browse it in the Memory Viewer.
    void navigateTo(uintptr_t addr);

private slots:
    void onScan();

private:
    ce::ProcessHandle* proc_;
    ce::SymbolResolver resolver_;
    bool symbolsLoaded_ = false;

    QComboBox*    moduleCombo_;
    std::vector<ce::ModuleInfo> modules_;   // what moduleCombo_ lists, in order
    QPushButton*  scanBtn_;
    QLabel*       statusLabel_;
    QTableWidget* table_;
};

} // namespace ce::gui
