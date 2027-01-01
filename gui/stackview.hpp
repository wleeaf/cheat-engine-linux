#pragma once

#include "platform/process_api.hpp"
#include "symbols/elf_symbols.hpp"
#include <QComboBox>
#include <QLabel>
#include <QMainWindow>
#include <QTableWidget>
#include <QTabWidget>

namespace ce::gui {

class StackViewWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit StackViewWindow(ce::ProcessHandle* proc, QWidget* parent = nullptr);

signals:
    /// Double-click or Enter on an address: browse it in the Memory Viewer.
    void navigateTo(uintptr_t addr);

private:
    void populateThreads();
    void refreshStack();

    ce::ProcessHandle* proc_;
    ce::SymbolResolver symbols_;
    size_t symbolModules_ = 0;
    QComboBox* threadCombo_;
    QLabel* statusLabel_;
    QTabWidget* tabs_;
    QTableWidget* stackTable_;
    QTableWidget* traceTable_;
};

} // namespace ce::gui
