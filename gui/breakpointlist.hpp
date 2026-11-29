#pragma once
#include "debug/breakpoint_manager.hpp"
#include <QMainWindow>
#include <QTableWidget>
#include <QPushButton>
#include <QTimer>
#include <vector>

namespace ce::gui {

class BreakpointListWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit BreakpointListWindow(ce::BreakpointManager* mgr, QWidget* parent = nullptr);

signals:
    /// Double-click or Enter on a breakpoint: browse its address.
    void navigateTo(uintptr_t addr);

private slots:
    void refresh();
    void onRemove();
    void onToggle();

private:
    std::vector<int> selectedIds() const;   // the selected rows' breakpoint ids
    ce::BreakpointManager* mgr_;
    QTableWidget* table_;
    QTimer* refreshTimer_;
};

} // namespace ce::gui
