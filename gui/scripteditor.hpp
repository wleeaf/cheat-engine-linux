#pragma once

#include "core/autoasm.hpp"
#include "core/aa_templates.hpp"
#include "platform/process_api.hpp"

#include <QMainWindow>
#include <QPlainTextEdit>
#include <functional>
#include <QTextEdit>
#include <QAction>

namespace ce::gui {

class ScriptEditor : public QMainWindow {
    Q_OBJECT
public:
    explicit ScriptEditor(ce::ProcessHandle* proc, ce::AutoAssembler* autoAsm, QWidget* parent = nullptr);
    ~ScriptEditor() override;

    // Dependencies are borrowed and must outlive this editor. MainWindow calls
    // this before replacing them; failure preserves the editor's undo for retry.
    bool cleanupInjection(bool report = true);
    uint64_t injectionOrder() const { return enabled_ ? enableOrder_ : 0; }

    /// Bind an editor opened with no process to the target attached since.
    /// Ignored once it has one (its injection state belongs to that target).
    void attachProcess(ce::ProcessHandle* proc) {
        if (proc_ || !proc) return;
        proc_ = proc;
        updateExecutionActions();
    }
    /// Let go of the target but keep the script: false while it has an
    /// injection active or is running one.
    bool detachProcess() {
        if (enabled_ || busy_) return false;
        proc_ = nullptr;
        injectionAddress_ = 0;
        updateExecutionActions();
        return true;
    }
    bool hasProcess() const { return proc_ != nullptr; }
    /// Ask whether to keep a script that is saved nowhere. False when the user
    /// cancels (or saving fails) and the editor should stay.
    bool confirmClose();

    void setScript(const std::string& script);
    void setInjectionAddress(uintptr_t address, size_t size = 5) { injectionAddress_ = address; injectionSize_ = size; }
    /// Hook to add the current script to the cheat table as a toggleable entry
    /// (MainWindow owns the address list).
    void setAddToTable(std::function<void(const QString& desc, const QString& script)> fn) {
        addToTable_ = std::move(fn);
        if (addTableBtn_) addTableBtn_->setEnabled(static_cast<bool>(addToTable_));
    }
    /// Edit an existing table script in place: "Save to Table" and Ctrl+S write
    /// the script back through `save` (false: not saved, and the editor says so)
    /// without asking for a description, and closing with unsaved changes asks
    /// first.
    void setSaveToEntry(std::function<bool(const QString& script)> save);
    /// Pre-fill the description prompt shown by "Add to Cheat Table" (defaults to
    /// "Auto Assembler script"). When editing an existing entry, pass its name.
    void setDefaultDescription(const QString& d) { defaultDescription_ = d; }
    /// Relabel the add/save button (e.g. "Save to Table" when editing in place).
    void setTableButtonText(const QString& t);
    /// Called just before Execute/Disable so the owner can release debugger traces
    /// that would block the injection's ptrace attach.
    void setBeforeExecute(std::function<void()> fn) { beforeExecute_ = std::move(fn); }

protected:
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onExecute();
    void onDisable();
    void onCheck();
    void onGenerateCodeInjection();
    void onAddToTable();

private:
    void onGenerateInjection(ce::InjectionKind kind);
    void replaceScript(const QString& text);
    uintptr_t injectionAddress_ = 0;
    size_t injectionSize_ = 5;
    ce::ProcessHandle* proc_;
    ce::AutoAssembler* autoAsm_;
    QPlainTextEdit* editor_;
    QTextEdit* output_;
    QAction* executeBtn_;
    QAction* disableBtn_;
    QAction* addTableBtn_ = nullptr;
    ce::DisableInfo lastDisableInfo_;
    bool enabled_ = false;
    bool busy_ = false;
    std::string enabledScript_;
    uint64_t enableOrder_ = 0;
    void updateExecutionActions();
    QString defaultDescription_;
    std::function<void(const QString&, const QString&)> addToTable_;
    std::function<bool(const QString&)> saveToEntry_;
    QAction* saveFileAction_ = nullptr;
    bool saveToEntryNow();
    std::function<void()> beforeExecute_;
};

} // namespace ce::gui
