#pragma once

#include "platform/linux/linux_process.hpp"
#include "platform/gdb_process.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "platform/linux/ceserver_client.hpp"
#include "platform/linux/ceserver_process.hpp"
#include "platform/linux/process_watcher.hpp"
#include "scanner/memory_scanner.hpp"
#include "scanner/snapshot.hpp"
#include "core/autoasm.hpp"
#include "core/value_codec.hpp"
#include "core/value_transform.hpp"
#include "core/address_list.hpp"
#include "core/ct_file.hpp"
#include "scripting/lua_engine.hpp"
#include "symbols/elf_symbols.hpp"
#include "debug/breakpoint_manager.hpp"
#include "debug/code_finder.hpp"

#include <QMainWindow>
#include <QPointer>
#include "gui/changedaddresses.hpp"
#include "gui/codefilter.hpp"
#include <QTableView>
#include <QStyledItemDelegate>
#include <QLineEdit>
#include <QComboBox>
#include <QPushButton>
#include <QLabel>
#include <QCheckBox>
#include <QSplitter>
#include <QGroupBox>
#include <QProgressBar>
#include <QSlider>
#include <QShortcut>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QPersistentModelIndex>
#include <functional>
#include "gui/globalhotkeys.hpp"
#include "gui/foundlistprefs.hpp"
#include <unordered_map>
#include <vector>
#include <cstdint>
#include <optional>

class QDockWidget;
class QMenu;
namespace ce { class ExpressionParser; }
namespace ce { struct TargetProfile; }

namespace ce::gui {

class ScanResultsModel;
class AddressListModel;
class OverlayWindow;
class MemoryBrowser;
class AdvancedOptionsWindow;
class DebuggerWindow;
class StructureDissector;
class AgentPanel;
class ChangeAddressDialog;
class ScriptEditor;
class UpdateChecker;
struct ReleaseInfo;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;
    void loadTableFromPath(const QString& path);  // load .ct/.json without a dialog
    bool saveTableToPath(const QString& path);   // same save path used by File > Save
    /// Push `path` to the front of the persisted recent-tables list and rebuild
    /// the File > Load Recent submenu.
    void addRecentTable(const QString& path);
    void rebuildRecentMenu();
    /// Open the Memory Viewer, optionally at `addr` (0 = default / selected result).
    /// Returns the window, or null if no process is attached.
    MemoryBrowser* openMemoryView(uintptr_t addr = 0, bool newWindow = false);

    /// Open the Settings dialog (non-modal) and return it. Used by the Edit menu
    /// and the `--settings` launch flag.
    QDialog* openSettingsDialog(const QString& page = QString());

    /// Show the AI Assistant dock (created on first use) and return its panel.
    AgentPanel* showAgentPanel();
    /// Append table entries (the assistant's results) to the address list.
    void addTableEntries(const std::vector<ce::CheatEntry>& entries);

    /// Dev/screenshot hook: trigger the first menu action whose text contains
    /// `name` (reusing its normal open code) and return the window it spawned, so
    /// `--panel <name>` can open any panel for a screenshot. Null if none matched.
    QWidget* openPanelByName(const QString& name);
    /// Attach to a running process by pid (no dialog). `name` is display-only.
    /// Used by the process picker and by `--pid <N>` on the command line.
    void attachToPid(pid_t pid, const QString& name);
    void autoAttach(pid_t pid, const QString& name, quint64 watch);   // "Wait for process" hit
    // Ends a pending "Wait for process": hits it already queued are dropped.
    void stopProcessWatch();
    quint64 processWatch_ = 0;   // the current watch; a hit from an older one is stale
    void resetGuestScanSetup();   // undo a GDB guest's scan range and type
    bool guestScanSetup_ = false;
    bool attachToGdb(std::unique_ptr<ce::GdbProcessHandle> process,const QString& endpoint);
    /// Open `pid` on a ceserver at host:port (the Connect to ceserver dialog's
    /// work). On failure, `error` receives the message for the user.
    bool attachToCeserver(const QString& host, uint16_t port, pid_t pid, QString* error = nullptr);
    struct CeserverConnection {
        std::unique_ptr<ce::os::CEServerClient> client;
        std::unique_ptr<ce::os::RemoteProcessHandle> handle;
        QString version, error;
    };
    static CeserverConnection connectCeserver(const QString& host, uint16_t port, pid_t pid);
    bool adoptCeserver(CeserverConnection connection, const QString& host, uint16_t port, pid_t pid, QString* error);

    /// Test hook: drive "find what writes" from the command line (`--find-writes`)
    /// so the exact GUI code path can be exercised headlessly against a repro
    /// (suppresses the Wine confirmation dialog, which would block offscreen).
    void startFindWritesForTest(uintptr_t addr) {
        codeFinderNoPrompt_ = true;
        startCodeFinderForAddress(addr, /*writesOnly=*/true);
        codeFinderNoPrompt_ = false;
    }

private slots:
    void onOpenProcess();
    void onConnectCeserver();
    void onConnectGdb();
    void onDisconnectProcess();
    void onFirstScan();
    void onNextScan();
    void onUndoScan();
    void onResultDoubleClicked(const QModelIndex& index);
    int addResultToTable(const QModelIndex& index);
    void addResultsToTable(const QModelIndexList& rows);
    void selectTableIds(const std::vector<int>& ids);
    void removeSelectedResults();
    void onMemoryView();
    void onDeleteAddresses();
    void deleteSelectedEntries(bool confirm);
    void onCopyAddresses();
    void onPasteAddresses();
    void onSaveTable();     // to the table's current file, or ask like Save As
    void onSaveTableAs();
    void onLoadTable();
    void onSaveScanResults();   // export the current found-address list to txt/csv
    void onCreateTrainer();
    void onFreezeTimer();
    /// Settings accepted a restart after an interface-language change: close the
    /// window (save prompt, release target users), then start the new instance.
    void restartAfterLanguageChange();

protected:
    // Keeps the empty-results hint sized to the results viewport.
    bool eventFilter(QObject* obj, QEvent* ev) override;
    // Persist window size/position (and the main splitter) across runs.
    void closeEvent(QCloseEvent* ev) override;

private:
    void setupUi();
    bool releaseTargetUsers(bool force = false);
    bool releaseTargetUsersOnce(bool force);
    bool scanInProgress_ = false;   // a scan worker is using process_
    QAction* pauseAction_ = nullptr;   // Process > Pause the process
    QPointer<ce::gui::ChangeAddressDialog> openAddressDialog_;   // reads process_ while open
    QHash<int, QPointer<ScriptEditor>> scriptEditors_;   // record id -> its open script editor
    UpdateChecker* updateChecker_ = nullptr;
    QPointer<QPushButton> updateNotice_;                 // status bar "update available" button
    void checkForUpdates();
    void showUpdateDialog(const ReleaseInfo& release);
    void trackTargetWindow(QWidget* window) { targetWindows_.push_back(window); }
    std::vector<QPointer<ScriptEditor>> unboundEditors_;   // opened before any target
    std::vector<QPointer<QWidget>> targetWindows_;
    /// Move the cheat-table entry at `row` up (-1) or down (+1) and keep it selected.
    void moveSelectedEntry(int row, int delta);
    void setupMenus();
    // setupMenus's parts (see MenuBarMenus in mainwindow_menus.cpp).
    struct MenuBarMenus;
    void buildTableMenus(const MenuBarMenus& menus);
    void buildProcessMenu(const MenuBarMenus& menus);
    void buildMemoryToolMenus(const MenuBarMenus& menus);
    void buildAnalysisToolMenus(const MenuBarMenus& menus);
    void buildSnapshotMenu(const MenuBarMenus& menus);
    void buildHelpMenu();
    bool loadAddressEntries(const QJsonArray& entries);
    // Build the address list + table comment/annotations/Lua from a parsed table
    // (shared by the CE XML .CT and protected .CETRAINER load paths).
    bool loadCheatTableModel(const ce::CheatTable& table,const QJsonArray* originalJson=nullptr);
    void updateScanButtons();
    void applyScanDataFormat(ce::ScanConfig& config) const;
    void startCodeFinder(int row, bool writesOnly);
    // watchSize 1/2/4/8 sizes the hardware watchpoint (e.g. a Byte record watches 1
    // byte, a Qword 8). 0 (or an invalid value) falls back to the configured default.
    void startCodeFinderForAddress(uintptr_t addr, bool writesOnly, int watchSize = 0);
    void showInstructionAccesses(uintptr_t instructionAddr);   // CE "what addresses this instr accesses"
    /// Run every .lua in the user's autorun/ config dir at startup (CE autorun/), in
    /// the shared, sandboxed Lua engine. Returns how many ran; the dir is opt-in.
    int runAutorunScripts();
    // Stop active code finders so their ptrace attachment is released (a target
    // can have only one tracer; code injection needs to attach).
    void stopCodeFindersForInjection();
    /// Stop every tool that holds the target traced (find what accesses/writes,
    /// Changed Addresses, Code Filter): a process takes one tracer at a time.
    void releaseTraceHolders();
    /// Construct a Debugger appropriate for the currently attached process —
    /// LinuxDebugger for local pids, RemoteDebugger for ceserver-backed.
    std::unique_ptr<ce::Debugger> createDebuggerForCurrentProcess();
    /// Show the shared Debugger window, creating it on first use and just raising
    /// it thereafter (a second one could not ptrace-attach anyway).
    void showDebugger();
    /// Register an open Structure Dissector so it is frozen on target exit/re-attach
    /// (drops stale closed entries first).
    void trackStructDissector(StructureDissector* sd);
    void openMonoDissector();   // Mono/.Net class browser (Tools and the .Net menu)
    void reapplyGroupCollapse();  // hide rows under collapsed group headers (CE tree)
    void rebuildDebuggerComments();  // push resolved address->comment map to the debugger
    /// Resolve a scan-range field: hex, symbol, or module+offset expression.
    std::optional<uintptr_t> parseAddressExpr(const QString& text);
    void rebuildValueHotkeys();
    // setupUi's parts, in order (see UiParts in mainwindow.cpp).
    struct UiParts;
    void buildProcessBar(UiParts& parts);
    void buildResultsPane(UiParts& parts);
    void buildScanControls(UiParts& parts);
    void buildScanOptions(UiParts& parts);
    void buildAddressList();
    void arrangeScanPanel(UiParts& parts);
    void showResultsMenu(const QPoint& pos);      // right-click in the scan results
    void showAddressListMenu(const QPoint& pos);  // right-click in the cheat table
    // The cheat-table menu's parts for the selected records: edit and arrange;
    // value, freeze, display and type (returns the Display submenu, which the
    // tools part adds to); and the tools (browse, find what accesses, ...).
    void addRecordEditActions(QMenu& menu, const QList<QPersistentModelIndex>& selected);
    QMenu* addRecordValueActions(QMenu& menu, const QList<QPersistentModelIndex>& selected);
    void addRecordToolActions(QMenu& menu, const QList<QPersistentModelIndex>& selected, QMenu* encodingMenu);
    // Row inserts and removals come in bursts (adding many results, deleting a
    // selection): rebuild the hotkeys and the collapsed rows once afterwards.
    void scheduleAddressListRefresh();
    bool addressListRefreshQueued_ = false;
    // Run a scan on a worker thread while driving progressBar_ from
    // scanner_.progress(), keeping the UI responsive. Rethrows the scan's
    // exception on the caller thread; returns the result on success.
    std::unique_ptr<ce::ScanResult> runScanWithProgress(
        const std::function<ce::ScanResult()>& scanFn);
    // Run a snapshot capture, diff or restore on a worker thread the same way,
    // with a busy progress bar. Rethrows the task's exception on the caller.
    void runSnapshotTask(const std::function<void()>& task);
    ce::CheatTable buildCheatTable() const;
    // Install the persistent disassembler-comment store (module-relative, saved
    // with the table) into a freshly-created memory browser.
    void wireBrowserAnnotations(MemoryBrowser* browser);
    // Open the auto-assembler editor loaded with an existing script entry's
    // script; saving updates that same entry in place (found by stable id).
    void editScriptEntry(int row);
    void browseEntryInMemoryView(int row);
    void changeEntryAddress(int row);
    void addAddressManually();
    void showOverlayDialog();
    void updateOverlayStatus();
    // Table "Comments" window (CE CommentsUnit): a free-text memo saved with the
    // cheat table (persisted in CheatTable.comment via build/loadTable).
    void showComments();
    void showTableLuaScript();   // Table > Show Cheat Table Lua Script (Ctrl+Alt+L)
    // Open a shipped doc (e.g. docs/SCRIPTING.md) in a rendered viewer, falling
    // back to the GitHub copy at `url` if the file is not found locally.
    void openHelpDoc(const QString& relPath, const QString& title, const QString& url);
    QString tableComment_;
    QString tableLuaScript_;     // table-level Lua (runs on load, saved with the table)
    std::vector<QPointer<QWidget>> tableTextWindows_;   // Comments / Lua Script editors
    QPointer<QDialog> settingsDialog_;   // one at a time (see openSettingsDialog)
    QPointer<QWidget> luaConsole_;       // one at a time: the engine has one output callback
    QByteArray savedTableFingerprint_;   // content of the last loaded/saved table
    QByteArray tableFingerprint() const;
    void markTableSaved();
    bool maybeSaveTable();
    ce::CheatTable tableMetadata_; // Imported author/version/structures/forms survive re-save.
    // Populate a Memory Viewer's View/Tools/Debug menus with the tools that need
    // MainWindow's context (CE keeps these in the Memory Viewer, not the main menu).
    void populateBrowserMenus(MemoryBrowser* b);
    /// Add the analysis-tool actions (Auto Assemble, Pointer scan, Dissect, Mono
    /// dissector, Find statics, Lua Engine, ELF inspector) to `menu`. Shared by the
    /// main window's Tools menu and the Memory Viewer's, so they're findable in both.
    void addAnalysisToolsMenu(QMenu* menu);
    // Advanced Options — the CE "Code list" (created once, kept so entries persist).
    void showAdvancedOptions();
    ce::gui::AdvancedOptionsWindow* advancedOptions_ = nullptr;

    // Process — local (LinuxProcessHandle) or remote (RemoteProcessHandle).
    std::unique_ptr<ce::os::CEServerClient> ceserverClient_;  // Outlives the remote handle.
    std::unique_ptr<ce::ProcessHandle> process_;
    // Captured baseline for diff/restore; shared so a worker reading it keeps it alive.
    std::shared_ptr<ce::Snapshot> snapshot_;
    std::vector<QPair<qulonglong, qulonglong>> allocations_;  // (address,size) blocks we allocated.
    std::unique_ptr<ce::os::ProcessWatcher> processWatcher_;
    pid_t currentPid_ = 0;
    int moduleCacheTick_ = 0;   // throttles the address-list module cache refresh
    bool pauseWhileScanning_ = false;   // SIGSTOP the target during each scan

    // Scanner + AutoAssembler + Lua + Debug
    // Rebuilt when Settings changes the worker thread count (scan/threads).
    std::unique_ptr<MemoryScanner> scanner_;
    QString currentTablePath_;   // file the open table was loaded from or saved to
    QString currentProcessName_; // the attached process's display name
    AgentPanel* agentPanel_ = nullptr;
    QDockWidget* agentDock_ = nullptr;
    void updateWindowTitle();
    void syncAgentTarget();   // the AI Assistant follows the open process
    int scannerThreads_ = 0;
    AutoAssembler autoAsm_;
    LuaEngine luaEngine_;
    ce::SymbolResolver luaResolver_;   // symbols for Lua name/expression resolution
    BreakpointManager bpManager_;
    std::vector<std::unique_ptr<CodeFinder>> codeFinders_;
    std::vector<QPointer<ChangedAddressesWindow>> accessMonitors_;
    std::vector<QPointer<CodeFilterWindow>> codeFilters_;
    std::vector<std::unique_ptr<ce::Debugger>> codeFinderDebuggers_;
    bool codeFinderNoPrompt_ = false;   // test hook: skip the Wine confirm dialog
    std::unique_ptr<ScanResult> lastResult_;
    std::unique_ptr<ScanResult> undoResult_;
    ce::ValueType lastResultType_ = ce::ValueType::Int32;
    ce::ValueType undoResultType_ = ce::ValueType::Int32;
    size_t lastResultValueSize_ = 0;
    size_t undoResultValueSize_ = 0;

    QMenu* recentMenu_ = nullptr;   // File > Load Recent, rebuilt from QSettings
    // A single shared Debugger window: it attaches via ptrace on construction, and
    // only one tracer per target is allowed, so opening a second would just fail
    // to attach. QPointer auto-nulls when the user closes it (WA_DeleteOnClose).
    QPointer<DebuggerWindow> debuggerWindow_;
    // Open Memory Viewers, so we can freeze them when the target exits (their raw
    // process pointer would otherwise dangle). QPointer entries auto-null on close.
    std::vector<QPointer<MemoryBrowser>> memoryViewers_;
    // Open Structure Dissectors: same story (they poll proc_ on a refresh timer).
    std::vector<QPointer<StructureDissector>> structDissectors_;

    // Top panel — process & scan
    QLabel* processLabel_;
    QLabel* processDetail_ = nullptr;   // dim line beside the name: PID and kind of target
    QLineEdit* scanValueEdit_;
    QLineEdit* scanValue2Edit_;   // upper bound for "Value between..."
    QLabel* betweenAndLabel_;
    QComboBox* scanTypeCombo_;
    QComboBox* valueTypeCombo_ = nullptr;
    QComboBox* floatRoundingCombo_;
    QPushButton* firstScanBtn_;
    QPushButton* nextScanBtn_;
    QPushButton* undoScanBtn_;
    QLabel* foundLabel_;
    QProgressBar* progressBar_;
    QLabel* resultsEmptyHint_ = nullptr;   // centered hint over an empty result list
    QLabel* tableEmptyHint_ = nullptr;     // centered hint over an empty cheat table

    // Scan options
    QLineEdit* fromAddressEdit_;
    QLineEdit* toAddressEdit_;
    QCheckBox* writableCheck_;
    QCheckBox* executableCheck_;
    QCheckBox* fastScanCheck_;
    QCheckBox* percentCheck_;
    QCheckBox* hexCheck_ = nullptr;   // parse integer scan values as hex
    QCheckBox* caseSensitiveCheck_ = nullptr;  // string scans: case sensitivity
    // CE "Memory Scan Options" region-type filters (MEM_PRIVATE/IMAGE/MAPPED).
    QCheckBox* memPrivateCheck_ = nullptr;
    QCheckBox* memImageCheck_ = nullptr;
    QCheckBox* memMappedCheck_ = nullptr;
    QLineEdit* alignEdit_;
    QLineEdit* percentValueEdit_;
    QLineEdit* percentValue2Edit_;
    QLineEdit* floatToleranceEdit_;
    QComboBox* stringEncodingCombo_;
    QComboBox* scanByteOrderCombo_ = nullptr;
    QComboBox* scanPointerWidthCombo_ = nullptr;

    // Results
    QTableView* resultsView_;
    ScanResultsModel* resultsModel_;

    // Bottom panel — address list
    QTableView* addressListView_;
    AddressListModel* addressListModel_;
    std::vector<QShortcut*> valueHotkeyShortcuts_;
    GlobalHotkeyManager* globalHotkeys_ = nullptr;     // system-wide (X11) hotkeys
    struct HotkeyAction { std::function<void()> run; bool repeats = false; };
    QHash<int, HotkeyAction> hotkeyActions_;  // hotkey id -> action
    OverlayWindow* overlayWindow_ = nullptr;
    QTimer* valueRefreshTimer_ = nullptr;   // address-list/results live refresh
    // Persistent disassembler comments (module-relative address expressions),
    // synced to/from open memory browsers and saved with the cheat table.
    std::vector<ce::DisassemblerComment> disasmAnnotations_;
};

// ── Models ──

class ScanResultsModel : public QAbstractTableModel {
    Q_OBJECT
public:
    explicit ScanResultsModel(QObject* parent = nullptr);
    void setResult(ScanResult* result, ce::ValueType vt, size_t valueSize = 0,
                   const std::string& stringEncoding = "UTF-8");
    const std::string& stringEncoding() const { return stringEncoding_; }
    void clear();

    int rowCount(const QModelIndex& = {}) const override;
    int columnCount(const QModelIndex& = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation, int role) const override;

    uintptr_t addressAt(int row) const;
    size_t resultCount() const { return result_ ? result_->count() : 0; }
    QString displayValueAt(size_t row, int column) const;
    bool canFetchMore(const QModelIndex& parent = {}) const override;
    void fetchMore(const QModelIndex& parent = {}) override;

    // Live-value support: re-read the current value of the visible rows from the
    // target so the Value column tracks the process in real time (CE does the
    // same — only the on-screen rows are refreshed, since results can be huge).
    void setProcess(ce::ProcessHandle* proc) { proc_ = proc; }
    void refreshRange(int firstRow, int lastRow);
    void setDisplayHex(bool h) {
        displayHex_ = h;
        if (rowCount() > 0) emit dataChanged(index(0, 1), index(rowCount() - 1, 1), {Qt::DisplayRole});
    }

    /// Re-read the Foundlist Customizer's colours, font and notation.
    void reloadPreferences();
private:
    size_t valueSizeBytes() const;

    bool displayHex_ = false;
    ScanResult* result_ = nullptr;
    ce::ValueType valueType_ = ce::ValueType::Int32;
    size_t valueSize_ = 0;
    int shownRows_ = 0;
    std::string stringEncoding_ = "UTF-8";   // decode String results from this code page
    ce::ProcessHandle* proc_ = nullptr;
    FoundListOptions options_ = FoundListOptions::load();
    std::vector<ce::ModuleInfo> modules_;                      // cached for static-address (green) coloring
    std::unordered_map<int, std::vector<uint8_t>> liveValues_; // row -> current bytes (empty = unreadable)
    std::unordered_map<int, bool> changed_;                    // row -> value changed on last refresh
};

struct AddressEntry {
    int id = 0;               // Stable identifier for Lua references (survives row reorder)
    bool active = false;
    QString description;
    uintptr_t address = 0;
    ce::ValueType type = ce::ValueType::Int32;
    size_t byteCount = 0;     // element length for ByteArray/String/Unicode (0=unknown)
    QString currentValue;
    QString frozenValue;      // Value to continuously write when active
    ce::FreezeMode freezeMode = ce::FreezeMode::Normal;
    QString autoAsmScript;    // Auto-assembler script to run on enable/disable
    ce::DisableInfo autoAsmDisableInfo;
    uint64_t autoAsmOrder = 0;
    QString color;            // Hex color for display
    QString dropdownList;     // "value:label" choices, one per line
    QString hotkeyKeys;       // Portable key sequence string
    QString increaseHotkeyKeys;
    QString decreaseHotkeyKeys;
    QString setValueHotkeyKeys;   // hotkey that sets the value to setValueHotkeyValue
    QString setValueHotkeyValue;  // target value written by the set-value hotkey
    QString hotkeyStep = "1";
    int indent = 0;           // Nesting level (0 = root, 1 = child, etc.)
    bool isGroup = false;     // Group header (no address, just a label)
    bool collapsed = false;   // Group header whose children are hidden (CE tree collapse)
    bool activateChildren = true;    // CE moActivateChildrenAsWell: toggling on cascades
    bool deactivateChildren = true;  // CE moDeactivateChildrenAsWell: toggling off cascades
    QString optionsXml;       // raw CE <Options .../> element, preserved verbatim on save
    QString luaScript;        // the record's own <LuaScript>, kept for the save
    // Cheat table fields the list does not use (CustomType, Async, unknown
    // elements, extra hotkeys, ...), under their table JSON names, kept for the save.
    QJsonObject tableFields;
    bool showAsHex = false;   // Display/edit the value in hexadecimal
    bool showAsSigned = true; // CE ShowAsSigned: integer values display signed vs unsigned
    QString addressExpr;      // If set, re-evaluated each refresh (pointer records)
    ce::ValueCodec codec;     // Obfuscation codec: value is stored encode(logical) in
                              // memory; display decodes, edit/freeze encode (default none)
    bool bigEndian = false;   // Value bytes are big-endian (emulated PS3/Wii/GameCube);
                              // display byte-swaps to host order, edit swaps back
    ce::ByteOrder dataByteOrder = ce::ByteOrder::Unknown;
    uint8_t pointerWidth = 0;
};

class AddressListModel : public QAbstractTableModel, public ce::IAddressList {
    Q_OBJECT
public:
    /// Editor hints for the Type and Value cells: ChoicesRole is the list an editor
    /// offers (QStringList, empty for a free-text cell), ChoiceValuesRole what each
    /// choice writes through setData (QStringList, same order), and FreeTextRole
    /// whether the user may also type something not in the list.
    static constexpr int ChoicesRole = Qt::UserRole + 101;
    static constexpr int ChoiceValuesRole = Qt::UserRole + 102;
    static constexpr int FreeTextRole = Qt::UserRole + 103;
    explicit AddressListModel(QObject* parent = nullptr);
    // Current row of the entry with stable id `id`, or -1 if gone. Public so callers
    // (e.g. value hotkeys) can hold an id across reorders and resolve the row live.
    int rowOfId(int id) const;
    // Returns the new entry's stable id (so the caller can set flags on it).
    int addEntry(uintptr_t addr, ce::ValueType type, const QString& desc = "No description",
                 const QString& addressExpr = {}, size_t byteCount = 0);
    // Add a cheat-table entry whose checkbox runs an auto-assembler script's
    // [ENABLE]/[DISABLE] (an "(Auto Assembler script)" row, like CE).
    void addScriptEntry(const QString& desc, const QString& script);
    void addGroup(const QString& desc = "New group");
    // Replace the auto-assembler script (and optionally description) of an
    // existing script entry, found by its stable id so it survives row reorder.
    bool updateScriptEntryById(int id, const QString& desc, const QString& script);
    bool isScriptEntry(int row) const;
    // Edit individual fields of an entry (address/description) with proper
    // dataChanged notification, for inline editing and the copy/edit menu.
    void setEntryAddress(int row, uintptr_t addr, const QString& expr = {});
    void setEntryDescription(int row, const QString& desc);
    bool removeEntry(int row);
    bool removeEntries(const QList<int>& rows);
    /// Swap the entry at `row` with its neighbour `delta` rows away (-1 up, +1
    /// down). Returns the entry's new row, or `row` if it couldn't move.
    int moveEntry(int row, int delta);
    void indentRows(QList<int> rows);
    void shiftIndentRows(QList<int> rows, int delta);
    void outdentRows(QList<int> rows);
    /// CE "add the selected records to a new group": wrap `rows` under a new group
    /// header inserted at the earliest selected row (via ce::groupSelection).
    void groupSelectedRows(const QList<int>& rows, const QString& desc = "New group");
    void setFreezeMode(int row, ce::FreezeMode mode);
    // Obfuscation codec for an entry: value is stored as encode(logical) in memory.
    void setEntryCodec(int row, ce::ValueCodec codec);
    std::string entryCodecSpec(int row) const;   // "none" or e.g. "xor:0x1234"
    void setEntryBigEndian(int row, bool bigEndian);   // emulated big-endian value bytes
    bool entryBigEndian(int row) const;
    void setEntryDataFormat(int row, ce::ByteOrder order, uint8_t pointerWidth = 0);
    void setAllActive(bool active);
    void setShowAsHex(int row, bool hex);
    void setEntryType(int row, ce::ValueType t);
    void setHotkeyKeys(int row, const QString& keys);
    /// Every hotkey of a record (its four slots and the kept extra ones), and
    /// replacing them all (the Set/Change hotkeys window).
    std::vector<ce::CheatHotkey> hotkeysOf(int row) const;
    void setHotkeys(int row, const std::vector<ce::CheatHotkey>& hotkeys);
    void setValueHotkeys(int row, const QString& increaseKeys, const QString& decreaseKeys,
                         const QString& step, const QString& setKeys, const QString& setValue);
    bool adjustEntryValue(int row, double delta);
    const std::vector<AddressEntry>& entries() const { return entries_; }
    void toggleActive(int row);   // flip active state like the check box (hotkey target)
    bool toggleGroupCollapse(int row);  // flip a group header's collapsed flag; true if it was a group
    void setEntryValueTo(int row, const QString& value);  // set-value hotkey target
    bool setProcess(ce::ProcessHandle* proc);
    // Run before retiring the borrowed process/assembler. Failure keeps rows and
    // remaining undo available for retry against their original address space.
    bool deactivateAll();
    /// Shared symbol resolver used to resolve record address expressions, so a
    /// user-defined label set in the Memory Viewer works as a record address too
    /// (CE's userdefined symbols are global). Null keeps the previous behaviour.
    void setSymbolResolver(ce::SymbolResolver* r) { symbolResolver_ = r; }
    /// Refresh the cached module list used to display addresses as module+offset.
    /// Cheap enough to call from the periodic value refresh so it tracks modules
    /// that load after attach.
    void refreshModuleCache();
    void setAutoAssembler(ce::AutoAssembler* autoAsm) { autoAsm_ = autoAsm; }
    // Called just before a script entry's [ENABLE]/[DISABLE] runs, so the owner
    // can release any debugger traces that would block the injection's attach.
    void setBeforeAaExecute(std::function<void()> fn) { beforeAaExecute_ = std::move(fn); }
    void setActivationErrorCallback(std::function<void(const QString&, const QString&)> cb) {
        activationErrorCb_ = std::move(cb);
    }
    // Resolves an address expression (hex, symbol, module+offset, [pointer]+off)
    // typed into the Address column, so inline edits accept the same syntax as
    // "Add Address Manually". Set by MainWindow, which owns the symbol resolver.
    void setAddressResolver(std::function<std::optional<uintptr_t>(const QString&)> fn) {
        addressResolver_ = std::move(fn);
    }
    void updateValues(ce::ProcessHandle* proc);
    void freezeWrite(ce::ProcessHandle* proc);
    QJsonArray toJson() const;
    // Parse before replacement and deactivate previous owners before reset.
    // Paste can retain matching existing records' undo and freeze anchors.
    bool fromJson(const QJsonArray& arr, bool preserveExisting = false);

    int rowCount(const QModelIndex& = {}) const override;
    int columnCount(const QModelIndex& = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation, int role) const override;
    Qt::ItemFlags flags(const QModelIndex& index) const override;
    bool setData(const QModelIndex& index, const QVariant& value, int role) override;

    // Drag-and-drop reordering (CE lets you drag entries to reorder; a group header
    // carries its children). All handled in dropMimeData so Qt's default row removal
    // never fires (it would corrupt the list).
    Qt::DropActions supportedDropActions() const override { return Qt::MoveAction; }
    Qt::DropActions supportedDragActions() const override { return Qt::MoveAction; }
    QStringList mimeTypes() const override;
    QMimeData* mimeData(const QModelIndexList& indexes) const override;
    bool dropMimeData(const QMimeData* data, Qt::DropAction action, int row, int column,
                      const QModelIndex& parent) override;
    /// Reorder: move the block starting at `srcRow` (a group carries its descendants)
    /// so it lands before `destRow`. When `newRootIndent >= 0`, the block is re-indented
    /// to that depth (its subtree shifts by the same delta) so dropping onto a group
    /// nests the entry into it (CE). -1 keeps the current indents (a flat move).
    void moveEntryBlock(int srcRow, int destRow, int newRootIndent = -1);

    // ── ce::IAddressList ──
    int count() const override;
    std::optional<ce::AddressEntrySnapshot> at(int index) const override;
    std::optional<ce::AddressEntrySnapshot> byId(int id) const override;
    int findIdByDescription(const std::string& desc) const override;
    std::vector<int> ids() const override;
    std::uint64_t replaceGeneration() const override { return replaceGeneration_; }
    int createEntry(uintptr_t addr, ce::ValueType type, const std::string& description) override;
    int createGroup(const std::string& description) override;
    bool deleteById(int id) override;
    bool disableAllWithoutExecute() override;
    bool setDescription(int id, const std::string& desc) override;
    bool setAddress(int id, uintptr_t addr) override;
    bool setAddressExpression(int id, const std::string& expr) override;
    bool setType(int id, ce::ValueType t) override;
    bool setValue(int id, const std::string& valStr) override;
    bool setActive(int id, bool active) override;
    bool setColor(int id, const std::string& color) override;
    bool setDropdownList(int id, const QString& list);
    QString dropdownList(int row) const;
    bool setScript(int id, const std::string& script) override;
    bool setFreezeMode(int id, int mode) override;
    bool setHexView(int id, bool hex) override;
    bool setByteCount(int id, std::size_t count) override;
    bool setSigned(int id, bool isSigned) override;
    bool setDataFormat(int id, ce::ByteOrder order, uint8_t pointerWidth) override {
        const int row = rowOfId(id);
        if (row < 0) return false;
        setEntryDataFormat(row, order, pointerWidth);
        return true;
    }
    bool setIndent(int id, int indent) override;
    std::string liveValue(int id) override;
    void setActivationCallback(ce::IAddressList::ActivationCallback cb) override {
        activationCb_ = std::move(cb);
    }

signals:
    // Emitted when a value the user just typed (not frozen) snaps back shortly after,
    // i.e. the game or an integrity check overwrote it. MainWindow surfaces this as a
    // hint to use "Find what writes".
    void valueReverted(uintptr_t addr, const QString& wrote, const QString& now);
    void entryDropped(int id);   // a drag and drop moved this record (its block follows it)

private:
    bool setEntryActive(int row, bool active);
    void reportActivationError(const QString& title, const QString& message);
    // After a manual (non-frozen) value edit, re-read shortly after and emit
    // valueReverted() if the value did not stick (a protected/reverted value).
    void scheduleEditVerify(uintptr_t addr, ce::ValueType type, const QString& wroteStr,
                            const ce::ValueCodec& codec = {}, bool bigEndian = false,
                            bool isSigned = true, ce::ByteOrder order = ce::ByteOrder::Unknown,
                            uint8_t pointerWidth = 0);
    // Re-resolve a pointer/expression record's target from its address expression so a
    // read/write acts on the current target, not the cached (up to ~500ms stale) address.
    // A pass over many records shares one parser, so the module list is read once.
    bool reresolveAddress(AddressEntry& e, const ce::ExpressionParser* parser = nullptr);   // false: the pointer path does not resolve
    // Ends a value freeze before the record's value format changes; false if it
    // cannot. `row` follows the record.
    bool endFreezeForFormatChange(int& row);
    int allocId();
    std::vector<int> cleanupOrder() const;

    std::vector<AddressEntry> entries_;
    std::vector<ce::ModuleInfo> moduleCache_;   // for module+offset address display
    ce::ProcessHandle* proc_ = nullptr;
    ce::SymbolResolver* symbolResolver_ = nullptr;   // shared user/module symbols (may be null)
    ce::AutoAssembler* autoAsm_ = nullptr;
    std::function<void()> beforeAaExecute_;
    std::function<void(const QString&, const QString&)> activationErrorCb_;
    std::function<std::optional<uintptr_t>(const QString&)> addressResolver_;
    ce::IAddressList::ActivationCallback activationCb_;
    int nextId_ = 1;
    bool idWrapped_ = false;
    bool scriptBusy_ = false;
    bool mutationBusy_ = false;
    uint64_t targetRevision_ = 0;
    uint64_t replaceGeneration_ = 0;   // see IAddressList::replaceGeneration
};

/// Cell editors for the cheat table: a list of types for the Type column, the
/// record's choices for a Value with a drop-down list, and a line edit elsewhere.
/// A list commits as soon as a choice is picked. An edit to Type or Value goes to
/// every selected record that can take it, like Cheat Engine's change dialogs, and
/// the periodic value refresh never overwrites what the user is typing.
class AddressListDelegate : public QStyledItemDelegate {
public:
    explicit AddressListDelegate(QAbstractItemView* view);
    QWidget* createEditor(QWidget* parent, const QStyleOptionViewItem& option,
                          const QModelIndex& index) const override;
    void setEditorData(QWidget* editor, const QModelIndex& index) const override;
    void setModelData(QWidget* editor, QAbstractItemModel* model,
                      const QModelIndex& index) const override;
private:
    QAbstractItemView* view_;
};

/// Localized one-line description of a target ("x86-64 native process",
/// "Wine/Proton x86-64 game", ...), for the process header, the status bar and
/// the system info dialog. ce::TargetProfile::summary() is Qt-free and English.
QString targetSummaryText(const ce::TargetProfile& profile);

} // namespace ce::gui
