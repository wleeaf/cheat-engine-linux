#include "gui/monodissector.hpp"
#include "gui/theme.hpp"
#include "analysis/il2cpp_binary.hpp"
#include "core/module_files.hpp"

#include <QApplication>
#include <QCoreApplication>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QToolBar>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <unordered_map>

namespace ce::gui {

// Convert a resolved IL2CPP layout into the MonoDissection shape so the same tree
// UI renders it. Const fields (no storage) are dropped; instance/static keep their
// offsets. Each field's managed type name (resolved offline from the binary's
// Il2CppType table) drives both the displayed type and its scan value-type.
static ce::MonoDissection il2cppToMonoDissection(const ce::Il2CppBinaryLayout& layout,
                                                uintptr_t moduleBase) {
    ce::MonoDissection d;
    d.ready = layout.ok;
    d.error = layout.error;
    std::unordered_map<std::string, size_t> imageIndex;
    for (const auto& c : layout.classes) {
        size_t idx;
        auto it = imageIndex.find(c.image);
        if (it == imageIndex.end()) {
            idx = d.images.size();
            imageIndex[c.image] = idx;
            ce::MonoImageInfo mi;
            mi.name = c.image.empty()
                ? QCoreApplication::translate("MonoDissectorWindow", "<unknown>").toStdString()
                : c.image;
            d.images.push_back(std::move(mi));
        } else {
            idx = it->second;
        }
        ce::MonoClassInfo cls;
        cls.namespaceName = c.namespaceName;
        cls.name = c.name;
        cls.parentName = c.parentName;   // base class, for "Foo : Bar" display
        for (const auto& f : c.fields) {
            if (f.isConst) continue;
            ce::MonoField mf;
            mf.name = f.name;
            mf.offset = static_cast<uint32_t>(f.offset);
            mf.isStatic = f.isStatic;
            mf.typeName = f.typeName;   // "UnityEngine.Vector3", "System.Single", …
            cls.fields.push_back(std::move(mf));
        }
        for (const auto& m : c.methods) {
            ce::MonoMethod mm;
            mm.name = m.name;
            mm.address = moduleBase + m.rva;   // live code address
            cls.methods.push_back(std::move(mm));
        }
        d.images[idx].classes.push_back(std::move(cls));
    }
    return d;
}

ce::ValueType monoTypeToValueType(const QString& t) {
    // Common BCL primitives -> our scan/display types; default to Int32.
    if (t == "System.Byte" || t == "System.SByte" || t == "System.Boolean") return ce::ValueType::Byte;
    if (t == "System.Int16" || t == "System.UInt16" || t == "System.Char")  return ce::ValueType::Int16;
    if (t == "System.Int32" || t == "System.UInt32")                        return ce::ValueType::Int32;
    if (t == "System.Int64" || t == "System.UInt64")                        return ce::ValueType::Int64;
    if (t == "System.Single")  return ce::ValueType::Float;
    if (t == "System.Double")  return ce::ValueType::Double;
    // A string field holds a reference to a System.String object, not the
    // characters; reading it as text would show the pointer's bytes.
    if (t == "System.String")  return ce::ValueType::Pointer;
    if (t == "System.IntPtr" || t == "System.UIntPtr") return ce::ValueType::Pointer;
    // Unity's vector-like value types are stored inline; their first member is
    // a float (x, or r for Color).
    if (t == "UnityEngine.Vector2" || t == "UnityEngine.Vector3" || t == "UnityEngine.Vector4" ||
        t == "UnityEngine.Quaternion" || t == "UnityEngine.Color" || t == "UnityEngine.Rect")
        return ce::ValueType::Float;
    if (t == "UnityEngine.Vector2Int" || t == "UnityEngine.Vector3Int") return ce::ValueType::Int32;
    // Reference-type fields hold a pointer to the object.
    return ce::ValueType::Pointer;
}

// A tree item role marking a field, carrying its offset + type for the add action.
static constexpr int kOffsetRole = Qt::UserRole + 1;
static constexpr int kTypeRole   = Qt::UserRole + 2;
static constexpr int kLabelRole  = Qt::UserRole + 3;
static constexpr int kKindRole   = Qt::UserRole + 4;   // "img" / "cls" / "fld" / "instances" / "inst"
static constexpr int kStaticRole = Qt::UserRole + 5;   // the field lives in the class's static data
static constexpr int kNamespaceRole = Qt::UserRole + 6;   // a class item's namespace and name, for the agent
static constexpr int kClassRole     = Qt::UserRole + 7;
static constexpr int kAddressRole   = Qt::UserRole + 8;   // an object found by Find instances
static constexpr int kChosenRole    = Qt::UserRole + 9;   // a class item's chosen object, the default field base

// The class item an item belongs to (itself, a field, or a found object).
static QTreeWidgetItem* classItemOf(QTreeWidgetItem* item) {
    for (; item; item = item->parent())
        if (item->data(0, kKindRole).toString() == "cls") return item;
    return nullptr;
}

MonoDissectorWindow::MonoDissectorWindow(ce::ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Mono Dissector"));
    resize(720, 640);

    auto* bar = new QToolBar;
    bar->setMovable(false);
    auto* dissectAct = bar->addAction(tr("Dissect (inject agent)"));
    dissectAct->setToolTip(tr("Inject the Mono agent and read the target's class/field layout"));
    connect(dissectAct, &QAction::triggered, this, &MonoDissectorWindow::runDissect);
    bar->addSeparator();
    bar->addWidget(new QLabel(QStringLiteral(" ") + tr("Filter:") + QStringLiteral(" ")));
    filter_ = new QLineEdit;
    filter_->setPlaceholderText(tr("class or field name…"));
    filter_->setClearButtonEnabled(true);
    connect(filter_, &QLineEdit::textChanged, this, &MonoDissectorWindow::applyFilter);
    bar->addWidget(filter_);
    addToolBar(bar);

    auto* central = new QWidget;
    auto* v = new QVBoxLayout(central);
    tree_ = new QTreeWidget;
    tree_->setColumnCount(3);
    tree_->setHeaderLabels({tr("Name"), tr("Offset"), tr("Type")});
    tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree_->setAlternatingRowColors(true);
    setEmptyHint(tree_, tr("Click Dissect to load the target's Mono assemblies, classes and fields."));
    // Double-click a field row -> request it be added to the address list, at
    // the class's chosen object when one was picked from Find instances.
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* it, int) {
        if (!it) return;
        const QString kind = it->data(0, kKindRole).toString();
        if (kind == "inst") {
            emit instanceActivated(it->data(0, kAddressRole).toULongLong());
            return;
        }
        if (kind != "fld") return;
        const bool isStatic = it->data(0, kStaticRole).toBool();
        QString base;
        if (auto* cls = classItemOf(it); cls && !isStatic && cls->data(0, kChosenRole).isValid())
            base = QStringLiteral("0x%1").arg(cls->data(0, kChosenRole).toULongLong(), 0, 16);
        emit addFieldRequested(it->data(0, kOffsetRole).toUInt(),
                               it->data(0, kTypeRole).toInt(),
                               it->data(0, kLabelRole).toString(),
                               isStatic, base);
    });
    // Selecting a found object makes it its class's field base.
    connect(tree_, &QTreeWidget::currentItemChanged, this, [](QTreeWidgetItem* it, QTreeWidgetItem*) {
        if (!it || it->data(0, kKindRole).toString() != "inst") return;
        if (auto* cls = classItemOf(it)) cls->setData(0, kChosenRole, it->data(0, kAddressRole));
    });
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(tree_, &QTreeWidget::customContextMenuRequested, this, &MonoDissectorWindow::showContextMenu);
    v->addWidget(tree_);
    status_ = new QLabel(tr("Not dissected yet."));
    v->addWidget(status_);
    setCentralWidget(central);
}

void MonoDissectorWindow::setDissection(const ce::MonoDissection& d) {
    dissection_ = d;
    tree_->clear();
    size_t fieldCount = 0;
    for (const auto& img : d.images) {
        auto* imgItem = new QTreeWidgetItem(tree_, {QString::fromStdString(img.name)});
        imgItem->setData(0, kKindRole, "img");
        imgItem->setFirstColumnSpanned(true);
        for (const auto& c : img.classes) {
            QString clsLabel = QString::fromStdString(c.fullName());
            if (!c.parentName.empty())
                clsLabel += " : " + QString::fromStdString(c.parentName);
            auto* clsItem = new QTreeWidgetItem(imgItem, {clsLabel});
            clsItem->setData(0, kKindRole, "cls");
            clsItem->setData(0, kNamespaceRole, QString::fromStdString(c.namespaceName));
            clsItem->setData(0, kClassRole, QString::fromStdString(c.name));
            for (const auto& f : c.fields) {
                QString name = QString::fromStdString(f.name);
                if (f.isStatic) name += QStringLiteral(" ") + tr("(static)");
                auto* fldItem = new QTreeWidgetItem(clsItem, {
                    name,
                    QString("0x%1").arg(f.offset, 0, 16),
                    QString::fromStdString(f.typeName),
                });
                fldItem->setData(0, kKindRole, "fld");
                fldItem->setData(0, kOffsetRole, static_cast<uint>(f.offset));
                fldItem->setData(0, kStaticRole, f.isStatic);
                fldItem->setData(0, kTypeRole, static_cast<int>(
                    monoTypeToValueType(QString::fromStdString(f.typeName))));
                fldItem->setData(0, kLabelRole,
                    QString::fromStdString(c.name + "." + f.name));
                ++fieldCount;
            }
            // Methods (IL2CPP): display name + resolved code address. Not addable
            // to the address list (code, not a value), so no field roles.
            for (const auto& m : c.methods) {
                auto* mItem = new QTreeWidgetItem(clsItem, {
                    QString::fromStdString(m.name) + "()",
                    m.address ? QString("0x%1").arg(m.address, 0, 16) : QString(),
                    tr("method"),
                });
                mItem->setData(0, kKindRole, "method");
            }
        }
    }
    status_->setText(tr("%1 %2 · %3 classes · %4 fields%5")
        .arg(d.images.size()).arg(d.images.size() == 1 ? tr("assembly") : tr("assemblies"))
        .arg(d.classCount()).arg(fieldCount)
        .arg(d.ready ? QString() : QStringLiteral("  ") + tr("(incomplete%1)")
            .arg(d.error.empty() ? QString() : QStringLiteral(": ") + QString::fromStdString(d.error))));
    applyFilter(filter_->text());
}

void MonoDissectorWindow::runDissect() {
    liveMono_ = false;
    if (!proc_) { status_->setText(tr("No target process.")); return; }
    // Both paths read this machine's files: the IL2CPP metadata and
    // GameAssembly, or the Mono agent loaded into the target.
    if (!ce::moduleFilesAreLocal(*proc_)) {
        status_->setText(QString::fromUtf8(ce::kRemoteModuleFilesError));
        return;
    }
    // Only Mono is queryable in-process; report IL2CPP / non-managed distinctly.
    switch (ce::detectManagedKind(*proc_)) {
        case ce::ManagedKind::Il2Cpp: {
            // IL2CPP has no live runtime to query; resolve the class layout
            // statically from global-metadata.dat + the GameAssembly binary.
            status_->setText(tr("IL2CPP target: locating metadata + GameAssembly…"));
            QApplication::setOverrideCursor(Qt::WaitCursor);
            // Paint the status only: processing events here would let a second
            // click, or the target's exit freeing proc_, run inside this call.
            status_->repaint();
            auto layout = ce::resolveIl2CppForProcess(*proc_);
            QApplication::restoreOverrideCursor();
            if (!layout.ok) {
                status_->setText(tr("IL2CPP: %1").arg(QString::fromStdString(layout.error)));
                return;
            }
            // GameAssembly runtime base, so method RVAs become live addresses.
            uintptr_t modBase = 0;
            {
                std::vector<std::string> paths;
                for (const auto& m : proc_->modules()) if (!m.path.empty()) paths.push_back(m.path);
                for (const auto& r : proc_->queryRegions()) if (!r.path.empty()) paths.push_back(r.path);
                std::string ga = ce::findGameAssemblyPath(paths);
                for (const auto& m : proc_->modules()) if (m.path == ga) { modBase = m.base; break; }
            }
            setDissection(il2cppToMonoDissection(layout, modBase));
            return;
        }
        case ce::ManagedKind::None:
            status_->setText(tr("No Mono runtime detected in this process."));
            return;
        case ce::ManagedKind::Mono:
            break;
    }
    std::string agent = ce::findMonoAgentPath();
    if (agent.empty()) {
        status_->setText(tr("libcecore_mono_agent.so not found next to the binary."));
        return;
    }
    status_->setText(tr("Injecting agent and reading Mono layout…"));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    status_->repaint();   // no processEvents: see the IL2CPP case
    // A loaded resolver is needed so injection can find dlopen in the target.
    ce::SymbolResolver resolver;
    resolver.loadProcess(*proc_);
    auto d = ce::dissectMono(*proc_, resolver, agent);
    QApplication::restoreOverrideCursor();
    if (!d) { status_->setText(tr("Agent injection failed (see CE_LOG=general:debug).")); return; }
    setDissection(*d);
    liveMono_ = d->ready;
}

void MonoDissectorWindow::showContextMenu(const QPoint& position) {
    QTreeWidgetItem* cls = classItemOf(tree_->itemAt(position));
    if (!cls) return;
    QMenu menu(this);
    QAction* find = menu.addAction(tr("Find instances"));
    // IL2CPP layouts come from the game's files; without a Mono runtime in the
    // process there is no vtable to look for.
    find->setEnabled(liveMono_ && proc_);
    if (!liveMono_) find->setToolTip(tr("Needs a Mono target dissected with the agent"));
    menu.setToolTipsVisible(true);
    if (menu.exec(tree_->viewport()->mapToGlobal(position)) == find) findInstances(cls);
}

void MonoDissectorWindow::findInstances(QTreeWidgetItem* cls) {
    if (!cls || !proc_ || !liveMono_) return;
    const QString ns = cls->data(0, kNamespaceRole).toString(), name = cls->data(0, kClassRole).toString();
    const QString full = ns.isEmpty() ? name : ns + "." + name;
    std::string agent = ce::findMonoAgentPath();
    if (agent.empty()) { status_->setText(tr("libcecore_mono_agent.so not found next to the binary.")); return; }
    status_->setText(tr("Finding objects of %1…").arg(full));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    status_->repaint();   // no processEvents: see runDissect
    ce::SymbolResolver resolver;
    resolver.loadProcess(*proc_);
    const uintptr_t vtable = ce::findMonoClassVTable(*proc_, resolver, agent, ns.toStdString(), name.toStdString());
    constexpr size_t kLimit = 10000;
    std::vector<uintptr_t> instances = vtable ? ce::findMonoInstances(*proc_, vtable, kLimit) : std::vector<uintptr_t>{};
    QApplication::restoreOverrideCursor();
    for (int i = cls->childCount() - 1; i >= 0; --i)
        if (cls->child(i)->data(0, kKindRole).toString() == "instances") delete cls->takeChild(i);
    cls->setData(0, kChosenRole, QVariant());
    if (!vtable) {
        // The agent creates a vtable on request, so none means the class cannot
        // have objects of its own or the lookup failed.
        status_->setText(tr("No vtable for %1: an interface, abstract or static class or a generic definition has no "
                            "objects of its own, or the runtime refused the lookup.").arg(full));
        return;
    }
    auto* group = new QTreeWidgetItem({tr("Instances (%1%2)").arg(instances.size())
        .arg(instances.size() >= kLimit ? QStringLiteral("+") : QString()),
        QString(), QStringLiteral("0x%1").arg(vtable, 0, 16)});
    group->setData(0, kKindRole, "instances");
    group->setToolTip(2, tr("The class's vtable: the first word of each of its objects"));
    cls->insertChild(0, group);
    for (uintptr_t address : instances) {
        auto* row = new QTreeWidgetItem(group, {QStringLiteral("0x%1").arg(address, 0, 16)});
        row->setData(0, kKindRole, "inst");
        row->setData(0, kAddressRole, QVariant::fromValue<qulonglong>(address));
    }
    cls->setExpanded(true);
    group->setExpanded(true);
    status_->setText(instances.empty()
        ? tr("No objects of %1 found.").arg(full)
        : tr("%1 objects of %2. Select one to use it as the base of the fields you add; double-click to browse it.")
              .arg(instances.size()).arg(full));
}

void MonoDissectorWindow::applyFilter(const QString& text) {
    const QString needle = text.trimmed();
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
        QTreeWidgetItem* img = tree_->topLevelItem(i);
        bool imgVisible = false;
        for (int j = 0; j < img->childCount(); ++j) {
            QTreeWidgetItem* cls = img->child(j);
            // A class matches if its own name matches or any field name matches.
            bool clsMatch = needle.isEmpty() ||
                cls->text(0).contains(needle, Qt::CaseInsensitive);
            bool anyField = clsMatch;
            bool fieldHit = false;
            for (int k = 0; k < cls->childCount(); ++k) {
                bool fMatch = needle.isEmpty() ||
                    cls->child(k)->text(0).contains(needle, Qt::CaseInsensitive);
                cls->child(k)->setHidden(!clsMatch && !fMatch);
                anyField = anyField || fMatch;
                fieldHit = fieldHit || (!needle.isEmpty() && fMatch);
            }
            cls->setHidden(!anyField);
            // Open the classes whose fields matched, or the match stays hidden
            // in a collapsed node.
            if (fieldHit) cls->setExpanded(true);
            imgVisible = imgVisible || anyField;
        }
        img->setHidden(!imgVisible);
        if (!needle.isEmpty() && imgVisible) img->setExpanded(true);
    }
}

} // namespace ce::gui
