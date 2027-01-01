/// Form designer — three-pane layout (palette, canvas, properties).

#include "gui/formdesigner.hpp"
#include "gui/theme.hpp"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QSplitter>
#include <QFormLayout>
#include <QPushButton>
#include <QFrame>
#include <QFileDialog>
#include <QMessageBox>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QPainter>
#include <QPaintEvent>
#include <QMouseEvent>
#include <QEvent>
#include <QShortcut>
#include <QKeySequence>
#include <QApplication>
#include <QCoreApplication>
#include <QClipboard>
#include <QCheckBox>
#include <QGroupBox>
#include <QScrollArea>
#include <QSignalBlocker>
#include <algorithm>

namespace ce::gui {

// A palette entry's widget type is stored, serialized and switched on in English
// (a saved layout must load in any language); only the label shown to the user is
// translated. The item list shows the same label.
static QString formTypeLabel(const QString& type) {
    if (type == QStringLiteral("Button"))   return QCoreApplication::translate("FormDesigner", "Button");
    if (type == QStringLiteral("Label"))    return QCoreApplication::translate("FormDesigner", "Label");
    if (type == QStringLiteral("Edit"))     return QCoreApplication::translate("FormDesigner", "Edit");
    if (type == QStringLiteral("CheckBox")) return QCoreApplication::translate("FormDesigner", "CheckBox");
    if (type == QStringLiteral("Memo"))     return QCoreApplication::translate("FormDesigner", "Memo");
    if (type == QStringLiteral("GroupBox")) return QCoreApplication::translate("FormDesigner", "GroupBox");
    if (type == QStringLiteral("Panel"))    return QCoreApplication::translate("FormDesigner", "Panel");
    return type;
}

FormDesigner::FormDesigner(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle(tr("Form Designer"));
    resize(1100, 720);

    auto* central = new QWidget;
    auto* root = new QHBoxLayout(central);

    // ── Palette pane (left) ──
    auto* paletteCol = new QVBoxLayout;
    paletteCol->addWidget(new QLabel(tr("<b>Palette</b>")));
    paletteList_ = new QListWidget;
    paletteList_->ensurePolished();   // rows are measured with the theme's padding
    // The type travels in the item data so the label can be translated.
    auto addPaletteItem = [&](const QString& label, const char* type) {
        auto* item = new QListWidgetItem(label, paletteList_);
        item->setData(Qt::UserRole, QString::fromLatin1(type));
    };
    addPaletteItem(tr("Button"),   "Button");
    addPaletteItem(tr("Label"),    "Label");
    addPaletteItem(tr("Edit"),     "Edit");
    addPaletteItem(tr("CheckBox"), "CheckBox");
    addPaletteItem(tr("Memo"),     "Memo");
    addPaletteItem(tr("GroupBox"), "GroupBox");
    addPaletteItem(tr("Panel"),    "Panel");
    paletteList_->setCurrentRow(0);
    paletteCol->addWidget(paletteList_);
    auto* addBtn = new QPushButton(tr("Add to form"));
    connect(addBtn, &QPushButton::clicked, this, &FormDesigner::onAddWidget);
    paletteCol->addWidget(addBtn);

    paletteCol->addWidget(new QLabel(tr("<b>Items</b>")));
    itemList_ = new QListWidget;
    paletteCol->addWidget(itemList_, 1);
    auto* delBtn = new QPushButton(tr("Delete"));
    connect(delBtn, &QPushButton::clicked, this, &FormDesigner::onDelete);
    paletteCol->addWidget(delBtn);
    connect(itemList_, &QListWidget::currentRowChanged, this, &FormDesigner::onItemSelected);

    auto* paletteWidget = new QWidget;
    paletteWidget->setLayout(paletteCol);
    paletteWidget->setFixedWidth(220);
    root->addWidget(paletteWidget);

    // ── Canvas + Lua preview (center, vertical split) ──
    auto* centerSplit = new QSplitter(Qt::Vertical);

    canvas_ = new QWidget;
    canvas_->setObjectName("formDesignerCanvas");
    auto updateCanvasTheme = [this]() {
        const ce::gui::EditorPalette pal = ce::gui::editorPalette();
        canvas_->setStyleSheet(QString("QWidget#formDesignerCanvas { background-color: %1; border: 1px dashed %2; }")
            .arg(pal.canvas.name(), pal.canvasBorder.name()));
    };
    updateCanvasTheme();
    onApplicationPaletteChange(this, [this, updateCanvasTheme]() {
        updateCanvasTheme();
        redrawCanvas();
    });
    canvas_->setFixedSize(formWidth_, formHeight_);
    auto* canvasWrap = new QWidget;
    auto* canvasLayout = new QVBoxLayout(canvasWrap);
    auto* canvasHint = new QLabel(tr("<b>Canvas</b>: click a widget on the canvas or in the Items list to select it"));
    canvasHint->setWordWrap(true);
    canvasLayout->addWidget(canvasHint);
    auto* canvasScroll = new QScrollArea;
    canvasScroll->setFrameShape(QFrame::NoFrame);
    canvasScroll->setWidget(canvas_);
    canvasScroll->setWidgetResizable(false);
    canvasScroll->setMinimumSize(200, 160);
    canvasLayout->addWidget(canvasScroll, 1);
    centerSplit->addWidget(canvasWrap);

    auto* luaWrap = new QWidget;
    auto* luaLayout = new QVBoxLayout(luaWrap);
    auto* luaHeader = new QHBoxLayout;
    luaHeader->addWidget(new QLabel(tr("<b>Generated Lua</b>")));
    auto* regenBtn = new QPushButton(tr("Refresh"));
    connect(regenBtn, &QPushButton::clicked, this, &FormDesigner::onGenerateLua);
    luaHeader->addStretch();
    luaHeader->addWidget(regenBtn);
    luaLayout->addLayout(luaHeader);
    luaPreview_ = new QPlainTextEdit;
    luaPreview_->setReadOnly(true);
    luaPreview_->setFont(monospaceFont(-1));
    luaLayout->addWidget(luaPreview_);
    centerSplit->addWidget(luaWrap);
    centerSplit->setStretchFactor(0, 3);
    centerSplit->setStretchFactor(1, 2);
    root->addWidget(centerSplit, 1);

    // ── Properties pane (right) ──
    auto* propsCol = new QVBoxLayout;
    propsCol->addWidget(new QLabel(tr("<b>Form</b>")));
    {
        auto* form = new QFormLayout;
        auto* fw = new QSpinBox; fw->setObjectName("formWidth"); fw->setRange(1, QWIDGETSIZE_MAX); fw->setValue(formWidth_);
        auto* fh = new QSpinBox; fh->setObjectName("formHeight"); fh->setRange(1, QWIDGETSIZE_MAX); fh->setValue(formHeight_);
        connect(fw, qOverload<int>(&QSpinBox::valueChanged), this, [this, fw](int v) {
            formWidth_ = v; canvas_->setFixedSize(formWidth_, formHeight_); redrawCanvas(); onGenerateLua();
        });
        connect(fh, qOverload<int>(&QSpinBox::valueChanged), this, [this, fh](int v) {
            formHeight_ = v; canvas_->setFixedSize(formWidth_, formHeight_); redrawCanvas(); onGenerateLua();
        });
        form->addRow(tr("Width:"), fw);
        form->addRow(tr("Height:"), fh);
        propsCol->addLayout(form);
    }

    propsCol->addWidget(new QLabel(tr("<b>Selected widget</b>")));
    auto* propForm = new QFormLayout;
    nameEdit_ = new QLineEdit;
    captionEdit_ = new QLineEdit;
    // The same range as the form itself: a field that clamps at 4000 moved an
    // item placed further out (by dragging or a loaded design) the next time
    // any property was committed.
    xSpin_ = new QSpinBox; xSpin_->setRange(0, QWIDGETSIZE_MAX);
    ySpin_ = new QSpinBox; ySpin_->setRange(0, QWIDGETSIZE_MAX);
    wSpin_ = new QSpinBox; wSpin_->setRange(1, QWIDGETSIZE_MAX); wSpin_->setValue(100);
    hSpin_ = new QSpinBox; hSpin_->setRange(1, QWIDGETSIZE_MAX); hSpin_->setValue(24);
    propForm->addRow(tr("Name:"),    nameEdit_);
    propForm->addRow(tr("Caption:"), captionEdit_);
    propForm->addRow(tr("X:"),       xSpin_);
    propForm->addRow(tr("Y:"),       ySpin_);
    propForm->addRow(tr("Width:"),   wSpin_);
    propForm->addRow(tr("Height:"),  hSpin_);
    propsCol->addLayout(propForm);

    for (auto* w : std::vector<QWidget*>{nameEdit_, captionEdit_, xSpin_, ySpin_, wSpin_, hSpin_}) {
        auto* le = qobject_cast<QLineEdit*>(w);
        auto* sb = qobject_cast<QSpinBox*>(w);
        if (le) connect(le, &QLineEdit::editingFinished, this, &FormDesigner::onPropertyChanged);
        if (sb) connect(sb, qOverload<int>(&QSpinBox::valueChanged), this,
            [this](int) { onPropertyChanged(); });
    }

    propsCol->addStretch();
    auto* saveBtn = new QPushButton(tr("Save layout (.json)…"));
    auto* loadBtn = new QPushButton(tr("Load layout (.json)…"));
    auto* exportBtn = new QPushButton(tr("Copy Lua to clipboard"));
    connect(saveBtn, &QPushButton::clicked, this, &FormDesigner::onSave);
    connect(loadBtn, &QPushButton::clicked, this, &FormDesigner::onLoad);
    connect(exportBtn, &QPushButton::clicked, this, [this]() {
        onGenerateLua();
        QApplication::clipboard()->setText(luaPreview_->toPlainText());
    });
    propsCol->addWidget(saveBtn);
    propsCol->addWidget(loadBtn);
    propsCol->addWidget(exportBtn);

    auto* propsWidget = new QWidget;
    propsWidget->setLayout(propsCol);
    propsWidget->setFixedWidth(280);
    root->addWidget(propsWidget);

    setCentralWidget(central);

    // Delete key removes the selected widget. WindowShortcut scope so the
    // shortcut fires regardless of which inner widget has focus.
    auto* delShortcut = new QShortcut(QKeySequence(Qt::Key_Delete), this);
    delShortcut->setContext(Qt::WindowShortcut);
    connect(delShortcut, &QShortcut::activated, this, &FormDesigner::onDelete);
    connect(qApp, &QApplication::focusChanged, delShortcut, [delShortcut](QWidget*, QWidget* focused) {
        bool editing = qobject_cast<QLineEdit*>(focused) || qobject_cast<QSpinBox*>(focused);
        if (auto* text = qobject_cast<QPlainTextEdit*>(focused)) editing = !text->isReadOnly();
        delShortcut->setEnabled(!editing);
    });

    redrawCanvas();
    onGenerateLua();
}

void FormDesigner::redrawCanvas() {
    // Drop existing child widgets — we rebuild from items_.
    for (auto* c : canvas_->findChildren<QWidget*>())
        c->deleteLater();

    for (size_t i = 0; i < items_.size(); ++i) {
        const auto& it = items_[i];
        QWidget* w = nullptr;
        // Concrete previews — using the lightest matching Qt widget so the
        // canvas LOOKS roughly like the runtime form.
        if (it.type == "Button") {
            auto* b = new QPushButton(it.caption.isEmpty() ? it.name : it.caption, canvas_);
            w = b;
        } else if (it.type == "Label") {
            w = new QLabel(it.caption, canvas_);
        } else if (it.type == "Edit") {
            auto* e = new QLineEdit(canvas_);
            e->setText(it.caption);
            w = e;
        } else if (it.type == "CheckBox") {
            auto* c = new QCheckBox(it.caption, canvas_);
            w = c;
        } else if (it.type == "Memo") {
            auto* m = new QPlainTextEdit(canvas_);
            m->setPlainText(it.caption);
            w = m;
        } else if (it.type == "GroupBox") {
            auto* g = new QGroupBox(it.caption, canvas_);
            w = g;
        } else if (it.type == "Panel") {
            auto* f = new QFrame(canvas_);
            f->setFrameShape(QFrame::Panel);
            f->setFrameShadow(QFrame::Raised);
            w = f;
        }
        if (!w) continue;
        w->setGeometry(it.x, it.y, it.w, it.h);
        if ((int)i == selected_) {
            w->setObjectName("formDesignerSelection");
            w->setStyleSheet(QString("#formDesignerSelection { border: 2px solid %1; }").arg(editorPalette().directive.name()));
        }
        // Stash the item index on the widget and install our event filter
        // so a click on it selects + a drag moves it.
        w->setProperty("ce_form_item_index", (int)i);
        w->setMouseTracking(true);
        w->installEventFilter(this);
        // Disable the widget's own input semantics so a click drives the
        // designer's drag logic rather than e.g. activating a button.
        w->setAttribute(Qt::WA_TransparentForMouseEvents, false);
        w->setEnabled(true);
        if (auto* btn = qobject_cast<QPushButton*>(w))      btn->setEnabled(false);
        else if (auto* ed = qobject_cast<QLineEdit*>(w))     ed->setReadOnly(true);
        else if (auto* cb = qobject_cast<QCheckBox*>(w))     cb->setEnabled(false);
        else if (auto* mm = qobject_cast<QPlainTextEdit*>(w)) mm->setReadOnly(true);
        w->show();
    }
}

bool FormDesigner::eventFilter(QObject* watched, QEvent* event) {
    auto* w = qobject_cast<QWidget*>(watched);
    if (!w || w->parent() != canvas_) return QMainWindow::eventFilter(watched, event);

    bool indexValid = false;
    int index = w->property("ce_form_item_index").toInt(&indexValid);
    if (!indexValid || index < 0 || index >= (int)items_.size())
        return QMainWindow::eventFilter(watched, event);

    // Bottom-right 10×10 px area is the resize handle.
    auto isResizeZone = [&](const QPoint& localPos) {
        constexpr int handle = 10;
        return localPos.x() >= w->width() - handle &&
               localPos.y() >= w->height() - handle;
    };

    if (event->type() == QEvent::MouseMove && dragMode_ == DragMode::None) {
        auto* me = static_cast<QMouseEvent*>(event);
        w->setCursor(isResizeZone(me->position().toPoint())
                     ? Qt::SizeFDiagCursor
                     : Qt::SizeAllCursor);
    }

    if (event->type() == QEvent::MouseButtonPress) {
        auto* me = static_cast<QMouseEvent*>(event);
        if (me->button() == Qt::LeftButton) {
            selected_ = index;
            itemList_->setCurrentRow(index);
            syncPropertiesFromSelection();
            dragMode_ = isResizeZone(me->position().toPoint())
                        ? DragMode::Resize
                        : DragMode::Move;
            dragStartMouse_ = me->globalPosition().toPoint();
            dragStartItemX_ = items_[index].x;
            dragStartItemY_ = items_[index].y;
            dragStartItemW_ = items_[index].w;
            dragStartItemH_ = items_[index].h;
            return true;
        }
    } else if (event->type() == QEvent::MouseMove) {
        if (dragMode_ != DragMode::None) {
            auto* me = static_cast<QMouseEvent*>(event);
            QPoint delta = me->globalPosition().toPoint() - dragStartMouse_;
            auto& it = items_[index];
            if (dragMode_ == DragMode::Move) {
                it.x = std::max(0, dragStartItemX_ + delta.x());
                it.y = std::max(0, dragStartItemY_ + delta.y());
                w->move(it.x, it.y);
                QSignalBlocker bx(xSpin_), by(ySpin_);
                xSpin_->setValue(it.x);
                ySpin_->setValue(it.y);
            } else {
                it.w = std::max(1, dragStartItemW_ + delta.x());
                it.h = std::max(1, dragStartItemH_ + delta.y());
                w->resize(it.w, it.h);
                QSignalBlocker bw(wSpin_), bh(hSpin_);
                wSpin_->setValue(it.w);
                hSpin_->setValue(it.h);
            }
            return true;
        }
    } else if (event->type() == QEvent::MouseButtonRelease) {
        if (dragMode_ != DragMode::None) {
            dragMode_ = DragMode::None;
            onGenerateLua();
            redrawCanvas();
            return true;
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void FormDesigner::onAddWidget() {
    auto* sel = paletteList_->currentItem();
    if (!sel) return;
    FormItem it;
    it.type = sel->data(Qt::UserRole).toString();
    // Unique even after deletes (button2 must not appear twice).
    for (size_t n = items_.size() + 1;; ++n) {
        it.name = QString("%1%2").arg(it.type.toLower()).arg(n);
        if (std::none_of(items_.begin(), items_.end(), [&](const FormItem& o) { return o.name == it.name; })) break;
    }
    it.caption = it.name;
    if (it.type == "Memo")    { it.w = 200; it.h = 100; }
    if (it.type == "GroupBox") { it.w = 200; it.h = 100; }
    if (it.type == "Panel")   { it.w = 200; it.h = 100; }
    items_.push_back(it);
    itemList_->addItem(QString("%1: %2").arg(formTypeLabel(it.type)).arg(it.name));
    itemList_->setCurrentRow(itemList_->count() - 1);
    redrawCanvas();
    onGenerateLua();
}

void FormDesigner::onDelete() {
    if (selected_ < 0 || selected_ >= (int)items_.size()) return;
    items_.erase(items_.begin() + selected_);
    delete itemList_->takeItem(selected_);
    // takeItem moved the list's current row (and fired onItemSelected); follow
    // it, or edits to the now-selected item would go nowhere.
    selected_ = itemList_->currentRow();
    syncPropertiesFromSelection();
    redrawCanvas();
    onGenerateLua();
}

void FormDesigner::onItemSelected() {
    selected_ = itemList_->currentRow();
    syncPropertiesFromSelection();
    redrawCanvas();
}

void FormDesigner::syncPropertiesFromSelection() {
    if (selected_ < 0 || selected_ >= (int)items_.size()) {
        nameEdit_->setText(""); captionEdit_->setText("");
        xSpin_->setValue(0); ySpin_->setValue(0);
        wSpin_->setValue(100); hSpin_->setValue(24);
        return;
    }
    const auto& it = items_[selected_];
    QSignalBlocker b1(nameEdit_), b2(captionEdit_), b3(xSpin_), b4(ySpin_), b5(wSpin_), b6(hSpin_);
    nameEdit_->setText(it.name);
    captionEdit_->setText(it.caption);
    xSpin_->setValue(it.x);
    ySpin_->setValue(it.y);
    wSpin_->setValue(it.w);
    hSpin_->setValue(it.h);
}

void FormDesigner::onPropertyChanged() {
    if (selected_ < 0 || selected_ >= (int)items_.size()) return;
    auto& it = items_[selected_];
    it.name    = nameEdit_->text();
    it.caption = captionEdit_->text();
    it.x = xSpin_->value(); it.y = ySpin_->value();
    it.w = wSpin_->value(); it.h = hSpin_->value();
    itemList_->item(selected_)->setText(QString("%1: %2").arg(formTypeLabel(it.type)).arg(it.name));
    redrawCanvas();
    onGenerateLua();
}

void FormDesigner::onSave() {
    auto path = QFileDialog::getSaveFileName(this, tr("Save form layout"), "form.json", tr("JSON (*.json)"));
    if (path.isEmpty()) return;
    QJsonObject root;
    root["formWidth"] = formWidth_;
    root["formHeight"] = formHeight_;
    QJsonArray arr;
    for (const auto& it : items_) {
        QJsonObject o;
        o["type"]    = it.type;
        o["name"]    = it.name;
        o["caption"] = it.caption;
        o["x"] = it.x; o["y"] = it.y;
        o["w"] = it.w; o["h"] = it.h;
        arr.append(o);
    }
    root["items"] = arr;
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        QMessageBox::warning(this, tr("Save failed"), f.errorString());
        return;
    }
    f.write(QJsonDocument(root).toJson());
}

void FormDesigner::onLoad() {
    auto path = QFileDialog::getOpenFileName(this, tr("Load form layout"), "", tr("JSON (*.json)"));
    if (path.isEmpty()) return;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, tr("Load failed"), f.errorString());
        return;
    }
    auto doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject()) {
        QMessageBox::warning(this, tr("Load failed"), tr("Not a valid form layout file."));
        return;
    }
    auto root = doc.object();
    formWidth_  = std::clamp(root.value("formWidth").toInt(400), 1, QWIDGETSIZE_MAX);
    formHeight_ = std::clamp(root.value("formHeight").toInt(300), 1, QWIDGETSIZE_MAX);
    for (const auto& field : {QString("formWidth"), QString("formHeight")}) {
        auto* spin = findChild<QSpinBox*>(field);
        QSignalBlocker blocked(spin);
        spin->setValue(field == "formWidth" ? formWidth_ : formHeight_);
    }
    canvas_->setFixedSize(formWidth_, formHeight_);
    items_.clear();
    itemList_->clear();
    selected_ = -1;
    for (const auto& v : root.value("items").toArray()) {
        auto o = v.toObject();
        FormItem it;
        it.type    = o.value("type").toString();
        it.name    = o.value("name").toString();
        it.caption = o.value("caption").toString();
        // The property fields' ranges, so selecting a loaded item never moves it.
        it.x = std::clamp(o.value("x").toInt(), 0, QWIDGETSIZE_MAX);
        it.y = std::clamp(o.value("y").toInt(), 0, QWIDGETSIZE_MAX);
        it.w = std::clamp(o.value("w").toInt(100), 1, QWIDGETSIZE_MAX);
        it.h = std::clamp(o.value("h").toInt(24), 1, QWIDGETSIZE_MAX);
        items_.push_back(it);
        itemList_->addItem(QString("%1: %2").arg(formTypeLabel(it.type)).arg(it.name));
    }
    redrawCanvas();
    onGenerateLua();
}

// A widget name becomes a Lua local: make it a valid identifier that is not a
// keyword and does not shadow the form ("my button" -> my_button, end -> end_).
static QString luaIdentifier(const QString& name) {
    QString id;
    for (QChar c : name) id += (c.isLetterOrNumber() && c.unicode() < 128) || c == '_' ? c : QChar('_');
    if (id.isEmpty() || id.front().isDigit()) id.prepend('_');
    static const QStringList reserved{"and", "break", "do", "else", "elseif", "end", "false", "for",
        "function", "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return", "then",
        "true", "until", "while", "form"};
    if (reserved.contains(id)) id += '_';
    return id;
}

static QString luaStringBody(QString text) {
    text.replace('\\', "\\\\");   // backslash first
    text.replace('"', "\\\"");
    text.replace('\n', "\\n");
    text.replace('\r', "\\r");
    return text;
}

void FormDesigner::onGenerateLua() {
    QString out;
    out += "-- Generated by cecore Form Designer\n";
    out += QString("local form = createForm(true)\n");
    out += QString("form.Caption = \"Form\"\n");
    out += QString("form.Width = %1\n").arg(formWidth_);
    out += QString("form.Height = %1\n").arg(formHeight_);
    for (const auto& it : items_) {
        QString creator;
        if      (it.type == "Button")   creator = "createButton";
        else if (it.type == "Label")    creator = "createLabel";
        else if (it.type == "Edit")     creator = "createEdit";
        else if (it.type == "CheckBox") creator = "createCheckBox";
        else if (it.type == "Memo")     creator = "createMemo";
        else if (it.type == "GroupBox") creator = "createGroupBox";
        else if (it.type == "Panel")    creator = "createPanel";
        else continue;
        const QString id = luaIdentifier(it.name);
        out += QString("local %1 = %2(form)\n").arg(id).arg(creator);
        out += QString("%1.Caption = \"%2\"\n").arg(id).arg(luaStringBody(it.caption));
        out += QString("%1.Left = %2\n").arg(id).arg(it.x);
        out += QString("%1.Top = %2\n").arg(id).arg(it.y);
        out += QString("%1.Width = %2\n").arg(id).arg(it.w);
        out += QString("%1.Height = %2\n").arg(id).arg(it.h);
    }
    out += "form:show()\n";
    luaPreview_->setPlainText(out);
}

} // namespace ce::gui
