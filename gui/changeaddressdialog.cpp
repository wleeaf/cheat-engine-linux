#include "gui/changeaddressdialog.hpp"
#include "core/ct_file.hpp"
#include "core/value_transform.hpp"
#include "core/expression.hpp"
#include "platform/process_api.hpp"

#include <QFormLayout>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QComboBox>
#include <QCheckBox>
#include <QPushButton>
#include <QDialogButtonBox>
#include <QCoreApplication>
#include <QSignalBlocker>
#include <QIntValidator>

#include <algorithm>

namespace ce::gui {

// CE cbvarType order (formAddressChangeUnit).
static const struct { const char* label; ce::ValueType type; } kTypes[] = {
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "Byte"), ce::ValueType::Byte},
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "2 Bytes"), ce::ValueType::Int16},
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "4 Bytes"), ce::ValueType::Int32},
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "8 Bytes"), ce::ValueType::Int64},
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "Float"), ce::ValueType::Float},
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "Double"), ce::ValueType::Double},
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "String"), ce::ValueType::String},
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "Array of byte"), ce::ValueType::ByteArray},
    {QT_TRANSLATE_NOOP("ce::gui::ChangeAddressDialog", "Pointer"), ce::ValueType::Pointer},
};

ChangeAddressDialog::ChangeAddressDialog(const QString& address, ce::ValueType type,
                                         bool showHex, int length, QWidget* parent,
                                         bool showSigned, ce::ProcessHandle* proc)
    : QDialog(parent), proc_(proc) {
    setWindowTitle(tr("Change address"));

    auto* v = new QVBoxLayout(this);
    auto* form = new QFormLayout;
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    form->setRowWrapPolicy(QFormLayout::WrapLongRows);

    // One label width for the form and the pointer rows below it, so "Base:" and
    // "Offset:" line up under "Address:" and "Type:".
    labelWidth_ = 0;
    for (const char* text : {"Address:", "Type:", "Length:", "Base:", "Offset:"})
        labelWidth_ = std::max(labelWidth_, fontMetrics().horizontalAdvance(text) + 8);
    auto label = [this](const QString& text) {
        auto* l = new QLabel(text);
        l->setFixedWidth(labelWidth_);
        return l;
    };
    addrEdit_ = new QLineEdit(address);          // CE editAddress
    addrEdit_->setMinimumWidth(240);
    form->addRow(label(tr("Address:")), addrEdit_);

    typeCombo_ = new QComboBox;                   // CE cbvarType
    int sel = -1;
    for (int i = 0; i < (int)(sizeof(kTypes) / sizeof(kTypes[0])); ++i) {
        typeCombo_->addItem(tr(kTypes[i].label));
        if (kTypes[i].type == type) sel = i;
    }
    // CE has no separate "Unicode String" type: a Unicode string is the String type
    // with the Unicode box ticked, so map an incoming UnicodeString onto String+box.
    bool startUnicode = (type == ce::ValueType::UnicodeString);
    if (startUnicode)
        for (int i = 0; i < (int)(sizeof(kTypes) / sizeof(kTypes[0])); ++i)
            if (kTypes[i].type == ce::ValueType::String) { sel = i; break; }
    if (sel < 0) {   // a Binary or Custom record keeps its type unless another is picked
        ownType_ = type;
        sel = typeCombo_->count();
        typeCombo_->addItem(ce::valueTypeName(type));
    }
    typeCombo_->setCurrentIndex(sel);
    form->addRow(label(tr("Type:")), typeCombo_);

    lengthEdit_ = new QLineEdit(QString::number(length > 0 ? length : 1));  // CE edtSize
    lengthLabel_ = label(tr("Length:"));
    lengthLabel_->setBuddy(lengthEdit_);
    form->addRow(lengthLabel_, lengthEdit_);
    v->addLayout(form);

    auto* flags = new QHBoxLayout;
    pointerCheck_ = new QCheckBox(tr("Pointer"));      // CE cbPointer
    hexCheck_     = new QCheckBox(tr("Hexadecimal"));  // CE cbHex
    hexCheck_->setChecked(showHex);
    signedCheck_  = new QCheckBox(tr("Signed"));       // CE cbSigned
    signedCheck_->setChecked(showSigned);
    unicodeCheck_ = new QCheckBox(tr("Unicode"));      // CE cbunicode
    unicodeCheck_->setChecked(startUnicode);
    flags->addWidget(pointerCheck_);
    flags->addWidget(hexCheck_);
    flags->addWidget(signedCheck_);
    flags->addWidget(unicodeCheck_);
    flags->addStretch();
    v->addLayout(flags);

    // The Length field and the Unicode box only apply to certain types (CE shows
    // edtSize for String/Array and cbunicode only for String); keep them in sync.
    connect(typeCombo_, &QComboBox::currentIndexChanged, this,
            [this](int) { syncFlagState(); updatePreview(); });
    // The previewed value formats per the hex/signed flags, so refresh it when they change.
    connect(hexCheck_, &QCheckBox::toggled, this, [this](bool) { updatePreview(); });
    connect(signedCheck_, &QCheckBox::toggled, this, [this](bool) { updatePreview(); });
    syncFlagState();

    // Pointer editor (CE cbPointer): a base address plus an offset chain. Hidden until
    // "Pointer" is ticked; the address field then shows the composed [[base]+..] chain.
    pointerBox_ = new QWidget;
    auto* pv = new QVBoxLayout(pointerBox_);
    pv->setContentsMargins(0, 0, 0, 0);
    auto* baseRow = new QHBoxLayout;
    baseRow->addWidget(label(tr("Base:")));
    pointerBaseEdit_ = new QLineEdit;
    baseRow->addWidget(pointerBaseEdit_);
    pv->addLayout(baseRow);
    offsetsLayout_ = new QVBoxLayout;
    pv->addLayout(offsetsLayout_);
    auto* addOffBtn = new QPushButton(tr("Add offset"));
    auto* addRow = new QHBoxLayout;
    addRow->addSpacing(labelWidth_ + addRow->spacing());
    addRow->addWidget(addOffBtn);
    addRow->addStretch();
    pv->addLayout(addRow);
    // Live resolution of the chain (CE shows the pointer resolving as you edit it).
    previewLabel_ = new QLabel;
    previewLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    previewLabel_->setProperty("secondary", true);
    previewLabel_->setContentsMargins(labelWidth_ + 6, 2, 0, 0);
    pv->addWidget(previewLabel_);
    v->addWidget(pointerBox_);
    pointerBox_->setVisible(false);

    connect(addOffBtn, &QPushButton::clicked, this, [this]() { addOffsetRow(0); });
    connect(pointerBaseEdit_, &QLineEdit::textChanged, this, [this](const QString&) { recomposeAddress(); });
    connect(pointerCheck_, &QCheckBox::toggled, this, [this](bool on) { setPointerMode(on); });

    // If the incoming address is already a pointer chain, open in pointer mode with the
    // base and offsets populated (round-trips buildPointerExpression); otherwise seed the
    // base field so ticking "Pointer" starts from the current address.
    if (auto pp = ce::parsePointerExpression(address.toStdString())) {
        pointerBaseEdit_->setText(QString::fromStdString(pp->base));
        for (int64_t off : pp->offsets) addOffsetRow(off);
        setPointerMode(true);
    } else {
        pointerBaseEdit_->setText(address);
    }

    lengthEdit_->setValidator(new QIntValidator(1, 65536, lengthEdit_));
    errorLabel_ = new QLabel;
    errorLabel_->setObjectName("errorLabel");
    errorLabel_->setWordWrap(true);
    errorLabel_->setVisible(false);
    v->addWidget(errorLabel_);
    connect(addrEdit_, &QLineEdit::textEdited, errorLabel_, &QLabel::hide);
    connect(pointerBaseEdit_, &QLineEdit::textEdited, errorLabel_, &QLabel::hide);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, this, &ChangeAddressDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    v->addStretch();
    v->addWidget(buttons);
    // Start in the field the user came to change, ready to be typed over.
    QLineEdit* first = pointerCheck_->isChecked() ? pointerBaseEdit_ : addrEdit_;
    first->setFocus();
    first->selectAll();
}

bool ChangeAddressDialog::offsetsValid() const {
    for (auto* e : offsetEdits_) {
        QString q = e->text().trimmed();
        if (q.startsWith('-') || q.startsWith('+')) q = q.mid(1);
        if (q.startsWith("0x") || q.startsWith("0X")) q = q.mid(2);
        bool ok = false;
        q.toULongLong(&ok, 16);
        if (!ok) return false;
    }
    return true;
}

void ChangeAddressDialog::accept() {
    auto fail = [this](const QString& why, QLineEdit* field) {
        errorLabel_->setText(why);
        errorLabel_->setVisible(true);
        if (field) { field->setFocus(); field->selectAll(); }
    };
    const QString text = address();
    if (text.isEmpty() || (pointerCheck_->isChecked() && pointerBaseEdit_->text().trimmed().isEmpty())) {
        fail(tr("Enter an address."), pointerCheck_->isChecked() ? pointerBaseEdit_ : addrEdit_);
        return;
    }
    if (pointerCheck_->isChecked() && !offsetsValid()) {
        for (auto* e : offsetEdits_) {
            QString q = e->text().trimmed();
            if (q.startsWith('-') || q.startsWith('+')) q = q.mid(1);
            if (q.startsWith("0x") || q.startsWith("0X")) q = q.mid(2);
            bool ok = false; q.toULongLong(&ok, 16);
            if (!ok) { fail(tr("\"%1\" is not a hexadecimal offset.").arg(e->text().trimmed()), e); return; }
        }
    }
    if (lengthEdit_->isVisible() && !lengthEdit_->hasAcceptableInput()) {
        fail(tr("The length must be between 1 and 65536."), lengthEdit_);
        return;
    }
    // A pointer's chain may not resolve yet (a null link before the game loads
    // a level), so only its base has to.
    const QString resolvable = pointerCheck_->isChecked() ? pointerBaseEdit_->text().trimmed() : text;
    if (validator_ && !validator_(resolvable)) {
        fail(tr("\"%1\" does not resolve to an address.").arg(resolvable),
             pointerCheck_->isChecked() ? pointerBaseEdit_ : addrEdit_);
        return;
    }
    QDialog::accept();
}

QString ChangeAddressDialog::address() const {
    if (pointerCheck_->isChecked())
        return QString::fromStdString(
            ce::buildPointerExpression(pointerBaseEdit_->text().trimmed().toStdString(),
                                       collectOffsets()));
    return addrEdit_->text().trimmed();
}

std::vector<int64_t> ChangeAddressDialog::collectOffsets() const {
    std::vector<int64_t> offs;
    offs.reserve(offsetEdits_.size());
    for (auto* e : offsetEdits_) {
        QString q = e->text().trimmed();
        bool neg = false;
        if (q.startsWith('-')) { neg = true; q = q.mid(1); }
        else if (q.startsWith('+')) q = q.mid(1);
        if (q.startsWith("0x") || q.startsWith("0X")) q = q.mid(2);
        bool ok = false;
        qulonglong val = q.toULongLong(&ok, 16);
        offs.push_back(ok ? (neg ? -static_cast<int64_t>(val) : static_cast<int64_t>(val)) : 0);
    }
    return offs;
}

void ChangeAddressDialog::recomposeAddress() {
    if (!pointerCheck_->isChecked()) return;
    addrEdit_->setText(QString::fromStdString(
        ce::buildPointerExpression(pointerBaseEdit_->text().trimmed().toStdString(),
                                   collectOffsets())));
    updatePreview();
}

void ChangeAddressDialog::updatePreview() {
    if (!previewLabel_) return;
    if (!proc_ || !pointerCheck_->isChecked() ||
        pointerBaseEdit_->text().trimmed().isEmpty()) {
        previewLabel_->clear();
        return;
    }
    // Resolve the composed [[base]+..] chain live so the user sees whether it lands on
    // valid memory (CE resolves the pointer as you build it). A failed deref shows "??".
    std::string expr = ce::buildPointerExpression(
        pointerBaseEdit_->text().trimmed().toStdString(), collectOffsets());
    ce::ExpressionParser parser(proc_, nullptr);
    auto addr = parser.parse(expr);
    if (!addr || !*addr) {
        previewLabel_->setText(tr("→ ?? (does not resolve)"));
        return;
    }
    QString txt = QStringLiteral("→ 0x%1").arg(*addr, 0, 16);
    // Also show the value the pointer lands on for fixed-width numeric types, so you
    // can confirm the chain reaches the value you expect (CE shows this too).
    QString valStr = previewValueAt(*addr);
    if (!valStr.isEmpty()) txt += " = " + valStr;
    previewLabel_->setText(txt);
}

QString ChangeAddressDialog::previewValueAt(unsigned long long addr) {
    ce::ValueType vt = valueType();
    switch (vt) {
        case ce::ValueType::Byte: case ce::ValueType::Int16:
        case ce::ValueType::Int32: case ce::ValueType::Int64: {
            int w = ce::scalarWidth(vt);
            uint64_t raw = 0;
            auto r = proc_->read((uintptr_t)addr, &raw, (size_t)w);
            if (!r || *r < (size_t)w) return {};
            return QString::fromStdString(ce::formatIntegerScalar(raw, w, isSigned(), showHex()));
        }
        case ce::ValueType::Float: {
            float f = 0; auto r = proc_->read((uintptr_t)addr, &f, 4);
            if (!r || *r < 4) return {};
            return QString::fromStdString(ce::formatFloatScalar(f, false));
        }
        case ce::ValueType::Double: {
            double d = 0; auto r = proc_->read((uintptr_t)addr, &d, 8);
            if (!r || *r < 8) return {};
            return QString::fromStdString(ce::formatFloatScalar(d, true));
        }
        case ce::ValueType::Pointer: {
            // A 32-bit target (i386, WoW64) stores 4-byte pointers.
            const size_t w = proc_->pointerWidth((uintptr_t)addr) == 4 ? 4 : 8;
            uint64_t p = 0; auto r = proc_->read((uintptr_t)addr, &p, w);
            if (!r || *r < w) return {};
            return QStringLiteral("0x%1").arg(p, 0, 16);
        }
        default: return {};   // String / Array of byte / etc: address only
    }
}

QString ChangeAddressDialog::previewTextForTest() const {
    return previewLabel_ ? previewLabel_->text() : QString();
}

void ChangeAddressDialog::addOffsetRow(long long value) {
    auto* row = new QWidget;
    auto* h = new QHBoxLayout(row);
    h->setContentsMargins(0, 0, 0, 0);
    auto* label = new QLabel(tr("Offset:"));
    label->setFixedWidth(labelWidth_);
    h->addWidget(label);
    auto* edit = new QLineEdit;
    edit->setText(value < 0 ? "-" + QString::number(-value, 16) : QString::number(value, 16));
    h->addWidget(edit);
    auto* rm = new QPushButton("−");
    rm->setToolTip(tr("Remove this offset"));
    rm->setStyleSheet("QPushButton { padding: 0; }");
    rm->setFixedSize(30, edit->sizeHint().height());
    h->addWidget(rm);
    offsetsLayout_->addWidget(row);
    offsetEdits_.push_back(edit);

    connect(edit, &QLineEdit::textChanged, this, [this](const QString&) { recomposeAddress(); });
    connect(rm, &QPushButton::clicked, this, [this, row, edit]() {
        offsetEdits_.erase(std::remove(offsetEdits_.begin(), offsetEdits_.end(), edit),
                           offsetEdits_.end());
        offsetsLayout_->removeWidget(row);
        row->deleteLater();
        recomposeAddress();
    });
    recomposeAddress();
}

void ChangeAddressDialog::setPointerMode(bool on) {
    { QSignalBlocker b(pointerCheck_); pointerCheck_->setChecked(on); }
    pointerBox_->setVisible(on);
    addrEdit_->setReadOnly(on);   // in pointer mode the address is composed, not typed
    // Ticking Pointer after typing an address makes it the pointer's base,
    // instead of replacing it with an empty composition.
    if (on && pointerBaseEdit_->text().trimmed().isEmpty() && !addrEdit_->text().trimmed().isEmpty()) {
        QSignalBlocker b(pointerBaseEdit_);
        pointerBaseEdit_->setText(addrEdit_->text().trimmed());
    }
    if (on) recomposeAddress();
    updatePreview();              // clears the preview when leaving pointer mode
}
ce::ValueType ChangeAddressDialog::valueType() const {
    int i = typeCombo_->currentIndex();
    ce::ValueType t = (i >= 0 && i < (int)(sizeof(kTypes) / sizeof(kTypes[0])))
                          ? kTypes[i].type : ownType_;
    // Unicode is a modifier on the String type (CE cbunicode), not its own entry.
    if (t == ce::ValueType::String && unicodeCheck_->isChecked())
        return ce::ValueType::UnicodeString;
    return t;
}
bool ChangeAddressDialog::showHex() const { return hexCheck_->isChecked(); }
bool ChangeAddressDialog::isUnicode() const { return unicodeCheck_->isChecked(); }
bool ChangeAddressDialog::isPointer() const { return pointerCheck_->isChecked(); }
bool ChangeAddressDialog::isSigned() const { return signedCheck_->isChecked(); }
int ChangeAddressDialog::length() const {
    bool ok = false;
    const int n = lengthEdit_->text().trimmed().toInt(&ok, 10);
    return ok ? std::clamp(n, 0, 65536) : 0;   // callers cast to size_t; the table caps records at 64 KiB
}

void ChangeAddressDialog::syncFlagState() {
    int i = typeCombo_->currentIndex();
    ce::ValueType base = (i >= 0 && i < (int)(sizeof(kTypes) / sizeof(kTypes[0])))
                             ? kTypes[i].type : ownType_;
    bool isString = (base == ce::ValueType::String);
    lengthEdit_->setEnabled(isString || base == ce::ValueType::ByteArray);
    lengthEdit_->setVisible(isString || base == ce::ValueType::ByteArray);
    lengthLabel_->setVisible(isString || base == ce::ValueType::ByteArray);
    unicodeCheck_->setEnabled(isString);   // CE only offers Unicode for String
    unicodeCheck_->setVisible(isString);
    signedCheck_->setEnabled(ce::isIntegerScalar(base));  // signed only for integer types
}

void ChangeAddressDialog::setTypeIndexForTest(int i) { typeCombo_->setCurrentIndex(i); }
void ChangeAddressDialog::setUnicodeForTest(bool on) { unicodeCheck_->setChecked(on); }
void ChangeAddressDialog::setHexForTest(bool on) { hexCheck_->setChecked(on); }
void ChangeAddressDialog::setLengthForTest(int n) { lengthEdit_->setText(QString::number(n)); }
bool ChangeAddressDialog::unicodeCheckedForTest() const { return unicodeCheck_->isChecked(); }
bool ChangeAddressDialog::unicodeEnabledForTest() const { return unicodeCheck_->isEnabled(); }
bool ChangeAddressDialog::signedEnabledForTest() const { return signedCheck_->isEnabled(); }
void ChangeAddressDialog::setPointerModeForTest(bool on) { setPointerMode(on); }
void ChangeAddressDialog::setPointerBaseForTest(const QString& base) {
    pointerBaseEdit_->setText(base); recomposeAddress();
}
void ChangeAddressDialog::addOffsetForTest(long long value) { addOffsetRow(value); }
int ChangeAddressDialog::offsetRowCountForTest() const { return (int)offsetEdits_.size(); }

}  // namespace ce::gui
