#include "gui/wayland_global_shortcuts.hpp"

#include <QDBusArgument>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QVariant>
#include <QStringList>

// CePortalShortcut and its metatype declarations live in the header (shared with
// the mock-portal test); the marshalling operators are defined here.
QDBusArgument& operator<<(QDBusArgument& arg, const CePortalShortcut& s) {
    arg.beginStructure();
    arg << s.id << s.meta;
    arg.endStructure();
    return arg;
}
const QDBusArgument& operator>>(const QDBusArgument& arg, CePortalShortcut& s) {
    arg.beginStructure();
    arg >> s.id >> s.meta;
    arg.endStructure();
    return arg;
}

namespace ce::gui {

namespace {
constexpr const char* kPortalPath = "/org/freedesktop/portal/desktop";
constexpr const char* kShortcutsIface = "org.freedesktop.portal.GlobalShortcuts";
constexpr const char* kRequestIface = "org.freedesktop.portal.Request";
} // namespace

WaylandGlobalShortcuts::WaylandGlobalShortcuts(QDBusConnection connection,
                                               QString service, QObject* parent)
    : QObject(parent), bus_(std::move(connection)), service_(std::move(service)) {
    qDBusRegisterMetaType<CePortalShortcut>();
    qDBusRegisterMetaType<QList<CePortalShortcut>>();

    // Subscribe to the Activated signal up front so a shortcut firing after a
    // bind always reaches us, regardless of when the session was created.
    bus_.connect(service_, kPortalPath, kShortcutsIface, QStringLiteral("Activated"),
                 this, SLOT(onActivated(QDBusMessage)));
}

bool WaylandGlobalShortcuts::portalAvailable() const {
    auto* iface = bus_.interface();
    return iface && iface->isServiceRegistered(service_).value();
}

QString WaylandGlobalShortcuts::newToken(const QString& prefix) {
    return prefix + QString::number(++tokenCounter_);
}

QString WaylandGlobalShortcuts::requestPathFor(const QString& token) const {
    // The portal derives the Request object path from the caller's unique bus
    // name (":1.42" -> "1_42") and the handle_token. Predicting it lets us
    // subscribe to Response before issuing the call, avoiding a race.
    QString unique = bus_.baseService();
    if (unique.startsWith(':')) unique.remove(0, 1);
    unique.replace('.', '_');
    return QStringLiteral("/org/freedesktop/portal/desktop/request/") + unique +
           QStringLiteral("/") + token;
}

void WaylandGlobalShortcuts::createSession() {
    const QString token = newToken(QStringLiteral("ce_session"));
    const QString reqPath = requestPathFor(token);
    bus_.connect(service_, reqPath, kRequestIface, QStringLiteral("Response"),
                 this, SLOT(onCreateSessionResponse(uint, QVariantMap)));

    QDBusMessage msg = QDBusMessage::createMethodCall(
        service_, kPortalPath, kShortcutsIface, QStringLiteral("CreateSession"));
    QVariantMap options;
    options[QStringLiteral("handle_token")] = token;
    options[QStringLiteral("session_handle_token")] = token;
    msg << options;   // a{sv}
    callPortal(msg);
}

// A refused call (a desktop without GlobalShortcuts) never gets a Response
// signal: only the call's own reply says so.
void WaylandGlobalShortcuts::callPortal(const QDBusMessage& message) {
    auto* watcher = new QDBusPendingCallWatcher(bus_.asyncCall(message), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this](QDBusPendingCallWatcher* call) {
        call->deleteLater();
        if (call->isError()) emit sessionFailed(call->error().message());
    });
}

void WaylandGlobalShortcuts::onCreateSessionResponse(uint response,
                                                     const QVariantMap& results) {
    if (response != 0) {
        emit sessionFailed(QStringLiteral("CreateSession response %1").arg(response));
        return;
    }
    sessionHandle_ = results.value(QStringLiteral("session_handle")).toString();
    if (sessionHandle_.isEmpty()) {
        emit sessionFailed(QStringLiteral("no session_handle in response"));
        return;
    }
    emit sessionReady();
}

void WaylandGlobalShortcuts::bindShortcut(const QString& id, const QString& description,
                                          const QString& preferredTrigger) {
    CePortalShortcut shortcut;
    shortcut.id = id;
    shortcut.meta[QStringLiteral("description")] = description;
    shortcut.meta[QStringLiteral("preferred_trigger")] = preferredTrigger;
    bindShortcuts(QList<CePortalShortcut>{shortcut});
}

void WaylandGlobalShortcuts::bindShortcuts(const QList<CePortalShortcut>& shortcuts) {
    const QString token = newToken(QStringLiteral("ce_bind"));
    const QString reqPath = requestPathFor(token);
    bus_.connect(service_, reqPath, kRequestIface, QStringLiteral("Response"),
                 this, SLOT(onBindResponse(uint, QVariantMap)));

    QDBusMessage msg = QDBusMessage::createMethodCall(
        service_, kPortalPath, kShortcutsIface, QStringLiteral("BindShortcuts"));
    QVariantMap options;
    options[QStringLiteral("handle_token")] = token;
    msg << QVariant::fromValue(QDBusObjectPath(sessionHandle_))          // o
        << QVariant::fromValue(shortcuts)                               // a(sa{sv})
        << QString()                                                     // s parent_window
        << options;                                                      // a{sv}
    callPortal(msg);
}

QString keySequenceToPortalTrigger(const QKeySequence& seq) {
    if (seq.isEmpty()) return QString();
    const QKeyCombination combo = seq[0];
    const Qt::KeyboardModifiers mods = combo.keyboardModifiers();
    const int key = combo.key();
    if (key == 0) return QString();

    QStringList parts;
    if (mods & Qt::ControlModifier) parts << QStringLiteral("CTRL");
    if (mods & Qt::AltModifier)     parts << QStringLiteral("ALT");
    if (mods & Qt::ShiftModifier)   parts << QStringLiteral("SHIFT");
    if (mods & Qt::MetaModifier)    parts << QStringLiteral("LOGO");   // Super/Windows

    // Keypad keys by their XKB names ("KP_1"), not the top-row key.
    if (mods & Qt::KeypadModifier) {
        QString keypadName;
        if (key >= Qt::Key_0 && key <= Qt::Key_9) keypadName = QStringLiteral("KP_%1").arg(key - Qt::Key_0);
        else if (key == Qt::Key_Asterisk) keypadName = QStringLiteral("KP_Multiply");
        else if (key == Qt::Key_Plus) keypadName = QStringLiteral("KP_Add");
        else if (key == Qt::Key_Minus) keypadName = QStringLiteral("KP_Subtract");
        else if (key == Qt::Key_Period) keypadName = QStringLiteral("KP_Decimal");
        else if (key == Qt::Key_Slash) keypadName = QStringLiteral("KP_Divide");
        else if (key == Qt::Key_Enter) keypadName = QStringLiteral("KP_Enter");
        if (keypadName.isEmpty()) return QString();
        parts << keypadName;
        return parts.join(QLatin1Char('+'));
    }
    // The bare key name, upper-cased ("G", "F1", "SPACE"). Building a sequence
    // from just the key strips the modifiers QKeySequence would otherwise print.
    const QString keyName =
        QKeySequence(QKeyCombination(Qt::NoModifier, static_cast<Qt::Key>(key)))
            .toString(QKeySequence::PortableText)
            .toUpper();
    if (keyName.isEmpty()) return QString();
    parts << keyName;
    return parts.join(QLatin1Char('+'));
}

void WaylandGlobalShortcuts::onBindResponse(uint response, const QVariantMap&) {
    if (response == 0)
        emit shortcutsBound();
    else
        emit sessionFailed(QStringLiteral("BindShortcuts response %1").arg(response));
}

void WaylandGlobalShortcuts::closeSession() {
    if (sessionHandle_.isEmpty()) return;
    bus_.asyncCall(QDBusMessage::createMethodCall(service_, sessionHandle_,
        QStringLiteral("org.freedesktop.portal.Session"), QStringLiteral("Close")));
    sessionHandle_.clear();
}

void WaylandGlobalShortcuts::onActivated(const QDBusMessage& message) {
    // Activated(o session_handle, s shortcut_id, t timestamp, a{sv} options).
    // Only this session's shortcuts: a closed or another client's session is not ours.
    const QList<QVariant> args = message.arguments();
    if (args.size() < 2 || sessionHandle_.isEmpty()) return;
    const QString handle = args.at(0).value<QDBusObjectPath>().path();
    if (!handle.isEmpty() && handle != sessionHandle_) return;
    emit activated(args.at(1).toString());
}

} // namespace ce::gui
