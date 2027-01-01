#include "gui/globalhotkeys.hpp"

// Wayland portal client + the Qt bits the Wayland helpers need. Included up here
// (before any X11 headers below) so they parse free of Xlib's macro pollution.
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
#include "gui/wayland_global_shortcuts.hpp"
#include <QGuiApplication>
#include <QDBusConnection>
#include <QMetaObject>
#include <QList>
#include <algorithm>
#endif

#ifndef CECORE_HAVE_X11_HOTKEYS

// Non-X11 build: no XGrabKey. The Wayland portal path (if compiled in and we are
// on a Wayland session) handles global hotkeys; otherwise registerHotkey reports
// failure so callers fall back to Qt::ApplicationShortcut.
GlobalHotkeyManager::GlobalHotkeyManager(QObject* parent) : QObject(parent) {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    initWayland();
#endif
}
GlobalHotkeyManager::~GlobalHotkeyManager() {}
bool GlobalHotkeyManager::registerHotkey(int id, const QKeySequence& seq, const QString& name,
                                         const QString& description) {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    if (tryRegisterWayland(id, seq, name, description)) return true;
#else
    (void)id; (void)seq; (void)name; (void)description;
#endif
    return false;
}
void GlobalHotkeyManager::unregisterHotkey(int id) {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    waylandNames_.remove(id);
    if (waylandTriggers_.remove(id)) scheduleWaylandRebind();
#else
    (void)id;
#endif
}
void GlobalHotkeyManager::clear() {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    waylandNames_.clear();
    if (!waylandTriggers_.isEmpty()) { waylandTriggers_.clear(); scheduleWaylandRebind(); }
#endif
}
void GlobalHotkeyManager::ungrabOne(const Grab&) {}
bool GlobalHotkeyManager::nativeEventFilter(const QByteArray&, void*, qintptr*) { return false; }

#else

// Also included above when Wayland hotkeys are built; needed here without them.
#include <QGuiApplication>  // NOLINT(readability-duplicate-include)
#include <QList>            // NOLINT(readability-duplicate-include)

// Qt's X11 native interface (display() = Xlib Display*, connection() = xcb).
#include <QtGui/qguiapplication_platform.h>

// xcb, for decoding the KeyPress events Qt hands us via nativeEventFilter.
#include <xcb/xcb.h>

// Xlib, for XGrabKey / XKeysymToKeycode — simpler than the xcb equivalents and it
// shares Qt's connection. Include LAST and immediately scrub the macros it defines
// (KeyPress, None, Bool, …) that collide with Qt identifiers used elsewhere.
#include <X11/Xlib.h>
#include <X11/keysym.h>
#undef KeyPress
#undef KeyRelease
#undef FocusIn
#undef FocusOut
#undef None
#undef Bool
#undef Status
#undef Unsorted
#undef CursorShape

namespace {

// The X11 lock modifiers (CapsLock, NumLock and their combination) are part of the
// key state, so a grab must be registered for every combination or the hotkey
// silently fails whenever CapsLock/NumLock happens to be on.
constexpr unsigned kLockMasks[] = {
    0,
    LockMask,             // CapsLock
    Mod2Mask,             // NumLock
    LockMask | Mod2Mask,
};

Display* x11Display() {
    if (auto* x11 = qGuiApp->nativeInterface<QNativeInterface::QX11Application>())
        return x11->display();
    return nullptr;
}

unsigned long qtKeyToKeysym(int key, bool keypad = false) {
    // Keypad keys are their own keysyms: grabbing the top-row digit instead
    // would take that key from every application.
    if (keypad) {
        if (key >= Qt::Key_0 && key <= Qt::Key_9) return XK_KP_0 + (key - Qt::Key_0);
        switch (key) {
            case Qt::Key_Asterisk: return XK_KP_Multiply;
            case Qt::Key_Plus:     return XK_KP_Add;
            case Qt::Key_Minus:    return XK_KP_Subtract;
            case Qt::Key_Period:   return XK_KP_Decimal;
            case Qt::Key_Slash:    return XK_KP_Divide;
            case Qt::Key_Enter:    return XK_KP_Enter;
            default:               return NoSymbol;
        }
    }
    if (key >= Qt::Key_A && key <= Qt::Key_Z) return XK_a + (key - Qt::Key_A);
    if (key >= Qt::Key_0 && key <= Qt::Key_9) return XK_0 + (key - Qt::Key_0);
    if (key >= Qt::Key_F1 && key <= Qt::Key_F35) return XK_F1 + (key - Qt::Key_F1);
    switch (key) {
        case Qt::Key_Space:     return XK_space;
        case Qt::Key_Insert:    return XK_Insert;
        case Qt::Key_Delete:    return XK_Delete;
        case Qt::Key_Home:      return XK_Home;
        case Qt::Key_End:       return XK_End;
        case Qt::Key_PageUp:    return XK_Prior;
        case Qt::Key_PageDown:  return XK_Next;
        case Qt::Key_Left:      return XK_Left;
        case Qt::Key_Right:     return XK_Right;
        case Qt::Key_Up:        return XK_Up;
        case Qt::Key_Down:      return XK_Down;
        case Qt::Key_Return:    return XK_Return;
        case Qt::Key_Enter:     return XK_KP_Enter;
        case Qt::Key_Tab:       return XK_Tab;
        case Qt::Key_Escape:    return XK_Escape;
        case Qt::Key_Backspace: return XK_BackSpace;
        case Qt::Key_Minus:     return XK_minus;
        case Qt::Key_Equal:     return XK_equal;
        case Qt::Key_Plus:      return XK_plus;
        case Qt::Key_Comma:     return XK_comma;
        case Qt::Key_Period:    return XK_period;
        case Qt::Key_Slash:     return XK_slash;
        case Qt::Key_Semicolon: return XK_semicolon;
        default:                return NoSymbol;
    }
}

unsigned qtModsToX11(Qt::KeyboardModifiers mods) {
    unsigned m = 0;
    if (mods & Qt::ShiftModifier)   m |= ShiftMask;
    if (mods & Qt::ControlModifier) m |= ControlMask;
    if (mods & Qt::AltModifier)     m |= Mod1Mask;
    if (mods & Qt::MetaModifier)    m |= Mod4Mask;   // Super/Windows
    return m;
}

} // namespace

GlobalHotkeyManager::GlobalHotkeyManager(QObject* parent) : QObject(parent) {
    if (x11Display())
        qGuiApp->installNativeEventFilter(this);
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    // Under a Wayland session x11Display() is null (no XGrabKey); route through
    // the portal instead. On real X11 this is a no-op (platform isn't wayland).
    initWayland();
#endif
}

GlobalHotkeyManager::~GlobalHotkeyManager() {
    clear();
    if (x11Display())
        qGuiApp->removeNativeEventFilter(this);
}

bool GlobalHotkeyManager::registerHotkey(int id, const QKeySequence& seq, const QString& name,
                                         const QString& description) {
    unregisterHotkey(id);
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    // On Wayland (wayland_ set) the portal is the only working path; take it and
    // skip the X11 grab entirely.
    if (tryRegisterWayland(id, seq, name, description)) return true;
#else
    (void)name; (void)description;
#endif
    Display* dpy = x11Display();
    if (!dpy || seq.isEmpty()) return false;

    // Use the first chord of the sequence (CE hotkeys are single chords).
    const QKeyCombination combo = seq[0];
    unsigned long keysym = qtKeyToKeysym(combo.key(), combo.keyboardModifiers() & Qt::KeypadModifier);
    if (keysym == NoSymbol) return false;
    KeyCode keycode = XKeysymToKeycode(dpy, keysym);
    if (keycode == 0) return false;

    unsigned mod = qtModsToX11(combo.keyboardModifiers());
    const Grab grab{(quint32)keycode, (quint32)mod};
    // Another record already holds this combination: share the grab.
    for (const auto& g : grabs_)
        if (g.keycode == grab.keycode && g.modmask == grab.modmask) { grabs_.insert(id, grab); return true; }

    // XGrabKey reports BadAccess (another client owns the combination)
    // asynchronously; catch it during the XSync, so the caller can fall back
    // instead of keeping a hotkey that never fires.
    static bool grabRefused = false;
    grabRefused = false;
    auto previous = XSetErrorHandler([](Display*, XErrorEvent* error) -> int {
        if (error->error_code == BadAccess) grabRefused = true;
        return 0;
    });
    Window root = DefaultRootWindow(dpy);
    for (unsigned lock : kLockMasks)
        XGrabKey(dpy, keycode, mod | lock, root, /*owner_events*/ True,
                 GrabModeAsync, GrabModeAsync);
    XSync(dpy, False);
    XSetErrorHandler(previous);
    if (grabRefused) {
        ungrabOne(grab);   // release the lock-mask variants that did succeed
        return false;
    }

    grabs_.insert(id, grab);
    return true;
}

void GlobalHotkeyManager::ungrabOne(const Grab& g) {
    Display* dpy = x11Display();
    if (!dpy) return;
    Window root = DefaultRootWindow(dpy);
    for (unsigned lock : kLockMasks)
        XUngrabKey(dpy, (KeyCode)g.keycode, g.modmask | lock, root);
    XSync(dpy, False);
}

void GlobalHotkeyManager::unregisterHotkey(int id) {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    waylandNames_.remove(id);
    if (waylandTriggers_.remove(id)) scheduleWaylandRebind();
#endif
    auto it = grabs_.find(id);
    if (it == grabs_.end()) return;
    const Grab grab = it.value();
    grabs_.erase(it);
    // XUngrabKey releases the combination for every record sharing it.
    for (const auto& g : grabs_)
        if (g.keycode == grab.keycode && g.modmask == grab.modmask) return;
    ungrabOne(grab);
}

void GlobalHotkeyManager::clear() {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    waylandNames_.clear();
    if (!waylandTriggers_.isEmpty()) { waylandTriggers_.clear(); scheduleWaylandRebind(); }
#endif
    for (const auto& g : grabs_) ungrabOne(g);
    grabs_.clear();
}

bool GlobalHotkeyManager::nativeEventFilter(const QByteArray& eventType,
                                            void* message, qintptr*) {
    if (eventType != "xcb_generic_event_t") return false;
    auto* ev = static_cast<xcb_generic_event_t*>(message);
    const auto type = ev->response_type & ~0x80;
    if (type == XCB_KEY_RELEASE) {
        // Left for Qt; only noted, to tell a repeat from a new press.
        auto* release = reinterpret_cast<xcb_key_release_event_t*>(ev);
        if (held_.remove(release->detail)) lastRelease_.insert(release->detail, release->time);
        return false;
    }
    if (type != XCB_KEY_PRESS) return false;

    auto* ke = reinterpret_cast<xcb_key_press_event_t*>(ev);
    // Strip the lock bits from the reported state before comparing.
    quint32 state = ke->state & (ShiftMask | ControlMask | Mod1Mask | Mod4Mask);
    // Every record bound to this combination fires, not just the first one
    // the hash happens to yield.
    QList<int> ids;
    for (auto it = grabs_.constBegin(); it != grabs_.constEnd(); ++it)
        if (ke->detail == it.value().keycode && state == it.value().modmask) ids.push_back(it.key());
    if (ids.isEmpty()) return false;
    // A held key repeats: as presses alone (detectable autorepeat), or as a
    // release and a press with the same timestamp.
    const auto released = lastRelease_.constFind(ke->detail);
    const bool repeat = held_.contains(ke->detail) ||
        (released != lastRelease_.constEnd() && released.value() == ke->time);
    held_.insert(ke->detail);
    for (int id : ids) emit activated(id, repeat);
    return true;   // consume
}

#endif // CECORE_HAVE_X11_HOTKEYS

#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
// ── Wayland portal path (shared by both the X11 and non-X11 builds above) ──
// Defined once here; the constructors call initWayland(), registerHotkey() calls
// tryRegisterWayland(), and clear()/unregisterHotkey() feed the trigger set.

void GlobalHotkeyManager::initWayland() {
    if (!qGuiApp) return;
    // Only take the portal path when Qt is actually on the Wayland platform
    // plugin; on X11/XWayland the XGrabKey path above is the right one.
    if (!QGuiApplication::platformName().contains(QLatin1String("wayland"),
                                                  Qt::CaseInsensitive))
        return;
    auto* w = new ce::gui::WaylandGlobalShortcuts(
        QDBusConnection::sessionBus(),
        QStringLiteral("org.freedesktop.portal.Desktop"), this);
    if (!w->portalAvailable()) { delete w; return; }   // no portal: stay on fallback
    wayland_ = w;

    // The portal reports fires by shortcut *name* (the registered name, or
    // "ce_hotkey_<id>"); translate back to the integer id and re-emit our
    // platform-neutral activated() so callers (MainWindow) need no
    // Wayland-specific wiring. The portal fires once per press.
    connect(wayland_, &ce::gui::WaylandGlobalShortcuts::activated, this,
            [this](const QString& name) {
                QList<int> ids;   // an action may re-register every hotkey
                for (auto it = waylandTriggers_.constBegin(); it != waylandTriggers_.constEnd(); ++it)
                    if (waylandShortcutId(it.key()) == name) ids.push_back(it.key());
                for (int id : ids) emit activated(id, false);
            });
    connect(wayland_, &ce::gui::WaylandGlobalShortcuts::sessionReady, this,
            [this] { waylandReady_ = true; rebindWayland(); });
    connect(wayland_, &ce::gui::WaylandGlobalShortcuts::sessionFailed, this, [this] {
        if (!wayland_) return;
        wayland_->closeSession();
        wayland_->deleteLater();
        wayland_ = nullptr;
        waylandReady_ = waylandBound_ = false;
        waylandTriggers_.clear();
        waylandNames_.clear();
        emit unavailable();
    });
    wayland_->createSession();
}

// The portal shortcut id: the caller's stable name when it is a plain
// identifier, else one built from the dispatch id.
QString GlobalHotkeyManager::waylandShortcutId(int id) const {
    const QString name = waylandNames_.value(id).name;
    const bool plain = !name.isEmpty() && name.size() <= 64 && std::all_of(name.begin(), name.end(), [](QChar c) {
        const char16_t u = c.unicode();
        return (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '_';
    });
    return plain ? name : QStringLiteral("ce_hotkey_%1").arg(id);
}

bool GlobalHotkeyManager::tryRegisterWayland(int id, const QKeySequence& seq, const QString& name,
                                             const QString& description) {
    if (!wayland_) return false;
    const QString trigger = ce::gui::keySequenceToPortalTrigger(seq);
    if (trigger.isEmpty()) return false;   // unmappable: let the caller fall back
    waylandTriggers_.insert(id, trigger);
    waylandNames_.insert(id, {name, description});
    scheduleWaylandRebind();
    return true;
}

// Coalesce the burst of register/clear calls that rebuildValueHotkeys makes into
// a single BindShortcuts once the current event-loop turn settles.
void GlobalHotkeyManager::scheduleWaylandRebind() {
    if (!wayland_ || !waylandReady_ || rebindQueued_) return;
    rebindQueued_ = true;
    QMetaObject::invokeMethod(this, [this] {
        rebindQueued_ = false;
        rebindWayland();
    }, Qt::QueuedConnection);
}

void GlobalHotkeyManager::rebindWayland() {
    if (!wayland_ || !waylandReady_) return;
    QList<CePortalShortcut> shortcuts;
    shortcuts.reserve(waylandTriggers_.size());
    for (auto it = waylandTriggers_.constBegin(); it != waylandTriggers_.constEnd(); ++it) {
        CePortalShortcut s;
        s.id = waylandShortcutId(it.key());
        const QString description = waylandNames_.value(it.key()).description;
        s.meta[QStringLiteral("description")] = description.isEmpty()
            ? tr("Cheat Engine hotkey %1").arg(s.id) : tr("Cheat Engine: %1").arg(description);
        s.meta[QStringLiteral("preferred_trigger")] = it.value();
        shortcuts.push_back(s);
    }
    if (!shortcuts.isEmpty()) {
        wayland_->bindShortcuts(shortcuts);
        waylandBound_ = true;
    } else if (waylandBound_) {
        // An empty bind is never sent, so the old shortcuts would stay grabbed
        // and keep firing: closing the session releases them. A fresh session
        // is ready for the next registration.
        waylandBound_ = false;
        waylandReady_ = false;
        wayland_->closeSession();
        wayland_->createSession();
    }
}
#endif // CECORE_HAVE_WAYLAND_HOTKEYS
