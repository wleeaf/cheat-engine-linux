#pragma once
// The interface's icon set: solid two-tone pictures drawn as vectors on a
// 24-unit grid, so they stay sharp at any size and scale factor. Each kind of
// action keeps its own colour: green runs and adds, red stops and deletes, amber
// is files and editing, blue is navigation and stepping, purple is memory and
// help.

#include <QIcon>

namespace ce::gui {

enum class IconId {
    Process,       // open a process
    MemoryView,    // memory viewer
    AddAddress,    // add to the address list
    Scan,
    NextScan,      // narrow the results
    Undo,
    Settings,
    Extras,        // table comments and files
    Back,
    Forward,
    Go,            // go to an address
    Refresh,
    Bookmark,
    Breakpoint,
    Run,
    Pause,
    Stop,
    StepInto,
    StepOver,
    StepOut,
    RunToCursor,
    Debugger,
    Check,
    Open,
    Save,
    Template,      // scripts and templates
    Update,
    Info,
    Help,
    Warning,
    Error,
    PointerScan,   // pointer paths
    Structure,
    Lua,
    Code,
    Speed,
    Network,
    Keyboard,
    Display,
    Language,
    Assistant,     // AI assistant
    Copy,
    Delete,
    Edit,
    Group,         // group header
    Freeze,        // locked values
    Quit,
};
inline constexpr int kIconCount = static_cast<int>(IconId::Quit) + 1;

/// Color draws the icon in its own colours. OnAccent draws a one-colour
/// version for a primary (accent-filled) button, in that button's text colour.
enum class IconTone { Color, OnAccent };

/// A disabled icon is grey and faint whatever the tone.
QIcon icon(IconId id, IconTone tone = IconTone::Color);

} // namespace ce::gui
