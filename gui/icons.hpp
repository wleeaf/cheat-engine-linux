#pragma once
// The interface's icon set: line glyphs drawn as vectors on a 24-unit grid, so
// they stay sharp at any size and scale factor and take their colour from the
// current theme when they are painted (a switch between light and dark
// recolours every icon without rebuilding it).

#include <QIcon>

namespace ce::gui {

enum class IconId {
    Process,      // a window with a target reticle: open a process
    MemoryView,   // a memory chip
    AddAddress,   // list rows and a plus
    Scan,         // magnifier
    NextScan,     // funnel: narrow the results
    Undo,
    Settings,     // sliders
    Extras,       // tiles and a plus
    Back,
    Forward,
    Go,
    Refresh,
    Bookmark,
    Breakpoint,
    Run,
    Pause,
    StepInto,
    StepOver,
    StepOut,
    RunToCursor,
    Debugger,     // a bug
    Stop,
    Check,
    Open,         // folder
    Save,         // disk
    Template,     // magic wand
    Update,       // download arrow in a circle
    Info,
    Help,
};

/// How an icon is coloured. Text follows the palette's text colour (greyed when
/// disabled); OnAccent is for an icon on a primary (accent-filled) button;
/// Accent, Success and Danger are fixed signal colours, muted when disabled.
enum class IconTone { Text, OnAccent, Accent, Success, Danger };

QIcon icon(IconId id, IconTone tone = IconTone::Text);

/// Draw the glyph into `rect` with `color` (for custom painting and tests).
void paintIcon(class QPainter& painter, const QRectF& rect, IconId id, const QColor& color);

} // namespace ce::gui
