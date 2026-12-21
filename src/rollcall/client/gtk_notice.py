# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated, unprivileged GTK3 display worker; parent imposes a hard lifetime."""
import ctypes as C
import os
import sys

from rollcall.client.graphical_notice import validate
from rollcall.common import wire


P, I, S = C.c_void_p, C.c_int, C.c_char_p
DEFAULT_WIDTH = 720
WIDTH_PADDING = 64  # Text view, scrollbar, dialog padding.
SCREEN_MARGIN = 48  # Leave room for window-manager decorations.


class Rectangle(C.Structure):
    _fields_ = [("x", I), ("y", I), ("width", I), ("height", I)]


def bind(library, name, restype, *args):
    function = getattr(library, name)
    function.restype = restype
    function.argtypes = list(args)
    return function


def initial_width(view, text, gtk, load):
    """Measure the entire plain-text table in the widget's font; keep it on-screen."""
    # Query the primary monitor (or first monitor when no primary is set).
    # Window placement remains the window manager's responsibility.
    try:
        gdk = load("libgdk-3.so.0")
        display = bind(gtk, "gtk_widget_get_display", P, P)(view)
        if not display:
            return DEFAULT_WIDTH
        monitor = bind(gdk, "gdk_display_get_primary_monitor", P, P)(display)
        if not monitor and bind(gdk, "gdk_display_get_n_monitors", I, P)(display) > 0:
            monitor = bind(gdk, "gdk_display_get_monitor", P, P, I)(display, 0)
        if not monitor:
            return DEFAULT_WIDTH
        work = Rectangle()
        bind(gdk, "gdk_monitor_get_workarea", None, P, C.POINTER(Rectangle))(monitor, C.byref(work))
        if work.width <= 0:
            return DEFAULT_WIDTH
    except (AttributeError, OSError):
        return DEFAULT_WIDTH
    cap = max(1, work.width - SCREEN_MARGIN)
    fallback = min(DEFAULT_WIDTH, cap)

    try:
        pango = load("libpango-1.0.so.0")
        gobject = load("libgobject-2.0.so.0")
        unref = bind(gobject, "g_object_unref", None, P)
        measure = bind(pango, "pango_layout_get_pixel_size", None, P, C.POINTER(I), C.POINTER(I))
        # A fresh Pango layout inherits the text view's font, scale and style.
        # No wrapping: measuring the multiline text includes the widest line,
        # even if it is the header rather than a session row.
        layout = bind(gtk, "gtk_widget_create_pango_layout", P, P, S)(view, text)
        if not layout:
            return fallback
        try:
            width = I()
            measure(layout, C.byref(width), None)
        finally:
            unref(layout)
        return min(max(DEFAULT_WIDTH, width.value + WIDTH_PADDING), cap)
    except (AttributeError, OSError):
        return fallback


def show(result, *, load=C.CDLL):
    gtk = load("libgtk-3.so.0")

    def fn(name, restype, *args):
        return bind(gtk, name, restype, *args)

    if not fn("gtk_init_check", I, P, P)(None, None):
        return False
    dialog = fn("gtk_dialog_new", P)()
    if not dialog:
        return False
    fn("gtk_window_set_title", None, P, S)(dialog, b"RollCall login notice")
    fn("gtk_window_set_modal", None, P, I)(dialog, int(result["dialog_modal"]))
    fn("gtk_dialog_add_button", P, P, S, I)(dialog, b"Close", -7)
    area = fn("gtk_dialog_get_content_area", P, P)(dialog)
    scroll = fn("gtk_scrolled_window_new", P, P, P)(None, None)
    view = fn("gtk_text_view_new", P)()
    fn("gtk_text_view_set_editable", None, P, I)(view, 0)
    fn("gtk_text_view_set_cursor_visible", None, P, I)(view, 0)
    fn("gtk_text_view_set_monospace", None, P, I)(view, 1)
    fn("gtk_text_view_set_wrap_mode", None, P, I)(view, 0)
    buffer = fn("gtk_text_view_get_buffer", P, P)(view)
    text = result["text"].encode("ascii")
    fn("gtk_text_buffer_set_text", None, P, S, I)(buffer, text, len(text))
    fn("gtk_container_add", None, P, P)(scroll, view)
    fn("gtk_box_pack_start", None, P, P, I, I, C.c_uint)(area, scroll, 1, 1, 8)
    fn("gtk_window_set_default_size", None, P, I, I)(
        dialog, initial_width(view, text, gtk, load), 350)
    # gtk_dialog_run temporarily sets modal even on a nonmodal window.
    # Use the ordinary GTK loop instead, respecting the configured hint.
    destroy = fn("gtk_widget_destroy", None, P)
    quit_loop = fn("gtk_main_quit", None)
    gobject = load("libgobject-2.0.so.0")
    connect = gobject.g_signal_connect_data
    connect.argtypes = [P, S, P, P, P, I]
    connect.restype = C.c_ulong
    response_cb = C.CFUNCTYPE(None, P, I, P)(lambda widget, response, data: destroy(widget))
    destroy_cb = C.CFUNCTYPE(None, P, P)(lambda widget, data: quit_loop())
    connect(dialog, b"response", C.cast(response_cb, P), None, None, 0)
    connect(dialog, b"destroy", C.cast(destroy_cb, P), None, None, 0)
    fn("gtk_widget_show_all", None, P)(dialog)
    fn("gtk_main", None)()
    return True


if __name__ == "__main__":
    if os.getuid() != 0 and os.getuid() == os.geteuid():
        try:
            sys.exit(0 if show(validate(wire.decode(sys.stdin.buffer.read(65537), maximum=65536))) else 1)
        except (ValueError, OSError, AttributeError):
            pass
    sys.exit(1)
