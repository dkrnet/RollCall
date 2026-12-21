# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated, unprivileged GTK3 display worker; parent imposes a hard lifetime."""
import ctypes as C
import os
import sys

from rollcall.client.graphical_notice import validate
from rollcall.common import wire


def show(result, *, load=C.CDLL):
    gtk = load("libgtk-3.so.0")
    P, I, S = C.c_void_p, C.c_int, C.c_char_p

    def fn(name, restype, *args):
        function = getattr(gtk, name)
        function.restype = restype
        function.argtypes = list(args)
        return function

    if not fn("gtk_init_check", I, P, P)(None, None):
        return False
    dialog = fn("gtk_dialog_new", P)()
    if not dialog:
        return False
    fn("gtk_window_set_title", None, P, S)(dialog, b"RollCall login notice")
    fn("gtk_window_set_default_size", None, P, I, I)(dialog, 720, 350)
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
