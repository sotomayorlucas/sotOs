/* sotOs · v2.4 · GTK3 over real Wayland (cairo software / wl_shm, NO EGL) spike.
 *
 * A real, unmodified GTK3 app: gtk_init → GtkWindow + GtkDrawingArea → a cairo
 * "draw" callback (cairo_paint) → run the GLib main loop a few ticks → quit.
 * GTK3's wayland backend renders a plain window through a cairo image surface
 * backed by a wl_shm pool/buffer (no GtkGLArea → no EGL/GL), so this exercises
 * the honest compositor's wl_shm + xdg_shell path with a SECOND real toolkit
 * (after SDL2).  The env below makes GTK survive on a headless, desktop-less,
 * dbus-less host:
 *   GSETTINGS_BACKEND=memory  → no dconf/dbus (GtkSettings still needs the
 *                               COMPILED schemas baked at /usr/share/glib-2.0)
 *   NO_AT_BRIDGE=1            → no at-spi accessibility bridge (dbus)
 *   XDG_DATA_DIRS=/usr/share  → find gschemas/icons/themes
 *   FONTCONFIG_FILE=...       → a minimal fontconfig pointing at the baked font
 */
#include <gtk/gtk.h>
#include <string.h>
#include <unistd.h>

#define SAY(s) write(1, s, sizeof(s)-1)

static gboolean on_draw(GtkWidget *w, cairo_t *cr, gpointer d) {
    (void)w; (void)d;
    cairo_set_source_rgb(cr, 0.49, 0.35, 0.13);   /* ~0x7e5a21 */
    cairo_paint(cr);
    SAY("[gtkspike] draw callback fired (cairo paint over wl_shm)\n");
    return FALSE;
}

static int g_it = 0;
static gboolean tick(gpointer d) {
    (void)d;
    if (++g_it >= 30) { gtk_main_quit(); return FALSE; }
    return TRUE;
}

int main(int argc, char **argv) {
    setenv("XDG_RUNTIME_DIR", "/run/user/1000", 1);
    setenv("WAYLAND_DISPLAY", "wayland-0", 1);
    setenv("GDK_BACKEND", "wayland", 1);           /* force wayland, never x11 */
    setenv("GSETTINGS_BACKEND", "memory", 1);      /* no dconf/dbus */
    setenv("NO_AT_BRIDGE", "1", 1);                /* no at-spi/dbus a11y */
    setenv("XDG_DATA_DIRS", "/usr/share", 1);      /* gschemas/icons/themes */
    setenv("FONTCONFIG_FILE", "/usr/share/fontconfig/fonts.conf", 1);
    setenv("GDK_PIXBUF_MODULE_FILE", "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache", 1);

    SAY("[gtkspike] start · GTK3 over wayland (cairo software / wl_shm, no EGL)\n");

    if (!gtk_init_check(&argc, &argv)) {
        SAY("[gtkspike] gtk_init_check FAIL\n");
        return 1;
    }
    SAY("[gtkspike] gtk_init OK\n");
    { GdkDisplay *dpy = gdk_display_get_default();
      const char *n = dpy ? gdk_display_get_name(dpy) : "(null)";
      SAY("[gtkspike] display = "); write(1, n, strlen(n)); SAY("\n"); }

    GtkWidget *win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_default_size(GTK_WINDOW(win), 320, 240);
    /* Undecorated: skip GTK's client-side-decoration titlebar, whose symbolic
     * button icons (window-minimize-symbolic …) need a gdk-pixbuf PNG loader we
     * don't have registered yet → otherwise GTK aborts loading image-missing.png.
     * A bare drawing-area window needs no icons. */
    gtk_window_set_decorated(GTK_WINDOW(win), FALSE);
    GtkWidget *da = gtk_drawing_area_new();
    g_signal_connect(da, "draw", G_CALLBACK(on_draw), NULL);
    gtk_container_add(GTK_CONTAINER(win), da);
    gtk_widget_show_all(win);
    SAY("[gtkspike] window shown\n");

    g_timeout_add(33, tick, NULL);
    gtk_main();
    SAY("[gtkspike] gtk_main returned · exit clean · FULL PATH GREEN\n");
    return 0;
}
