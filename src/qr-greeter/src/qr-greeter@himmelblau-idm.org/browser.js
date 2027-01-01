// SPDX-License-Identifier: MPL-2.0

import Cairo from 'cairo';
import Clutter from 'gi://Clutter';
import Gdk from 'gi://Gdk?version=4.0';
import GdkPixbuf from 'gi://GdkPixbuf';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Pango from 'gi://Pango';
import St from 'gi://St';
import * as Config from 'resource:///org/gnome/shell/misc/config.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';

const WIDTH = 800;
const HEIGHT = 560;
const FRAME_SIZE = WIDTH * HEIGHT * 3;
const NAVIGATING = 0x80000000;
const PRIORITY = GLib.PRIORITY_DEFAULT;
const SOCKET_PATH = /^\/run\/himmelblau-greeter\/session-[A-Za-z0-9]{24}\/ui$/;
const tr = message => GLib.dgettext('himmelblau', message);
const verticalLayout = Number.parseInt(Config.PACKAGE_VERSION, 10) >= 48
    ? {orientation: Clutter.Orientation.VERTICAL}
    : {vertical: true};
const EDITING_MODIFIERS_AND_NAVIGATION = [
    Clutter.KEY_Control_L, Clutter.KEY_Control_R,
    Clutter.KEY_Shift_L, Clutter.KEY_Shift_R,
    Clutter.KEY_Left, Clutter.KEY_Right, Clutter.KEY_Up, Clutter.KEY_Down,
    Clutter.KEY_Home, Clutter.KEY_End,
];
const CONTROL_KEYS = new Set([
    ...EDITING_MODIFIERS_AND_NAVIGATION,
    Clutter.KEY_a, Clutter.KEY_A, Clutter.KEY_c, Clutter.KEY_C,
    Clutter.KEY_v, Clutter.KEY_V, Clutter.KEY_x, Clutter.KEY_X,
    Clutter.KEY_y, Clutter.KEY_Y, Clutter.KEY_z, Clutter.KEY_Z,
    Clutter.KEY_BackSpace, Clutter.KEY_Delete, Clutter.KEY_Insert,
]);
const CONTROL_SHIFT_KEYS = new Set([
    ...EDITING_MODIFIERS_AND_NAVIGATION,
    Clutter.KEY_v, Clutter.KEY_V, Clutter.KEY_z, Clutter.KEY_Z,
]);
// Mutter reports XKB keycodes. Chromium's private Xvfb uses the US keymap.
// Keep the usual physical editing keys for layouts without Latin letters.
const XKB_EDITING_KEYS = new Map([
    [38, Clutter.KEY_a], [54, Clutter.KEY_c], [55, Clutter.KEY_v],
    [53, Clutter.KEY_x], [29, Clutter.KEY_y], [52, Clutter.KEY_z],
]);
const BROWSER_MODIFIERS = Clutter.ModifierType.MOD1_MASK | Clutter.ModifierType.MOD4_MASK |
    Clutter.ModifierType.SUPER_MASK | Clutter.ModifierType.HYPER_MASK | Clutter.ModifierType.META_MASK;
const BROWSER_KEYS = new Set([
    Clutter.KEY_Alt_L, Clutter.KEY_Alt_R, Clutter.KEY_Super_L, Clutter.KEY_Super_R,
    Clutter.KEY_Meta_L, Clutter.KEY_Meta_R, Clutter.KEY_Hyper_L, Clutter.KEY_Hyper_R,
    Clutter.KEY_Menu, Clutter.KEY_Print, Clutter.KEY_Sys_Req,
]);

// SpiderMonkey 60 cannot parse Unicode property escapes in regex literals.
// Keep the same letter and script checks on older GJS using GLib instead.
function nonLatinLetterPredicate() {
    try {
        const letter = new RegExp('\\p{Letter}', 'u');
        const latin = new RegExp('\\p{Script=Latin}', 'u');
        return character => letter.test(character) && !latin.test(character);
    } catch (error) {
        if (!(error instanceof SyntaxError))
            throw error;
        return character => GLib.unichar_isalpha(character) &&
            GLib.unichar_get_script(character) !== GLib.UnicodeScript.LATIN;
    }
}
const isNonLatinLetter = nonLatinLetterPredicate();

function browserKeySymbol(symbol, state, code) {
    // Keep editing shortcuts, normal text (including AltGr), and the keys
    // needed to interact with Chromium's security-key prompts.
    if (state & BROWSER_MODIFIERS || BROWSER_KEYS.has(symbol) ||
        (symbol >= Clutter.KEY_F1 && symbol <= Clutter.KEY_F35) ||
        (symbol === Clutter.KEY_Escape && state & Clutter.ModifierType.SHIFT_MASK) ||
        symbol >= 0x1008ff00)
        return null;
    if (!(state & Clutter.ModifierType.CONTROL_MASK))
        return symbol;
    const allowed = state & Clutter.ModifierType.SHIFT_MASK ? CONTROL_SHIFT_KEYS : CONTROL_KEYS;
    if (allowed.has(symbol))
        return symbol;

    const character = String.fromCodePoint(Clutter.keysym_to_unicode(symbol));
    const editingKey = XKB_EDITING_KEYS.get(code);
    if (editingKey !== undefined && allowed.has(editingKey) &&
        isNonLatinLetter(character))
        return editingKey;
    return null;
}

function frameBounds(width, height, unit) {
    const bottom = Math.min(56 * unit, height / 6);
    const scale = Math.min((width - 24 * unit) / WIDTH,
        (height - bottom - 16 * unit) / HEIGHT, 0.65 * unit);
    if (scale <= 0)
        return null;

    return {
        x: (width - WIDTH * scale) / 2,
        y: (height - bottom - HEIGHT * scale) / 2,
        scale,
    };
}

// Xvfb may still contain a blank frame when Chromium reports its first paint.
function hasContent(frame) {
    for (let i = 3; i < frame.length; i += 3) {
        if (frame[i] !== frame[0] || frame[i + 1] !== frame[1] || frame[i + 2] !== frame[2])
            return true;
    }
    return false;
}

let activeBrowser = null;

export function showBrowser(prompt, path) {
    if (Main.sessionMode.currentMode !== 'gdm' || !SOCKET_PATH.test(path))
        return;
    closeBrowser();
    activeBrowser = new BrowserDialog(prompt, path);
    activeBrowser.connectGreeter();
}

export function closeBrowser() {
    if (activeBrowser)
        activeBrowser.close();
}

class BrowserDialog {
    constructor(prompt, path) {
        this.prompt = prompt;
        this.path = path;
        this.cancel = new Gio.Cancellable();
        this.signals = ['reset', 'cancelled', 'failed', 'destroy']
            .map(signal => prompt.connect(signal, () => this.close()));
        this.pending = [];
        this.writing = false;
        this.pressedButtons = new Set();
        this.pressedKeys = new Map();
    }

    connectGreeter() {
        const client = new Gio.SocketClient({enable_proxy: false});
        client.connect_async(Gio.UnixSocketAddress.new(this.path), this.cancel, (source, result) => {
            try {
                const connection = source.connect_finish(result);
                if (this.cancel.is_cancelled() ||
                    connection.get_socket().get_credentials().get_unix_user() !== 0) {
                    connection.close(null);
                    this.close();
                    return;
                }
                this.connection = connection;
                if (this.mount())
                    this.readFrame();
            } catch (_) {
                this.close();
            }
        });
    }

    mount() {
        const monitor = Main.layoutManager.currentMonitor || Main.layoutManager.primaryMonitor;
        const area = Main.layoutManager.getWorkAreaForMonitor(monitor.index);
        this.unit = St.ThemeContext.get_for_stage(global.stage).scale_factor;
        this.dialog = new ModalDialog.ModalDialog({
            styleClass: 'himmelblau-browser-dialog',
            shellReactive: true,
            shouldFadeIn: false,
        });
        const signInLabel = tr("Organization sign-in");
        this.dialog.accessible_name = signInLabel;
        const window = new St.BoxLayout(Object.assign({}, verticalLayout, {
            style_class: 'himmelblau-browser-window',
            width: Math.min(552 * this.unit, area.width - 32 * this.unit),
            height: Math.min(535 * this.unit, area.height - 104 * this.unit),
        }));
        const header = new St.BoxLayout({style_class: 'himmelblau-browser-header'});
        this.lock = new St.Icon({
            icon_name: 'channel-secure-symbolic',
            style_class: 'himmelblau-browser-lock',
            y_align: Clutter.ActorAlign.CENTER,
            visible: false,
        });
        this.origin = new St.Label({
            style_class: 'himmelblau-browser-origin',
            text: signInLabel,
            x_expand: true,
            y_align: Clutter.ActorAlign.CENTER,
        });
        this.origin.clutter_text.ellipsize = Pango.EllipsizeMode.START;
        this.cancelButton = new St.Button({
            style_class: 'himmelblau-browser-cancel',
            label: _('Cancel'),
            can_focus: true,
        });
        const cancelAttempt = () => {
            this.close();
            this.prompt.cancel();
        };
        this.cancelButton.connect('clicked', cancelAttempt);
        this.dialog.connect('key-press-event', (_actor, event) => {
            if (event.get_key_symbol() !== Clutter.KEY_Escape)
                return Clutter.EVENT_PROPAGATE;
            cancelAttempt();
            return Clutter.EVENT_STOP;
        });
        header.add_child(this.lock);
        header.add_child(this.origin);
        header.add_child(this.cancelButton);
        window.add_child(header);

        const body = new St.Widget({
            layout_manager: new Clutter.BinLayout(),
            y_expand: true,
        });
        this.loading = new St.BoxLayout(Object.assign({}, verticalLayout, {
            style_class: 'himmelblau-browser-loading',
            width: window.width - 32 * this.unit,
            x_align: Clutter.ActorAlign.CENTER,
            y_align: Clutter.ActorAlign.CENTER,
        }));
        this.loading.add_child(this.createSpinner());
        const loadingLabel = new St.Label({
            text: tr("Opening organization sign-in…"),
            x_align: Clutter.ActorAlign.CENTER,
        });
        loadingLabel.clutter_text.line_wrap = true;
        loadingLabel.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        loadingLabel.clutter_text.line_alignment = Pango.Alignment.CENTER;
        this.loading.add_child(loadingLabel);
        this.preview = new St.DrawingArea({
            accessible_name: signInLabel,
            can_focus: true,
            reactive: true,
            x_expand: true,
            y_expand: true,
            x_align: Clutter.ActorAlign.FILL,
            y_align: Clutter.ActorAlign.FILL,
        });
        this.preview.connect('repaint', () => {
            const context = this.preview.get_context();
            const [width, height] = this.preview.get_surface_size();
            try {
                if (this.pixels) {
                    const bounds = frameBounds(width, height, this.unit);
                    if (!bounds)
                        return;
                    context.translate(bounds.x, bounds.y);
                    context.scale(bounds.scale, bounds.scale);
                    context.rectangle(0, 0, WIDTH, HEIGHT);
                    context.clip();
                    Gdk.cairo_set_source_pixbuf(context, this.pixels, 0, 0);
                    context.paint();
                    this.loading.hide();
                }
            } finally {
                context.$dispose();
            }
        });
        this.preview.connect('event', (_actor, event) => this.event(event));
        this.preview.connect('key-focus-out', () => this.releaseKeys());
        body.add_child(this.preview);
        body.add_child(this.loading);
        window.add_child(body);
        this.dialog.contentLayout.add_child(window);
        const deviceCode = new St.Button({
            style_class: 'himmelblau-browser-device-code',
            label: tr("Sign in using another device"),
            can_focus: true,
            x_align: Clutter.ActorAlign.CENTER,
        });
        deviceCode.connect('clicked', () => this.close());
        this.dialog.contentLayout.add_child(deviceCode);
        this.dialog.setInitialKeyFocus(this.preview);
        this.dialog.connect('destroy', () => this.close());
        if (this.dialog.open(global.get_current_time()))
            return true;
        this.close();
        this.dialog.destroy();
        return false;
    }

    createSpinner() {
        const spinner = new St.DrawingArea({
            style_class: 'himmelblau-browser-spinner',
            x_align: Clutter.ActorAlign.CENTER,
        });
        spinner.set_pivot_point(0.5, 0.5);
        spinner.connect('repaint', () => {
            const context = spinner.get_context();
            try {
                const [width, height] = spinner.get_surface_size();
                const size = Math.min(width, height);
                const radius = size * 0.45;
                const turn = Math.PI * 2;
                context.setLineWidth(size * 0.09);
                context.setLineCap(Cairo.LineCap.ROUND);
                context.setSourceRGBA(0.2, 0.46, 0.88, 0.18);
                context.arc(width / 2, height / 2, radius, 0, turn);
                context.stroke();
                context.setSourceRGBA(0.15, 0.46, 1, 1);
                context.arc(width / 2, height / 2, radius, -Math.PI * 0.8, 0);
                context.stroke();
            } finally {
                context.$dispose();
            }
        });
        let tick = 0;
        const stop = () => {
            if (tick) {
                GLib.Source.remove(tick);
                tick = 0;
            }
        };
        spinner.connect('notify::mapped', () => {
            if (!spinner.mapped) {
                stop();
                return;
            }
            const start = GLib.get_monotonic_time();
            const period = 900000;
            tick = GLib.timeout_add(PRIORITY, 33, () => {
                const elapsed = GLib.get_monotonic_time() - start;
                spinner.rotation_angle_z = 360 * (elapsed % period) / period;
                return GLib.SOURCE_CONTINUE;
            });
        });
        spinner.connect('destroy', stop);
        return spinner;
    }

    updateOrigin(origin) {
        const uri = GLib.Uri.parse(origin, GLib.UriFlags.NONE);
        const scheme = uri.get_scheme();
        const host = uri.get_host();
        if (!host || (scheme !== 'https' && scheme !== 'http') || uri.get_userinfo() ||
            (uri.get_path() && uri.get_path() !== '/') || uri.get_query() !== null ||
            uri.get_fragment() !== null)
            throw new Error('Invalid greeter browser origin');

        const authority = origin.slice(scheme.length + 3).replace(/\/$/, '');
        this.origin.text = scheme === 'https' ? authority : `${scheme}://${authority}`;
        this.lock.visible = scheme === 'https';
    }

    beginNavigation() {
        this.preview.opacity = 0;
        this.pixels = null;
        this.origin.text = this.dialog.accessible_name;
        this.lock.visible = false;
        this.loading.show();
        this.releaseKeys();
        for (const button of this.pressedButtons)
            this.send(1, button + 8, this.pointerX == null ? 0 : this.pointerX,
                this.pointerY == null ? 0 : this.pointerY);
        this.pressedButtons.clear();
    }

    read(size, done) {
        const stream = this.connection.get_input_stream();
        const output = new Uint8Array(size);
        let offset = 0;
        const next = () => stream.read_bytes_async(size - offset, PRIORITY, this.cancel, (source, result) => {
            try {
                const bytes = source.read_bytes_finish(result).get_data();
                if (this.cancel.is_cancelled())
                    return;
                if (!bytes.length)
                    throw new Error('Greeter browser disconnected');
                output.set(bytes, offset);
                offset += bytes.length;
                if (offset === size)
                    done(output);
                else
                    next();
            } catch (_) {
                this.close();
            }
        });
        next();
    }

    readFrame() {
        this.read(4, header => {
            const length = new DataView(header.buffer).getUint32(0);
            if (length === NAVIGATING) {
                this.beginNavigation();
                this.readFrame();
                return;
            }
            if (length > NAVIGATING && length <= NAVIGATING + 512) {
                this.read(length - NAVIGATING, bytes => {
                    this.updateOrigin(String.fromCharCode(...bytes));
                    this.readFrame();
                });
                return;
            }
            if (length !== FRAME_SIZE) {
                this.close();
                return;
            }
            this.read(FRAME_SIZE, frame => {
                if (!this.pixels && !hasContent(frame)) {
                    this.readFrame();
                    return;
                }
                this.pixels = GdkPixbuf.Pixbuf.new_from_bytes(
                    new GLib.Bytes(frame), GdkPixbuf.Colorspace.RGB, false, 8,
                    WIDTH, HEIGHT, WIDTH * 3);
                this.preview.queue_repaint();
                this.preview.opacity = 255;
                this.readFrame();
            });
        });
    }

    event(event) {
        const type = event.type();
        if (this.loading && this.loading.visible)
            return Clutter.EVENT_PROPAGATE;
        if (type === Clutter.EventType.KEY_PRESS || type === Clutter.EventType.KEY_RELEASE) {
            const code = event.get_key_code();
            if (type === Clutter.EventType.KEY_RELEASE) {
                const press = this.pressedKeys.get(code);
                if (this.pressedKeys.delete(code))
                    this.send(2, 0, 0, press);
                return Clutter.EVENT_STOP;
            }
            const symbol = event.get_key_symbol();
            // Switch to the native controls without taking Tab away from the page.
            if (symbol === Clutter.KEY_F6) {
                this.cancelButton.grab_key_focus();
                return Clutter.EVENT_STOP;
            }
            const browserSymbol = browserKeySymbol(symbol, event.get_state(), code);
            if (browserSymbol !== null) {
                const previous = this.pressedKeys.get(code);
                const press = previous == null ? browserSymbol : previous;
                this.pressedKeys.set(code, press);
                this.send(2, 1, 0, press);
            }
            return Clutter.EVENT_STOP;
        }

        const [sx, sy] = event.get_coords();
        const [ok, x, y] = this.preview.transform_stage_point(sx, sy);
        const bounds = frameBounds(this.preview.width, this.preview.height, this.unit);
        if (!ok || !bounds)
            return Clutter.EVENT_PROPAGATE;
        const px = Math.floor((x - bounds.x) / bounds.scale);
        const py = Math.floor((y - bounds.y) / bounds.scale);
        const button = type === Clutter.EventType.BUTTON_PRESS || type === Clutter.EventType.BUTTON_RELEASE
            ? event.get_button() : 0;
        const release = type === Clutter.EventType.BUTTON_RELEASE && this.pressedButtons.delete(button);
        if (!release && (px < 0 || py < 0 || px >= WIDTH || py >= HEIGHT))
            return Clutter.EVENT_PROPAGATE;
        const cx = Math.min(WIDTH - 1, Math.max(0, px));
        const cy = Math.min(HEIGHT - 1, Math.max(0, py));
        this.pointerX = cx;
        this.pointerY = cy;
        if (type === Clutter.EventType.MOTION) {
            this.send(1, 0, cx, cy);
        } else if (type === Clutter.EventType.BUTTON_PRESS || type === Clutter.EventType.BUTTON_RELEASE) {
            if (release)
                this.send(1, button + 8, cx, cy);
            else if (type === Clutter.EventType.BUTTON_PRESS && button === 1) {
                // Secondary buttons can open Chromium menus or new tabs.
                this.pressedButtons.add(button);
                this.preview.grab_key_focus();
                this.send(1, button, cx, cy);
            }
        } else if (type === Clutter.EventType.SCROLL) {
            const directions = {
                [Clutter.ScrollDirection.UP]: 4,
                [Clutter.ScrollDirection.DOWN]: 5,
                [Clutter.ScrollDirection.LEFT]: 6,
                [Clutter.ScrollDirection.RIGHT]: 7,
            };
            let button = directions[event.get_scroll_direction()];
            if (event.get_scroll_direction() === Clutter.ScrollDirection.SMOOTH) {
                const [dx, dy] = event.get_scroll_delta();
                if (dx || dy)
                    button = Math.abs(dx) > Math.abs(dy) ? (dx < 0 ? 6 : 7) : (dy < 0 ? 4 : 5);
            }
            if (button)
                this.send(1, button, cx, cy);
        } else {
            return Clutter.EVENT_PROPAGATE;
        }
        return Clutter.EVENT_STOP;
    }

    releaseKeys() {
        const pressed = [...this.pressedKeys.values()];
        this.pressedKeys.clear();
        if (this.cancel.is_cancelled())
            return;
        for (const symbol of pressed)
            this.send(2, 0, 0, symbol);
    }

    send(kind, detail, x, value) {
        const data = new Uint8Array(8);
        const view = new DataView(data.buffer);
        view.setUint8(0, kind);
        view.setUint8(1, detail);
        view.setUint16(2, x);
        view.setUint32(4, value);
        const last = this.pending[this.pending.length - 1];
        if (kind === 1 && detail === 0 && last && last[0] === kind && last[1] === detail)
            this.pending[this.pending.length - 1] = data;
        else
            this.pending.push(data);
        if (this.pending.length > 128)
            this.close();
        else if (!this.writing)
            this.write();
    }

    write() {
        const next = this.pending.shift();
        this.writing = Boolean(next);
        if (!next || this.cancel.is_cancelled())
            return;
        this.connection.get_output_stream().write_all_async(next, PRIORITY, this.cancel, (source, result) => {
            try {
                source.write_all_finish(result);
                this.write();
            } catch (_) {
                this.close();
            }
        });
    }

    close() {
        if (this.cancel.is_cancelled())
            return;
        this.cancel.cancel();
        if (activeBrowser === this)
            activeBrowser = null;
        for (const id of this.signals)
            this.prompt.disconnect(id);
        this.signals.length = 0;
        this.pending.length = 0;
        if (this.connection)
            this.connection.get_socket().close();
        if (this.dialog)
            this.dialog.close();
        this.pixels = null;
    }
}
