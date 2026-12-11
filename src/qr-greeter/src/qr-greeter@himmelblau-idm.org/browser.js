// SPDX-License-Identifier: MPL-2.0

import Clutter from 'gi://Clutter';
import Gdk from 'gi://Gdk?version=4.0';
import GdkPixbuf from 'gi://GdkPixbuf';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import St from 'gi://St';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';

const WIDTH = 800;
const HEIGHT = 560;
const FRAME_SIZE = WIDTH * HEIGHT * 3;
const PRIORITY = GLib.PRIORITY_DEFAULT;
const SOCKET_PATH = /^\/run\/himmelblau-greeter\/session-[A-Za-z0-9]{24}\/ui$/;
let activeBrowser = null;

export function showBrowser(prompt, path, deviceCode = false) {
    if (Main.sessionMode.currentMode !== 'gdm' || !SOCKET_PATH.test(path))
        return;
    if (deviceCode) {
        if (activeBrowser?.prompt === prompt && activeBrowser.waitingForDeviceCode)
            activeBrowser.openDeviceCode(path);
        return;
    }
    closeBrowser();
    activeBrowser = new BrowserDialog(prompt);
    activeBrowser.connectGreeter(path);
}

export function closeBrowser(prompt = null) {
    if (activeBrowser && (!prompt || activeBrowser.prompt === prompt))
        activeBrowser.close();
}

class BrowserDialog {
    constructor(prompt) {
        this.prompt = prompt;
        this.closed = false;
        this.waitingForDeviceCode = false;
        this.deviceCodeMode = false;
        this.deviceCodeTimeout = 0;
        this.signals = ['reset', 'cancelled', 'failed', 'destroy']
            .map(signal => prompt.connect(signal, () => this.close()));
        this.pending = [];
        this.writing = false;
    }

    connectGreeter(path) {
        const cancel = new Gio.Cancellable();
        this.cancel = cancel;
        const client = new Gio.SocketClient({enable_proxy: false});
        client.connect_async(Gio.UnixSocketAddress.new(path), cancel, (source, result) => {
            try {
                const connection = source.connect_finish(result);
                if (cancel.is_cancelled()) {
                    connection.close(null);
                    return;
                }
                if (connection.get_socket().get_credentials().get_unix_user() !== 0) {
                    connection.close(null);
                    this.close();
                    return;
                }
                this.connection = connection;
                if (!this.dialog)
                    this.mount();
                if (cancel.is_cancelled())
                    return;
                this.readFrame();
            } catch (_) {
                if (!cancel.is_cancelled())
                    this.close();
            }
        });
    }

    setButtons() {
        const buttons = [{
            label: _('Cancel'),
            key: Clutter.KEY_Escape,
            action: () => {
                this.close();
                this.prompt.cancel();
            },
        }];
        if (!this.waitingForDeviceCode) {
            buttons.unshift(this.deviceCodeMode ? {
                label: _('Use another device'),
                action: () => this.close(),
            } : {
                label: _('Use a device code'),
                action: () => this.requestDeviceCode(),
            });
        }
        this.dialog.setButtons(buttons);
    }

    requestDeviceCode() {
        this.waitingForDeviceCode = true;
        this.pixels = null;
        this.preview.queue_repaint();
        this.origin.text = _('Opening device code sign-in…');
        this.setButtons();
        this.deviceCodeTimeout = GLib.timeout_add_seconds(PRIORITY, 25, () => {
            this.deviceCodeTimeout = 0;
            this.close();
            return GLib.SOURCE_REMOVE;
        });
        this.send(3, 0, 0, 0);
    }

    openDeviceCode(path) {
        this.clearDeviceCodeTimeout();
        this.disconnectGreeter();
        this.waitingForDeviceCode = false;
        this.deviceCodeMode = true;
        this.setButtons();
        this.preview.grab_key_focus();
        this.connectGreeter(path);
    }

    clearDeviceCodeTimeout() {
        if (this.deviceCodeTimeout) {
            GLib.source_remove(this.deviceCodeTimeout);
            this.deviceCodeTimeout = 0;
        }
    }

    mount() {
        const monitor = Main.layoutManager.currentMonitor ?? Main.layoutManager.primaryMonitor;
        const scale = Math.max(0.2, Math.min(1, (monitor.width - 64) / WIDTH, (monitor.height - 205) / HEIGHT));
        this.dialog = new ModalDialog.ModalDialog({styleClass: 'himmelblau-browser-dialog'});
        this.setButtons();
        this.preview = new St.DrawingArea({
            accessible_name: _('Organization sign-in'),
            can_focus: true,
            reactive: true,
            width: Math.floor(WIDTH * scale),
            height: Math.floor(HEIGHT * scale),
            x_align: Clutter.ActorAlign.CENTER,
        });
        this.preview.connect('repaint', () => {
            const context = this.preview.get_context();
            const [width, height] = this.preview.get_surface_size();
            try {
                if (this.pixels) {
                    context.scale(width / WIDTH, height / HEIGHT);
                    Gdk.cairo_set_source_pixbuf(context, this.pixels, 0, 0);
                    context.paint();
                }
            } finally {
                context.$dispose();
            }
        });
        this.preview.connect('event', (_actor, event) => this.event(event));
        this.origin = new St.Label({style_class: 'himmelblau-browser-origin', text: _('Opening organization sign-in…')});
        this.code = new St.Label({style_class: 'himmelblau-browser-code', visible: false});
        this.dialog.contentLayout.add_child(this.origin);
        this.dialog.contentLayout.add_child(this.code);
        this.dialog.contentLayout.add_child(this.preview);
        this.dialog.setInitialKeyFocus(this.preview);
        this.dialog.connect('destroy', () => this.close());
        if (!this.dialog.open(global.get_current_time()))
            this.close();
    }

    read(size, done) {
        const stream = this.connection.get_input_stream();
        const cancel = this.cancel;
        const output = new Uint8Array(size);
        let offset = 0;
        const next = () => stream.read_bytes_async(size - offset, PRIORITY, cancel, (source, result) => {
            try {
                const bytes = source.read_bytes_finish(result).get_data();
                if (cancel.is_cancelled())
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
                if (cancel.is_cancelled())
                    return;
                if (this.waitingForDeviceCode)
                    this.disconnectGreeter();
                else
                    this.close();
            }
        });
        next();
    }

    readFrame() {
        this.read(4, header => {
            const length = new DataView(header.buffer).getUint32(0);
            if (this.deviceCodeMode && length > 0x40000000 && length <= 0x40000080) {
                this.read(length - 0x40000000, bytes => {
                    this.code.text = _('Enter this code: %s').format(String.fromCharCode(...bytes));
                    this.code.show();
                    this.readFrame();
                });
                return;
            }
            if (length > 0x80000000 && length <= 0x80000200) {
                this.read(length - 0x80000000, bytes => {
                    if (!this.waitingForDeviceCode)
                        this.origin.text = String.fromCharCode(...bytes);
                    this.readFrame();
                });
                return;
            }
            if (length !== FRAME_SIZE) {
                this.close();
                return;
            }
            this.read(FRAME_SIZE, frame => {
                if (!this.waitingForDeviceCode) {
                    this.pixels = GdkPixbuf.Pixbuf.new_from_bytes(
                        new GLib.Bytes(frame), GdkPixbuf.Colorspace.RGB, false, 8,
                        WIDTH, HEIGHT, WIDTH * 3);
                    this.preview.queue_repaint();
                }
                this.readFrame();
            });
        });
    }

    event(event) {
        if (this.waitingForDeviceCode || !this.connection)
            return Clutter.EVENT_PROPAGATE;
        const type = event.type();
        if (type === Clutter.EventType.KEY_PRESS || type === Clutter.EventType.KEY_RELEASE) {
            const symbol = event.get_key_symbol();
            // Ctrl+O opens a local file picker in Chromium. Reserve Shell's
            // cancel binding while letting FIDO prompts receive normal keys.
            if ((event.get_state() & Clutter.ModifierType.CONTROL_MASK) &&
                (symbol === Clutter.KEY_o || symbol === Clutter.KEY_O))
                return Clutter.EVENT_STOP;
            if (symbol === Clutter.KEY_Escape && !this.pixels)
                return Clutter.EVENT_PROPAGATE;
            this.send(2, Number(type === Clutter.EventType.KEY_PRESS), 0, symbol);
            return Clutter.EVENT_STOP;
        }

        const [sx, sy] = event.get_coords();
        const [ok, x, y] = this.preview.transform_stage_point(sx, sy);
        if (!ok)
            return Clutter.EVENT_PROPAGATE;
        const cx = Math.min(WIDTH - 1, Math.max(0, Math.floor(x * WIDTH / this.preview.width)));
        const cy = Math.min(HEIGHT - 1, Math.max(0, Math.floor(y * HEIGHT / this.preview.height)));
        if (type === Clutter.EventType.MOTION) {
            this.send(1, 0, cx, cy);
        } else if (type === Clutter.EventType.BUTTON_PRESS || type === Clutter.EventType.BUTTON_RELEASE) {
            const button = event.get_button();
            if (button >= 1 && button <= 3) {
                if (type === Clutter.EventType.BUTTON_PRESS)
                    this.preview.grab_key_focus();
                this.send(1, button + (type === Clutter.EventType.BUTTON_RELEASE ? 8 : 0), cx, cy);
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

    send(kind, detail, x, value) {
        const data = new Uint8Array(8);
        const view = new DataView(data.buffer);
        view.setUint8(0, kind);
        view.setUint8(1, detail);
        view.setUint16(2, x);
        view.setUint32(4, value);
        const last = this.pending[this.pending.length - 1];
        if (kind === 1 && detail === 0 && last?.[0] === kind && last[1] === detail)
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
        const cancel = this.cancel;
        if (!next || !cancel || cancel.is_cancelled())
            return;
        this.connection.get_output_stream().write_all_async(next, PRIORITY, cancel, (source, result) => {
            try {
                source.write_all_finish(result);
                if (!cancel.is_cancelled())
                    this.write();
            } catch (_) {
                if (!cancel.is_cancelled())
                    this.close();
            }
        });
    }

    disconnectGreeter() {
        this.cancel?.cancel();
        this.cancel = null;
        this.connection?.get_socket().close();
        this.connection = null;
        this.pending.length = 0;
        this.writing = false;
    }

    close() {
        if (this.closed)
            return;
        this.closed = true;
        this.clearDeviceCodeTimeout();
        if (activeBrowser === this)
            activeBrowser = null;
        for (const id of this.signals)
            this.prompt.disconnect(id);
        this.signals.length = 0;
        this.disconnectGreeter();
        this.dialog?.close();
        this.pixels = null;
    }
}
