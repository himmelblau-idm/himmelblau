// SPDX-License-Identifier: MPL-2.0

import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';

const source = readFileSync(new URL('./browser.js', import.meta.url), 'utf8')
    .replace(/^import .+;$/gm, '')
    .replace(/^export /gm, '');
const events = {
    KEY_PRESS: 1, KEY_RELEASE: 2, MOTION: 3, BUTTON_PRESS: 4, BUTTON_RELEASE: 5,
};
const Clutter = {
    EventType: events, EVENT_STOP: true, EVENT_PROPAGATE: false,
    ModifierType: {CONTROL_MASK: 4}, KEY_Escape: 0xff1b, KEY_F6: 0xffc3,
};
const {BrowserDialog, frameBounds, size} = runInNewContext(
    source + '\n;({BrowserDialog, frameBounds, size: FRAME_SIZE});',
    {
        Clutter,
        GLib: {
            Bytes: class { constructor(frame) { this.frame = frame; } },
            UriFlags: {NONE: 0},
            Uri: {parse(value) {
                const url = new URL(value);
                return {
                    get_scheme: () => url.protocol.slice(0, -1),
                    get_host: () => url.hostname,
                    get_userinfo: () => url.username || url.password,
                    get_path: () => url.pathname,
                    get_query: () => url.search || null,
                    get_fragment: () => url.hash || null,
                };
            }},
        },
        GdkPixbuf: {Colorspace: {RGB: 0}, Pixbuf: {new_from_bytes: bytes => bytes.frame}},
    });

test('the origin and blank frames do not reveal the browser', () => {
    const dialog = Object.create(BrowserDialog.prototype);
    const origin = Buffer.from('https://login.example:8443');
    const header = length => {
        const bytes = new Uint8Array(4);
        new DataView(bytes.buffer).setUint32(0, length);
        return bytes;
    };
    const blank = new Uint8Array(size).fill(255);
    const painted = blank.slice();
    painted[3] = 0;
    dialog.origin = {};
    dialog.lock = {};
    let repaints = 0;
    dialog.preview = {queue_repaint: () => repaints++};
    dialog.close = () => assert.fail('valid frames closed the socket');
    const packets = [header(0x80000000 + origin.length), origin, header(size), blank];
    dialog.read = (_length, next) => {
        if (packets.length)
            next(packets.shift());
    };
    dialog.readFrame();
    assert.equal(dialog.origin.text, 'login.example:8443');
    assert.equal(dialog.lock.visible, true);
    assert.equal(repaints, 0);

    packets.push(header(size), painted);
    dialog.readFrame();
    assert.equal(dialog.pixels, painted);
    assert.equal(repaints, 1);
    dialog.updateOrigin('http://another.example');
    assert.equal(dialog.origin.text, 'http://another.example');
    assert.equal(dialog.lock.visible, false);
    assert.throws(() => dialog.updateOrigin('https://login.example/path'));
});

test('scaled browser input respects the painted bounds and releases a drag in the margin', () => {
    const dialog = Object.create(BrowserDialog.prototype);
    const sent = [];
    dialog.pressedButtons = new Set();
    dialog.unit = 2;
    dialog.preview = {
        width: 532, height: 362,
        transform_stage_point: (x, y) => [true, x - 30, y - 80],
        grab_key_focus() {},
    };
    dialog.send = (...message) => sent.push(message);
    const {x, y, scale} = frameBounds(dialog.preview.width, dialog.preview.height, dialog.unit);
    const pointer = (type, cx, cy) => ({
        type: () => type,
        get_coords: () => [cx + 30, cy + 80],
        get_button: () => 1,
    });
    assert.equal(dialog.event(pointer(events.BUTTON_PRESS, x - 1, y)), false);
    assert.equal(dialog.event(pointer(events.MOTION, x + 400.5 * scale, y + 280.5 * scale)), true);
    assert.equal(dialog.event(pointer(events.BUTTON_PRESS, x + scale / 2, y + scale / 2)), true);
    assert.equal(dialog.event(pointer(events.BUTTON_RELEASE, x - 1, y - 1)), true);
    assert.deepEqual(sent, [[1, 0, 400, 280], [1, 1, 0, 0], [1, 9, 0, 0]]);
});

test('Escape cancels through the native dialog while opening and goes to Chromium once ready', () => {
    const dialog = Object.create(BrowserDialog.prototype);
    const sent = [];
    dialog.send = (...message) => sent.push(message);
    const escape = {
        type: () => events.KEY_PRESS,
        get_key_symbol: () => Clutter.KEY_Escape,
        get_state: () => 0,
    };
    dialog.loading = {};
    assert.equal(dialog.event(escape), false);
    assert.deepEqual(sent, []);
    dialog.loading = null;
    assert.equal(dialog.event(escape), true);
    assert.deepEqual(sent, [[2, 1, 0, Clutter.KEY_Escape]]);
});
