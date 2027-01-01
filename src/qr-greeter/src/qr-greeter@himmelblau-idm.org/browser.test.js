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
    ModifierType: {SHIFT_MASK: 1, CONTROL_MASK: 4, MOD1_MASK: 8, MOD5_MASK: 128},
    KEY_Escape: 0xff1b, KEY_F1: 0xffbe, KEY_F6: 0xffc3, KEY_F12: 0xffc9, KEY_F35: 0xffe0,
    KEY_a: 0x61, KEY_C: 0x43, KEY_t: 0x74, KEY_V: 0x56, KEY_z: 0x7a, KEY_Delete: 0xffff,
    KEY_Left: 0xff51, KEY_Return: 0xff0d, KEY_Tab: 0xff09,
    keysym_to_unicode: symbol => ({0x06c6: 0x0444, 0x06f1: 0x042f})[symbol] ?? 0,
};
const {BrowserDialog, frameBounds, size} = runInNewContext(
    source + '\n;({BrowserDialog, frameBounds, size: FRAME_SIZE});',
    {
        Clutter,
        Config: {PACKAGE_VERSION: '46'},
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

test('legacy Unicode fallback restricts editing keys to non-Latin letters', () => {
    const legacy = runInNewContext(source + '\n;browserKeySymbol;', {
        Clutter: {...Clutter, keysym_to_unicode: symbol => symbol},
        Config: {PACKAGE_VERSION: '40'},
        SyntaxError,
        RegExp: function () { throw new SyntaxError('unsupported Unicode property'); },
        GLib: {
            UnicodeScript: {LATIN: 1},
            unichar_isalpha: c => /\p{Letter}/u.test(c),
            unichar_get_script: c => /\p{Script=Latin}/u.test(c) ? 1 : 2,
        },
    });
    const ctrl = Clutter.ModifierType.CONTROL_MASK;
    assert.equal(legacy(0x0444, ctrl, 38), Clutter.KEY_a);
    assert.equal(legacy(0x0444, ctrl, 28), null);
    assert.equal(legacy(0x00e9, ctrl, 38), null);
    assert.equal(legacy(0x0021, ctrl, 38), null);
});

test('vertical layout uses the supported property on legacy and current Shell', () => {
    const vertical = Symbol('vertical');
    const evaluate = version => runInNewContext(source + '\n;verticalLayout;', {
        Clutter: {...Clutter, Orientation: {VERTICAL: vertical}},
        Config: {PACKAGE_VERSION: version},
        GLib: {},
    });
    assert.equal(evaluate('46').vertical, true);
    assert.equal(evaluate('48.1').orientation, vertical);
    assert.equal(evaluate('51').orientation, vertical);
    assert.equal(Object.hasOwn(evaluate('51'), 'vertical'), false);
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
    const pointer = (type, cx, cy, button = 1) => ({
        type: () => type,
        get_coords: () => [cx + 30, cy + 80],
        get_button: () => button,
    });
    assert.equal(dialog.event(pointer(events.BUTTON_PRESS, x - 1, y)), false);
    assert.equal(dialog.event(pointer(events.MOTION, x + 400.5 * scale, y + 280.5 * scale)), true);
    assert.equal(dialog.event(pointer(events.BUTTON_PRESS, x + scale / 2, y + scale / 2)), true);
    assert.equal(dialog.event(pointer(events.BUTTON_RELEASE, x - 1, y - 1)), true);
    assert.equal(dialog.event(pointer(events.BUTTON_PRESS, x + 1, y + 1, 3)), true);
    assert.equal(dialog.event(pointer(events.BUTTON_RELEASE, x + 1, y + 1, 3)), true);
    assert.deepEqual(sent, [[1, 0, 400, 280], [1, 1, 0, 0], [1, 9, 0, 0]]);
});

test('a navigation hides old pixels and releases held inputs before updating the origin', () => {
    const dialog = Object.create(BrowserDialog.prototype);
    const sent = [];
    dialog.preview = {opacity: 255};
    dialog.pixels = {};
    dialog.dialog = {accessible_name: 'Organization sign-in'};
    dialog.origin = {text: 'login.example'};
    dialog.lock = {visible: true};
    dialog.loading = {show() { this.visible = true; }};
    dialog.pressedKeys = new Map([[38, Clutter.KEY_a]]);
    dialog.pressedButtons = new Set([1]);
    dialog.cancel = {is_cancelled: () => false};
    dialog.send = (...args) => sent.push(args);
    dialog.beginNavigation();
    assert.equal(dialog.preview.opacity, 0);
    assert.equal(dialog.pixels, null);
    assert.equal(dialog.origin.text, 'Organization sign-in');
    assert.equal(dialog.lock.visible, false);
    assert.equal(dialog.loading.visible, true);
    assert.deepEqual(sent, [[2, 0, 0, Clutter.KEY_a], [1, 9, 0, 0]]);

    dialog.updateOrigin('https://other.example');
    assert.equal(dialog.origin.text, 'other.example');
    assert.equal(dialog.preview.opacity, 0);
});

test('Escape cancels through the native dialog while opening and goes to Chromium once ready', () => {
    const dialog = Object.create(BrowserDialog.prototype);
    const sent = [];
    dialog.send = (...message) => sent.push(message);
    dialog.pressedKeys = new Map();
    const escape = {
        type: () => events.KEY_PRESS,
        get_key_code: () => 9,
        get_key_symbol: () => Clutter.KEY_Escape,
        get_state: () => 0,
    };
    dialog.loading = {visible: true};
    assert.equal(dialog.event(escape), false);
    assert.deepEqual(sent, []);
    dialog.loading.visible = false;
    assert.equal(dialog.event(escape), true);
    assert.deepEqual(sent, [[2, 1, 0, Clutter.KEY_Escape]]);
});

test('browser shortcuts are blocked while text editing and security-key controls work', () => {
    const dialog = Object.create(BrowserDialog.prototype);
    const sent = [];
    dialog.send = (...message) => sent.push(message);
    dialog.pressedKeys = new Map();
    dialog.cancel = {is_cancelled: () => false};
    const input = (type, symbol, state, code) => dialog.event({
        type: () => type,
        get_key_symbol: () => symbol,
        get_state: () => state,
        get_key_code: () => code,
    });
    const {CONTROL_MASK, SHIFT_MASK, MOD1_MASK, MOD5_MASK} = Clutter.ModifierType;
    for (const [symbol, modifier] of [
        [Clutter.KEY_t, CONTROL_MASK], [Clutter.KEY_Left, MOD1_MASK], [Clutter.KEY_F12, 0],
        [Clutter.KEY_C, CONTROL_MASK | SHIFT_MASK], [Clutter.KEY_Delete, CONTROL_MASK | SHIFT_MASK],
        [Clutter.KEY_Escape, SHIFT_MASK],
    ]) {
        input(events.KEY_PRESS, symbol, modifier, 10);
        input(events.KEY_RELEASE, symbol, modifier, 10);
    }
    assert.deepEqual(sent, []);
    const euro = 0x010020ac;
    for (const [symbol, modifier, release] of [
        [Clutter.KEY_a, CONTROL_MASK, Clutter.KEY_a],
        [Clutter.KEY_V, CONTROL_MASK | SHIFT_MASK, Clutter.KEY_V],
        [euro, MOD5_MASK, 0x35],
        [Clutter.KEY_Return, 0, Clutter.KEY_Return],
        [Clutter.KEY_Tab, 0, Clutter.KEY_Tab],
    ]) {
        input(events.KEY_PRESS, symbol, modifier, 10);
        input(events.KEY_RELEASE, release, 0, 10);
    }
    input(events.KEY_PRESS, Clutter.KEY_Escape, 0, 9);
    dialog.releaseKeys();
    const allowed = [Clutter.KEY_a, Clutter.KEY_V, euro, Clutter.KEY_Return, Clutter.KEY_Tab, Clutter.KEY_Escape];
    assert.deepEqual(sent, allowed.flatMap(key => [[2, 1, 0, key], [2, 0, 0, key]]));

    sent.length = 0;
    const cyrillicEf = 0x06c6;
    input(events.KEY_PRESS, cyrillicEf, 0, 38);
    input(events.KEY_RELEASE, cyrillicEf, 0, 38);
    input(events.KEY_PRESS, cyrillicEf, CONTROL_MASK, 38);
    input(events.KEY_RELEASE, cyrillicEf, 0, 38);
    input(events.KEY_PRESS, cyrillicEf, CONTROL_MASK, 28);
    input(events.KEY_RELEASE, cyrillicEf, 0, 28);
    input(events.KEY_PRESS, cyrillicEf, CONTROL_MASK | SHIFT_MASK, 38);
    input(events.KEY_RELEASE, cyrillicEf, 0, 38);
    const cyrillicYaUpper = 0x06f1;
    input(events.KEY_PRESS, cyrillicYaUpper, CONTROL_MASK | SHIFT_MASK, 52);
    input(events.KEY_RELEASE, cyrillicYaUpper, 0, 52);
    assert.deepEqual(sent, [cyrillicEf, Clutter.KEY_a, Clutter.KEY_z]
        .flatMap(key => [[2, 1, 0, key], [2, 0, 0, key]]));
});
