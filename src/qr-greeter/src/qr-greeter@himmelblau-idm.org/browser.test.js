import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';

const source = readFileSync(new URL('./browser.js', import.meta.url), 'utf8')
    .replace(/^import .*;$/gm, '').replace(/^export /gm, '');
const authorizationSocket = '/run/himmelblau-greeter/session-aaaaaaaaaaaaaaaaaaaaaaaa/ui';
const deviceCodeSocket = '/run/himmelblau-greeter/session-bbbbbbbbbbbbbbbbbbbbbbbb/ui';

function fixture() {
    const timers = new Map();
    const connections = [];
    const input = [];
    const api = runInNewContext(`
        String.prototype.format = function(value) { return this.replace('%s', value); };
        ${source}
        ({showBrowser, closeBrowser, BrowserDialog, active: () => activeBrowser})
    `, {
        _: text => text,
        Main: {sessionMode: {currentMode: 'gdm'}},
        Clutter: {KEY_Escape: 27},
        GLib: {
            timeout_add_seconds(_priority, _seconds, action) {
                timers.set(1, action);
                return 1;
            },
            source_remove(id) { timers.delete(id); },
        },
    });

    api.BrowserDialog.prototype.connectGreeter = function(path) {
        const connection = {path, closed: false};
        const output = {
            write_all_async(data, _priority, _cancel, callback) {
                input.push(Array.from(data));
                callback(this, null);
            },
            write_all_finish() {},
        };
        connections.push(connection);
        this.cancel = {cancel() {}, is_cancelled() { return false; }};
        this.connection = {
            get_socket: () => ({close() { connection.closed = true; }}),
            get_output_stream: () => output,
        };
        if (this.dialog)
            return;
        this.origin = {};
        this.code = {show() { this.visible = true; }};
        this.preview = {queue_repaint() {}, grab_key_focus() {}};
        this.dialog = {
            setButtons(buttons) { this.buttons = buttons; },
            close() { this.closed = true; },
        };
        this.setButtons();
    };
    const prompt = {connect() {}, disconnect() {}, cancel() { this.cancelled = true; }};
    return {...api, prompt, connections, input, timers};
}

test('device-code selection reconnects the existing dialog and displays the code', () => {
    const ui = fixture();
    ui.showBrowser(ui.prompt, authorizationSocket);
    const browser = ui.active();
    const dialog = browser.dialog;
    dialog.buttons[0].action();
    assert.deepEqual(ui.input, [[3, 0, 0, 0, 0, 0, 0, 0]]);

    ui.showBrowser({}, deviceCodeSocket, true);
    assert.equal(ui.connections.length, 1);
    ui.showBrowser(ui.prompt, deviceCodeSocket, true);
    assert.equal(ui.active(), browser);
    assert.equal(browser.dialog, dialog);
    assert.equal(ui.connections[0].closed, true);
    assert.equal(ui.connections[1].path, deviceCodeSocket);
    assert.equal(ui.timers.size, 0);

    const bytes = new TextEncoder().encode('ABCD-EFGH');
    const header = new Uint8Array(4);
    new DataView(header.buffer).setUint32(0, 0x40000000 + bytes.length);
    const frames = [header, bytes];
    browser.read = (_size, callback) => {
        if (frames.length)
            callback(frames.shift());
    };
    browser.readFrame();
    assert.equal(browser.code.text, 'Enter this code: ABCD-EFGH');
    assert.equal(browser.code.visible, true);

    assert.equal(dialog.buttons[0].label, 'Use another device');
    dialog.buttons[0].action();
    assert.equal(dialog.closed, true);
    assert.equal(ui.prompt.cancelled, undefined);
    assert.equal(ui.connections[1].closed, true);
});

test('a missing device-code browser falls back without cancelling GDM authentication', () => {
    const ui = fixture();
    ui.showBrowser(ui.prompt, authorizationSocket);
    const {dialog} = ui.active();
    dialog.buttons[0].action();
    ui.timers.get(1)();
    assert.equal(ui.active(), null);
    assert.equal(dialog.closed, true);
    assert.equal(ui.prompt.cancelled, undefined);
});
