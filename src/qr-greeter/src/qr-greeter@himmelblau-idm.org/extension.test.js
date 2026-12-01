/** Regression tests for the QR greeter's GNOME authentication prompt layout. */
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';

const source = readFileSync(new URL('./extension.js', import.meta.url), 'utf8');
const start = source.indexOf('            if (!this._qrVBox) {');
const end = source.indexOf('            // Clean up any previous TOTP temp file', start);
const createLayout = source.slice(start, end);

const centerStart = source.indexOf('            if (shellMajorVersion < 51 && this._message) {');
const centerEnd = source.indexOf('            if (!this._qrVBox) {', centerStart);
const centerLines = source.slice(centerStart, centerEnd);

const helperStart = source.indexOf('function reserveWrappedMessageHeight');
const helperEnd = source.indexOf('\nexport default class', helperStart);
const reserveHeight = source.slice(helperStart, helperEnd);

const batchStart = source.indexOf('                    const displayMessage = displayLines.join("\\n").trim();');
const batchEnd = source.indexOf('                    return;', batchStart);
const assignBatchText = source.slice(batchStart, batchEnd);

const fidoAnchor = 'this._qrVBox.insert_child_at_index(this._fidoIcon, 0);';
const fidoAt = source.indexOf(fidoAnchor);
const fidoStart = source.lastIndexOf('if (shellMajorVersion >= 51)', fidoAt);
const fidoEnd = source.indexOf('this._qrVBox.insert_child_below(this._fidoIcon, this._message);', fidoAt);
const placeFidoIcon = source.slice(fidoStart, fidoEnd + 'this._qrVBox.insert_child_below(this._fidoIcon, this._message);'.length);

class Actor {
    constructor(props = {}) {
        Object.assign(this, props);
        this.children = [];
        this.parent = null;
        this.visible = true;
    }

    add_child(child) {
        assert.equal(child.parent, null);
        child.parent = this;
        this.children.push(child);
    }

    remove_child(child) {
        const index = this.children.indexOf(child);
        assert.notEqual(index, -1);
        this.children.splice(index, 1);
        child.parent = null;
    }

    insert_child_above(child, sibling) {
        const index = this.children.indexOf(sibling);
        assert.notEqual(index, -1);
        assert.equal(child.parent, null);
        child.parent = this;
        this.children.splice(index + 1, 0, child);
    }

    insert_child_at_index(child, index) {
        assert.equal(child.parent, null);
        child.parent = this;
        this.children.splice(index, 0, child);
    }

    insert_child_below(child, sibling) {
        const index = this.children.indexOf(sibling);
        assert.notEqual(index, -1);
        assert.equal(child.parent, null);
        child.parent = this;
        this.children.splice(index, 0, child);
    }

    get_parent() {
        return this.parent;
    }

    hide() { this.visible = false; }
    show() { this.visible = true; }
}

function runLayout(prompt, shellMajorVersion) {
    const context = {
        shellMajorVersion,
        St: {BoxLayout: Actor, Widget: Actor, Label: Actor},
        Clutter: {ActorAlign: {CENTER: 1}, Orientation: {VERTICAL: 1}},
    };
    runInNewContext(`(function () { ${createLayout} })`, context).call(prompt);
    return context;
}

function messageInWell() {
    const well = new Actor();
    const message = new Actor();
    well.add_child(message);
    return {well, message, prompt: {_inputWell: well, _message: message}};
}

// Verify GNOME 51's input well retains ownership of its message label.
test('QR container is attached beside the GNOME 51 message label', () => {
    const {well, message, prompt} = messageInWell();
    const context = runLayout(prompt, 51);

    assert.equal(message.get_parent(), well);
    assert.equal(prompt._qrVBox.get_parent(), well);
    assert.equal(prompt._qrVBox.orientation, context.Clutter.Orientation.VERTICAL);
    assert.equal(prompt._qrVBox.vertical, undefined);
    assert.equal(prompt._qrVBox.style_class, 'qr-vbox qr-vbox-detached');
    assert.deepEqual(well.children, [message, prompt._qrVBox]);
    assert.equal(prompt._qrContainer.get_parent(), prompt._qrVBox);
    assert.equal(prompt._qrLabel.get_parent(), prompt._qrVBox);
    assert.equal(prompt._qrVBox.visible, false);
    assert.equal(message.visible, true);
});

// Verify QR layout initialization works even when GNOME's label is temporarily unparented.
test('QR container initializes when the message label has no parent', () => {
    const well = new Actor();
    const prompt = {_inputWell: well, _message: new Actor()};

    runLayout(prompt, 51);

    assert.equal(prompt._qrVBox.get_parent(), well);
    assert.equal(prompt._qrContainer.get_parent(), prompt._qrVBox);
    assert.equal(prompt._qrVBox.visible, false);
    assert.equal(prompt._qrVBox.orientation, 1);
    assert.equal(prompt._qrVBox.vertical, undefined);
});

test('Shell 45-47 QR box uses vertical and keeps the message inside it', () => {
    const {well, message, prompt} = messageInWell();
    runLayout(prompt, 47);

    assert.equal(prompt._qrVBox.vertical, true);
    assert.equal(prompt._qrVBox.orientation, undefined);
    assert.equal(prompt._qrVBox.style_class, 'qr-vbox');
    assert.equal(message.get_parent(), prompt._qrVBox);
    assert.equal(prompt._qrVBox.get_parent(), well);
    assert.equal(prompt._qrVBox.children[0], message);
    assert.equal(prompt._qrVBox.visible, true);
    assert.deepEqual(well.children, [prompt._qrVBox]);
});

test('Shell 48-50 use orientation without leaving the previous message layout', () => {
    const {well, message, prompt} = messageInWell();
    const context = runLayout(prompt, 48);

    assert.equal(prompt._qrVBox.orientation, context.Clutter.Orientation.VERTICAL);
    assert.equal(prompt._qrVBox.vertical, undefined);
    assert.equal(prompt._qrVBox.style_class, 'qr-vbox');
    assert.equal(message.get_parent(), prompt._qrVBox);
    assert.equal(prompt._qrVBox.get_parent(), well);
    assert.equal(prompt._qrVBox.visible, true);
});

test('wrapped lines stay centered only before Shell 51', () => {
    function center(shellMajorVersion) {
        const message = {
            clutter_text: {
                line_wrap: false,
                alignment: null,
                set_line_alignment(value) { this.alignment = value; },
            },
            width: 0,
            x_expand: true,
            x_align: 0,
            set_width(value) { this.width = value; },
            set_x_expand(value) { this.x_expand = value; },
            set_x_align(value) { this.x_align = value; },
        };
        runInNewContext(`(function () { ${centerLines} })`, {
            shellMajorVersion,
            Pango: {Alignment: {CENTER: 2}},
            Clutter: {ActorAlign: {CENTER: 1}},
        }).call({_message: message});
        return message;
    }

    const older = center(46);
    assert.equal(older.clutter_text.line_wrap, true);
    assert.equal(older.clutter_text.alignment, 2);
    assert.equal(older.width, -1);
    assert.equal(older.x_expand, false);
    assert.equal(older.x_align, 1);

    const shell51 = center(51);
    assert.equal(shell51.clutter_text.line_wrap, false);
    assert.equal(shell51.clutter_text.alignment, null);
    assert.equal(shell51.width, 0);
    assert.equal(shell51.x_expand, true);
});

test('FIDO icon stays above the message before Shell 51 and leads the QR box on 51', () => {
    function place(shellMajorVersion) {
        const vbox = new Actor();
        const message = new Actor();
        const icon = new Actor();
        if (shellMajorVersion < 51)
            vbox.add_child(message);
        else
            vbox.add_child(new Actor());
        const prompt = {_qrVBox: vbox, _message: message, _fidoIcon: icon};
        runInNewContext(`(function () { ${placeFidoIcon} })`, {shellMajorVersion}).call(prompt);
        return {vbox, message, icon};
    }

    const older = place(47);
    assert.deepEqual(older.vbox.children, [older.icon, older.message]);

    const shell51 = place(51);
    assert.equal(shell51.vbox.children[0], shell51.icon);
    assert.equal(shell51.message.get_parent(), null);
});

function heightLabel(preferred) {
    return {
        text: '',
        height: null,
        width: 240,
        measured: 0,
        get_width() { return this.width; },
        set_height(value) { this.height = value; },
        get_preferred_height(width) {
            assert.equal(width, this.width);
            this.measured += 1;
            return [0, preferred[this.text]];
        },
    };
}

test('Shell 51 fixed height matches the latest message text', () => {
    const finalText = 'Open the authenticator\nand approve the sign-in request\nbefore the code expires';
    const label = heightLabel({
        'Insert key': 18,
        [finalText]: 54,
    });
    const reserve = runInNewContext(`(${reserveHeight})`, {shellMajorVersion: 51});

    label.text = 'Insert key';
    reserve(label, label.text);
    assert.equal(label.height, 18);

    label.text = finalText;
    reserve(label, label.text);
    assert.equal(label.height, 54);
    assert.equal(label.measured, 2);
});

test('Shell 45-50 do not pin message height', () => {
    let calls = 0;
    const label = {
        set_height() { calls += 1; },
        get_width() { throw new Error('width should not be read'); },
        get_preferred_height() { throw new Error('height should not be measured'); },
    };
    const reserve = runInNewContext(`(${reserveHeight})`, {shellMajorVersion: 47});
    reserve(label, 'Insert key');
    assert.equal(calls, 0);
});

test('batched instructions remeasure height after the final text is assigned', () => {
    const displayLines = [
        'Open the authenticator',
        'and approve the sign-in request',
        'before the code expires',
    ];
    const finalText = displayLines.join('\n');
    const label = heightLabel({
        'Insert key': 18,
        [finalText]: 54,
    });
    const prompt = {_message: label};
    const seen = [];
    runInNewContext(`
        ${reserveHeight}
        (function () {
            this._message.text = 'Insert key';
            reserveWrappedMessageHeight(this._message, this._message.text);
            ${assignBatchText}
        })
    `, {
        shellMajorVersion: 51,
        displayLines,
        styleClass: 'login-dialog-message-hint',
        origSetMessage: {
            call(target, text) {
                assert.equal(target, prompt);
                seen.push(target._message.text);
                target._message.text = text;
            },
        },
    }).call(prompt);

    assert.deepEqual(seen, ['Insert key']);
    assert.equal(label.text, finalText);
    assert.equal(label.height, 54);
});
