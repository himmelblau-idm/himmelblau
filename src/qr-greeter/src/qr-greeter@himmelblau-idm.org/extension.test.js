/** Regression tests for the QR greeter's GNOME authentication prompt layout. */
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';

const source = readFileSync(new URL('./extension.js', import.meta.url), 'utf8');
const start = source.indexOf('            if (!this._qrVBox) {');
const end = source.indexOf('            // Clean up any previous TOTP temp file', start);
const createLayout = source.slice(start, end);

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

    insert_child_above(child, sibling) {
        const index = this.children.indexOf(sibling);
        assert.notEqual(index, -1);
        assert.equal(child.parent, null);
        child.parent = this;
        this.children.splice(index + 1, 0, child);
    }

    get_parent() {
        return this.parent;
    }

    hide() { this.visible = false; }
    show() { this.visible = true; }
}

// Verify GNOME 51's input well retains ownership of its message label.
test('QR container is attached beside the GNOME 51 message label', () => {
    const well = new Actor();
    const message = new Actor();
    well.add_child(message);
    const prompt = {_inputWell: well, _message: message};
    const context = {
        St: {BoxLayout: Actor, Widget: Actor, Label: Actor},
        Clutter: {ActorAlign: {CENTER: 1}, Orientation: {VERTICAL: 1}},
    };

    runInNewContext(`(function () { ${createLayout} })`, context).call(prompt);

    assert.equal(message.get_parent(), well);
    assert.equal(prompt._qrVBox.get_parent(), well);
    assert.equal(prompt._qrVBox.orientation, context.Clutter.Orientation.VERTICAL);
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
    const context = {
        St: {BoxLayout: Actor, Widget: Actor, Label: Actor},
        Clutter: {ActorAlign: {CENTER: 1}, Orientation: {VERTICAL: 1}},
    };

    runInNewContext(`(function () { ${createLayout} })`, context).call(prompt);

    assert.equal(prompt._qrVBox.get_parent(), well);
    assert.equal(prompt._qrContainer.get_parent(), prompt._qrVBox);
    assert.equal(prompt._qrVBox.visible, false);
});
