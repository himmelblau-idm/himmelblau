#!/usr/bin/env python3
"""
Transpile GNOME 45+ ESM extension.js to GNOME 40-44 legacy format.

This script converts modern ES module syntax to the legacy GJS import system
used in GNOME Shell 44 and earlier.
"""

import re
import sys
import os
from pathlib import Path


def transpile_extension(source: str) -> str:
    """Convert extension.js from ESM to legacy format."""

    # Replace console.log/error with log() for legacy GJS compatibility
    source = re.sub(r'console\.log\(', 'log(', source)
    source = re.sub(r'console\.error\(', 'log(', source)

    lines = source.split('\n')
    output_lines = []

    # Track imports we need to add at the top
    gi_imports = []
    shell_imports = []
    local_imports = []

    skip_next_lines = 0
    in_class = False
    class_indent = 0
    enable_body = []
    disable_body = []
    current_method = None
    method_indent = 0
    brace_depth = 0

    for i, line in enumerate(lines):
        if skip_next_lines > 0:
            skip_next_lines -= 1
            continue

        # Convert GI imports: import X from 'gi://X' -> const X = imports.gi.X;
        gi_match = re.match(r"import\s+(\w+)\s+from\s+'gi://(\w+)';?", line)
        if gi_match:
            var_name, module_name = gi_match.groups()
            gi_imports.append(f"const {var_name} = imports.gi.{module_name};")
            continue

        # Skip Extension import (not needed in legacy)
        if "from 'resource:///org/gnome/shell/extensions/extension.js'" in line:
            continue

        # Convert shell imports: import * as X from 'resource:///org/gnome/shell/...'
        shell_match = re.match(
            r"import\s+\*\s+as\s+(\w+)\s+from\s+'resource:///org/gnome/shell/(.+?)\.js';?",
            line
        )
        if shell_match:
            var_name, path = shell_match.groups()
            # Convert path: gdm/authPrompt -> gdm.authPrompt
            import_path = path.replace('/', '.')
            shell_imports.append(f"const {var_name} = imports.{import_path};")
            continue

        # Convert local imports: import { X, Y } from './module.js'
        local_match = re.match(
            r"import\s+\{\s*(.+?)\s*\}\s+from\s+'\.\/(\w+)\.js';?",
            line
        )
        if local_match:
            imports, module_name = local_match.groups()
            import_vars = [v.strip() for v in imports.split(',')]
            # We'll handle this specially - qrcodegen exports to a global
            local_imports.append(
                f"const Me = imports.misc.extensionUtils.getCurrentExtension();"
            )
            for var in import_vars:
                local_imports.append(f"const {var} = Me.imports.{module_name}.{var};")
            continue

        # Detect class definition
        if re.match(r'export\s+default\s+class\s+\w+\s+extends\s+Extension\s*\{', line):
            in_class = True
            class_indent = len(line) - len(line.lstrip())
            continue

        if in_class:
            # Detect enable() method
            enable_match = re.match(r'(\s*)enable\s*\(\s*\)\s*\{', line)
            if enable_match:
                current_method = 'enable'
                method_indent = len(enable_match.group(1))
                brace_depth = 1
                continue

            # Detect disable() method
            disable_match = re.match(r'(\s*)disable\s*\(\s*\)\s*\{', line)
            if disable_match:
                current_method = 'disable'
                method_indent = len(disable_match.group(1))
                brace_depth = 1
                continue

            # Track method body
            if current_method:
                # Count braces to track method end
                brace_depth += line.count('{') - line.count('}')

                if brace_depth <= 0:
                    current_method = None
                    continue

                # Add line to appropriate method body
                # Remove one level of indentation
                stripped = line
                if len(line) > method_indent + 4:
                    stripped = line[4:]  # Remove 4 spaces of indentation

                if current_method == 'enable':
                    enable_body.append(stripped)
                elif current_method == 'disable':
                    disable_body.append(stripped)
                continue

            # End of class
            if line.strip() == '}' and not current_method:
                in_class = False
                continue

            continue

        # Keep other lines as-is
        output_lines.append(line)

    # Build the output file
    result = []

    # Add legacy imports at the top
    result.append("// GNOME 40-44 Legacy Format (auto-generated)")
    result.append("// Do not edit - modify extension.js and run transpile-legacy.py")
    result.append("")

    for imp in gi_imports:
        result.append(imp)

    if shell_imports:
        result.append("")
        for imp in shell_imports:
            result.append(imp)

    if local_imports:
        result.append("")
        # Deduplicate Me import
        seen = set()
        for imp in local_imports:
            if imp not in seen:
                result.append(imp)
                seen.add(imp)

    result.append("")

    # Add the rest of the module-level code
    for line in output_lines:
        result.append(line)

    # Add state variable for the extension
    result.append("")
    result.append("// Extension state")
    result.append("let _originalSetMessage = null;")
    result.append("")

    # Add enable function
    result.append("function enable() {")
    for line in enable_body:
        # Replace this._originalSetMessage with _originalSetMessage
        line = line.replace('this._originalSetMessage', '_originalSetMessage')
        result.append(line)
    result.append("}")
    result.append("")

    # Add disable function
    result.append("function disable() {")
    for line in disable_body:
        line = line.replace('this._originalSetMessage', '_originalSetMessage')
        result.append(line)
    result.append("}")

    return '\n'.join(result)

def transpile_qrselection(source: str) -> str:
    """Convert qrselection.js from ESM exports to legacy format."""

    lines = source.split('\n')
    output_lines = []

    for line in lines:
        # Remove ESM export lines
        if line.startswith('export {'):
            continue
        if line.startswith('export function'):
            line = line.replace('export function', 'function')
        if line.startswith('const'):
            line = line.replace('const', 'var')
        output_lines.append(line)

    return '\n'.join(output_lines)


def transpile_qrcodegen(source: str) -> str:
    """Convert qrcodegen.js from ESM exports to legacy format."""

    lines = source.split('\n')
    output_lines = []

    for line in lines:
        # Remove ESM export lines
        if line.startswith('export const'):
            continue
        output_lines.append(line)

    # Add legacy-compatible exports
    output_lines.append("")
    output_lines.append("// Legacy exports for GNOME 40-44")
    output_lines.append("var QrCode = qrcodegen.QrCode;")
    output_lines.append("var Ecc = qrcodegen.QrCode.Ecc;")

    return '\n'.join(output_lines)


def transpile_qr_selection(source: str) -> str:
    """Convert qr-selection.js from ESM exports to legacy format."""

    lines = source.split('\n')
    output_lines = []

    for line in lines:
        if line.startswith('export function '):
            output_lines.append(line.replace('export ', '', 1))
            continue

        if line.strip().startswith('export {'):
            continue

        if line.startswith('const URL_RE '):
            output_lines.append(line.replace('const ', 'var ', 1))
            continue

        output_lines.append(line)

    return '\n'.join(output_lines)


def main():
    script_dir = Path(__file__).parent
    src_dir = script_dir.parent / "src" / "qr-greeter@himmelblau-idm.org"

    # Output to ./target/release/qr-greeter-legacy/ to avoid polluting source tree
    # and to match cargo-deb expected paths
    project_root = script_dir.parent.parent.parent
    legacy_dir = project_root / "target" / "release" / "qr-greeter-legacy" / "qr-greeter@himmelblau-idm.org"

    # Create legacy directory if it doesn't exist
    legacy_dir.mkdir(parents=True, exist_ok=True)

    # Transpile extension.js
    extension_src = src_dir / "extension.js"
    extension_dst = legacy_dir / "extension.js"

    print(f"Transpiling {extension_src} -> {extension_dst}")
    with open(extension_src, 'r') as f:
        source = f.read()

    transpiled = transpile_extension(source)
    with open(extension_dst, 'w') as f:
        f.write(transpiled)

    # Transpile qrselection.js
    qrselection_src = src_dir / "qrselection.js"
    qrselection_dst = legacy_dir / "qrselection.js"
    print(f"Transpiling {qrselection_src} -> {qrselection_dst}")
    with open(qrselection_src, 'r') as f:
        source = f.read()
    transpiled = transpile_qrselection(source)
    with open(qrselection_dst, 'w') as f:
        f.write(transpiled)

    # Enrollment QR rendering uses the same legacy exports as other helpers.
    enrollment_src = src_dir / "enrollmentqr.js"
    enrollment = enrollment_src.read_text().replace(
        "import { QrCode, Ecc } from './qrcodegen.js';",
        "const Me = imports.misc.extensionUtils.getCurrentExtension();\n"
        "const QrCode = Me.imports.qrcodegen.QrCode;\n"
        "const Ecc = Me.imports.qrcodegen.Ecc;",
    ).replace("export function ", "function ")
    (legacy_dir / "enrollmentqr.js").write_text(enrollment)

    browser = (src_dir / "browser.js").read_text().replace("Gdk?version=4.0", "Gdk?version=3.0")
    browser = browser.replace("import Cairo from 'cairo';", "const Cairo = imports.cairo;")
    browser = re.sub(
        r"import (\w+) from 'gi://(\w+)(?:\?version=([0-9.]+))?';",
        lambda m: (f"imports.gi.versions.{m[2]} = '{m[3]}';\n" if m[3] else "")
        + f"const {m[1]} = imports.gi.{m[2]};",
        browser,
    )
    browser = re.sub(
        r"import \* as (\w+) from 'resource:///org/gnome/shell/(ui|misc)/(\w+)\.js';",
        lambda m: f"const {m[1]} = imports.{m[2]}.{m[3]};",
        browser,
    )
    (legacy_dir / "browser.js").write_text(browser.replace("export function ", "function "))

    # Transpile qrcodegen.js
    qrcodegen_src = src_dir / "qrcodegen.js"
    qrcodegen_dst = legacy_dir / "qrcodegen.js"

    print(f"Transpiling {qrcodegen_src} -> {qrcodegen_dst}")
    with open(qrcodegen_src, 'r') as f:
        source = f.read()

    transpiled = transpile_qrcodegen(source)
    with open(qrcodegen_dst, 'w') as f:
        f.write(transpiled)

    # Transpile qr-selection.js
    qr_selection_src = src_dir / "qrselection.js"
    qr_selection_dst = legacy_dir / "qrselection.js"

    print(f"Transpiling {qr_selection_src} -> {qr_selection_dst}")
    with open(qr_selection_src, 'r') as f:
        source = f.read()

    transpiled = transpile_qr_selection(source)
    with open(qr_selection_dst, 'w') as f:
        f.write(transpiled)

    # Copy static assets (no changes needed)
    import shutil
    css_src = src_dir / "stylesheet.css"
    css_dst = legacy_dir / "stylesheet.css"
    print(f"Copying {css_src} -> {css_dst}")
    shutil.copy(css_src, css_dst)

    for pattern in ("*.svg", "*.png"):
        for asset in src_dir.glob(pattern):
            asset_dst = legacy_dir / asset.name
            print(f"Copying {asset} -> {asset_dst}")
            shutil.copy(asset, asset_dst)

    # Create legacy metadata.json
    metadata_dst = legacy_dir / "metadata.json"
    print(f"Creating {metadata_dst}")
    metadata = """{
  "uuid": "qr-greeter@himmelblau-idm.org",
  "name": "Himmelblau QR Greeter",
  "description": "Shows organization browser sign-in and device authorization QR codes in GNOME.",
  "version": 1,
  "shell-version": ["40", "41", "42", "43", "44"],
  "session-modes": ["gdm"],
  "donations": { "opencollective" : "himmelblau" }
}
"""
    with open(metadata_dst, 'w') as f:
        f.write(metadata)

    print("Done!")
    print(f"Legacy extension created in: {legacy_dir}")


if __name__ == "__main__":
    main()
