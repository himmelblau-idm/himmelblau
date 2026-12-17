# Workspace frontend

This optional Python/GTK4 package is the entry point of the Himmelblau Workspace
Flatpak. It is not a native service installer. Use the repository's `make flatpak`
target and install the resulting package on a separate test machine.

The supervisor runs the private authentication daemon, private D-Bus, broker and
Firefox. The tasks daemon and Intune policy execution are excluded. Configuration
is generated from the selected UPN and a deliberately limited Advanced editor;
the account restriction, provider binding, paths and task settings cannot be
overridden by additional INI text. Ordinary native Himmelblau defaults remain
unchanged.

The Additional options editor accepts an optional `[global]` section with
`request_timeout`, `connection_timeout`, `cache_timeout`,
`hello_pin_min_length`, `hello_pin_retry_count`, `fido_timeout`, `debug`, and
`intune_auth_resource`. Boolean values are `true` or `false`; numeric values
are range checked. Explicit text settings override the ordinary form values.
`intune_auth_resource` selects the authentication resource audience. Intune
enrollment, management and policy execution remain disabled by `apply_policy=false`.

Each supervised executable is started through a small exec wrapper which sets
Linux's parent-death signal and checks that the supervisor is still its parent.
Normal shutdown also terminates each owned process group with a bounded grace
period. Firefox crash/forced-instance behavior still needs the packaged test.

`himmelblau-workspace-auth` implements the authentication protocol in Rust. The
Python frontend presents its JSONL `message`, `prompt`, `browser`, `browser_url`
and `complete` events. It opens the work profile only after all three explicit
completion flags (`authenticated`, `authorized`, `pin_verified`) are true.

The optional signed callback bridge is installed at
`/app/share/himmelblau-workspace/callback-extension.xpi`. If it is absent, the UI
announces the device-code fallback and opens its sign-in URL in the bundled
browser. Firefox extension signing and its content sandbox are never disabled.

The native callback host and broker frontend use the private
`HIMMELBLAU_WORKSPACE_SOCKET` control socket. Supported operations are `challenge`,
`callback`, `authenticate` and `activate`. The socket checks the caller UID and
does not return access tokens or PRTs. Broker reauthentication invokes
`himmelblau-workspace --authenticate UPN`, which asks the existing GUI to present
the conversation instead of starting a second workspace.

Run the display-independent checks on a development machine:

```sh
PYTHONPATH=src/workspace python3 -m unittest discover -s src/workspace/tests -v
```

These checks cover configuration invariants, the PIN/account gate, callback
binding, process ownership, singleton locking and profile persistence. They do
not establish Entra enrollment or Firefox extension behavior; those require the
packaged app and a test tenant on the test machine.
