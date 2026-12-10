// SPDX-License-Identifier: MPL-2.0

#[cfg(target_os = "linux")]
#[path = "greeter_browser/chromium.rs"]
mod chromium;
#[cfg(target_os = "linux")]
#[path = "greeter_browser/display.rs"]
mod display;
#[cfg(target_os = "linux")]
#[path = "greeter_browser/session.rs"]
mod session;
#[cfg(target_os = "linux")]
#[path = "greeter_browser/xlib.rs"]
mod xlib;

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = session::run() {
        // Raw DevTools messages and URLs can contain authorization credentials.
        eprintln!("Himmelblau greeter browser stopped ({:?})", error.kind());
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {}
