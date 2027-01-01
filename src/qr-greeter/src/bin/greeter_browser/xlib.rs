// SPDX-License-Identifier: MPL-2.0

//! Bind the system X11 and XTEST libraries used by the private Xvfb display.

use greeter_browser::{HEIGHT, WIDTH};
use libc::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};
use libloading::Library;
use std::io;
use std::mem::MaybeUninit;
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::OnceLock;

type DisplayHandle = c_void;
pub type Window = c_ulong;
type KeySym = c_ulong;

// Xlib's XImage through the end of its pixel-format fields. The function
// table and other trailing fields stay inside Xlib.
#[repr(C)]
struct ImageHeader {
    width: c_int,
    height: c_int,
    xoffset: c_int,
    format: c_int,
    data: *const u8,
    byte_order: c_int,
    bitmap_unit: c_int,
    bitmap_bit_order: c_int,
    bitmap_pad: c_int,
    depth: c_int,
    bytes_per_line: c_int,
    bits_per_pixel: c_int,
    red_mask: c_ulong,
    green_mask: c_ulong,
    blue_mask: c_ulong,
}

#[repr(C)]
struct WindowAttributes {
    x: c_int,
    y: c_int,
    width: c_int,
    height: c_int,
    border_width: c_int,
    depth: c_int,
    visual: *mut c_void,
    root: Window,
    class: c_int,
    bit_gravity: c_int,
    win_gravity: c_int,
    backing_store: c_int,
    backing_planes: c_ulong,
    backing_pixel: c_ulong,
    save_under: c_int,
    colormap: c_ulong,
    map_installed: c_int,
    map_state: c_int,
    all_event_masks: c_long,
    your_event_mask: c_long,
    do_not_propagate_mask: c_long,
    override_redirect: c_int,
    screen: *mut c_void,
}

#[repr(C)]
struct TextProperty {
    value: *mut c_uchar,
    encoding: c_ulong,
    format: c_int,
    count: c_ulong,
}

impl WindowAttributes {
    fn visible(&self) -> bool {
        const INPUT_OUTPUT: c_int = 1;
        const IS_VIEWABLE: c_int = 2;
        self.class == INPUT_OUTPUT && self.map_state == IS_VIEWABLE
    }

    fn overlaps(&self, width: u16, height: u16) -> bool {
        self.visible()
            && self.x - self.border_width < i32::from(width)
            && self.y - self.border_width < i32::from(height)
            && self.x + self.width + self.border_width > 0
            && self.y + self.height + self.border_width > 0
    }
}

macro_rules! functions {
    ($x11:ident, $xtest:ident; $($name:ident : $library:ident :: $symbol:ident => ($($argument:ty),*) -> $result:ty),+ $(,)?) => {
        struct Xlib {
            _x11: Library,
            _xtest: Library,
            $($name: unsafe extern "C" fn($($argument),*) -> $result,)+
        }

        impl Xlib {
            fn load() -> io::Result<Self> {
                // SAFETY: Load the operating system's X11 client libraries by
                // their versioned sonames. The service supplies a clean loader
                // environment and does not load libraries from the browser profile.
                unsafe {
                    let $x11 = Library::new("libX11.so.6").map_err(x11_error)?;
                    let $xtest = Library::new("libXtst.so.6").map_err(x11_error)?;
                    Ok(Self {
                        // SAFETY: These names and types match the system headers.
                        $($name: *$library.get(concat!(stringify!($symbol), "\0").as_bytes())
                            .map_err(x11_error)?,)+
                        _x11: $x11,
                        _xtest: $xtest,
                    })
                }
            }
        }
    };
}

functions! {
    x11, xtest;
    init_threads: x11::XInitThreads => () -> c_int,
    open_display: x11::XOpenDisplay => (*const c_char) -> *mut DisplayHandle,
    close_display: x11::XCloseDisplay => (*mut DisplayHandle) -> c_int,
    root_window: x11::XDefaultRootWindow => (*mut DisplayHandle) -> Window,
    grab_server: x11::XGrabServer => (*mut DisplayHandle) -> c_int,
    ungrab_server: x11::XUngrabServer => (*mut DisplayHandle) -> c_int,
    query_tree: x11::XQueryTree => (*mut DisplayHandle, Window, *mut Window, *mut Window, *mut *mut Window, *mut c_uint) -> c_int,
    attributes: x11::XGetWindowAttributes => (*mut DisplayHandle, Window, *mut WindowAttributes) -> c_int,
    window_name: x11::XGetWMName => (*mut DisplayHandle, Window, *mut TextProperty) -> c_int,
    transient_for: x11::XGetTransientForHint => (*mut DisplayHandle, Window, *mut Window) -> c_int,
    get_image: x11::XGetImage => (*mut DisplayHandle, Window, c_int, c_int, c_uint, c_uint, c_ulong, c_int) -> *mut ImageHeader,
    destroy_image: x11::XDestroyImage => (*mut ImageHeader) -> c_int,
    keycodes: x11::XDisplayKeycodes => (*mut DisplayHandle, *mut c_int, *mut c_int) -> c_int,
    keyboard_mapping: x11::XGetKeyboardMapping => (*mut DisplayHandle, c_uchar, c_int, *mut c_int) -> *mut KeySym,
    change_keyboard_mapping: x11::XChangeKeyboardMapping => (*mut DisplayHandle, c_int, c_int, *mut KeySym, c_int) -> c_int,
    free: x11::XFree => (*mut c_void) -> c_int,
    flush: x11::XFlush => (*mut DisplayHandle) -> c_int,
    fake_key: xtest::XTestFakeKeyEvent => (*mut DisplayHandle, c_uint, c_int, c_ulong) -> c_int,
    fake_button: xtest::XTestFakeButtonEvent => (*mut DisplayHandle, c_uint, c_int, c_ulong) -> c_int,
    fake_motion: xtest::XTestFakeMotionEvent => (*mut DisplayHandle, c_int, c_int, c_int, c_ulong) -> c_int,
}

fn x11_error(_: libloading::Error) -> io::Error {
    io::Error::other("system X11 or XTEST library unavailable")
}

pub struct XConnection {
    lib: Xlib,
    display: NonNull<DisplayHandle>,
    root: Window,
}

impl XConnection {
    pub fn open() -> io::Result<Self> {
        static THREADS_INITIALIZED: OnceLock<bool> = OnceLock::new();
        let lib = Xlib::load()?;
        // SAFETY: This is the first Xlib call, and every connection waits for it.
        if !*THREADS_INITIALIZED.get_or_init(|| unsafe { (lib.init_threads)() != 0 }) {
            return Err(io::Error::other("could not initialize Xlib threads"));
        }
        // SAFETY: NULL selects the private display set by xvfb-run. The two
        // libraries stay loaded until after this connection is closed.
        let display = NonNull::new(unsafe { (lib.open_display)(ptr::null()) })
            .ok_or_else(|| io::Error::other("private X11 display unavailable"))?;
        // SAFETY: XOpenDisplay returned a live handle.
        let root = unsafe { (lib.root_window)(display.as_ptr()) };
        Ok(Self { lib, display, root })
    }

    pub fn find_window(&self, title: &str) -> io::Result<Option<Window>> {
        let _grab = self.grab();
        for window in self.windows()? {
            if self.attributes(window)?.visible() && self.has_title(window, title) {
                return Ok(Some(window));
            }
        }
        Ok(None)
    }

    pub fn pixels(&self, window: Window) -> io::Result<Vec<u8>> {
        const Z_PIXMAP: c_int = 2;
        let (image, width, height) = {
            // Keep the composition fixed between checking the stack and taking
            // the image. Release the server before converting or writing pixels.
            let _grab = self.grab();
            let (width, height) = self.capture_size(window)?;
            // SAFETY: The rectangle lies inside the private display. Xlib
            // returns a newly allocated image with the documented XImage prefix.
            let image = NonNull::new(unsafe {
                (self.lib.get_image)(
                    self.display.as_ptr(),
                    self.root,
                    0,
                    0,
                    width.into(),
                    height.into(),
                    c_ulong::MAX,
                    Z_PIXMAP,
                )
            })
            .ok_or_else(|| io::Error::other("private X11 image unavailable"))?;
            (image, width, height)
        };
        let image = Image {
            lib: &self.lib,
            handle: image,
        };
        // SAFETY: The image is live until this guard drops.
        let header = unsafe { image.handle.as_ref() };
        let source_row = usize::from(width) * 4;
        if header.width != i32::from(width)
            || header.height != i32::from(height)
            || header.bits_per_pixel != 32
            || header.bytes_per_line != source_row as i32
            || (header.red_mask, header.green_mask, header.blue_mask)
                != (0xff0000, 0x00ff00, 0x0000ff)
            || !matches!(header.byte_order, 0 | 1)
            || header.data.is_null()
        {
            return Err(io::Error::other("unexpected private X11 pixel format"));
        }

        let (r, g, b) = if header.byte_order == 0 {
            (2, 1, 0)
        } else {
            (1, 2, 3)
        };
        // SAFETY: The validated XImage is packed with the expected row
        // length. The guard retains its pixel buffer through the conversion.
        let pixels =
            unsafe { slice::from_raw_parts(header.data, source_row * usize::from(height)) };
        let output_row = usize::from(WIDTH) * 3;
        let mut frame = vec![0; output_row * usize::from(HEIGHT)];
        for (source, dest) in pixels
            .chunks_exact(source_row)
            .zip(frame.chunks_exact_mut(output_row))
        {
            for (pixel, output) in source
                .as_chunks::<4>()
                .0
                .iter()
                .zip(dest.as_chunks_mut::<3>().0.iter_mut())
            {
                output.copy_from_slice(&[pixel[r], pixel[g], pixel[b]]);
            }
        }
        Ok(frame)
    }

    fn grab(&self) -> ServerGrab<'_> {
        // SAFETY: The connection is live and the guard sends the matching ungrab.
        unsafe { (self.lib.grab_server)(self.display.as_ptr()) };
        ServerGrab(self)
    }

    fn windows(&self) -> io::Result<Vec<Window>> {
        let mut root = 0;
        let mut parent = 0;
        let mut children = ptr::null_mut();
        let mut count = 0;
        // SAFETY: All output slots are writable and root is a live X window.
        sent(unsafe {
            (self.lib.query_tree)(
                self.display.as_ptr(),
                self.root,
                &mut root,
                &mut parent,
                &mut children,
                &mut count,
            )
        })?;
        if children.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: XQueryTree allocated count Window IDs in stacking order.
        let windows = unsafe { slice::from_raw_parts(children, count as usize).to_vec() };
        // SAFETY: The returned array belongs to this call and is freed once.
        unsafe { (self.lib.free)(children.cast()) };
        Ok(windows)
    }

    fn attributes(&self, window: Window) -> io::Result<WindowAttributes> {
        let mut info = MaybeUninit::uninit();
        // SAFETY: The caller holds the server grab and found window in the live tree.
        sent(unsafe { (self.lib.attributes)(self.display.as_ptr(), window, info.as_mut_ptr()) })?;
        // SAFETY: XGetWindowAttributes succeeded and initialized the result.
        Ok(unsafe { info.assume_init() })
    }

    fn has_title(&self, window: Window, title: &str) -> bool {
        let mut property = MaybeUninit::uninit();
        // SAFETY: The caller holds the server grab and found window in the live tree.
        let found =
            unsafe { (self.lib.window_name)(self.display.as_ptr(), window, property.as_mut_ptr()) };
        if found == 0 {
            return false;
        }
        // SAFETY: XGetWMName succeeded and initialized the result.
        let property = unsafe { property.assume_init() };
        if property.value.is_null() {
            return false;
        }
        // SAFETY: For an 8-bit property, Xlib provides count readable bytes.
        let matches = property.format == 8
            && String::from_utf8_lossy(unsafe {
                slice::from_raw_parts(property.value, property.count as usize)
            })
            .contains(title);
        // SAFETY: XGetWMName allocated the value, which is freed once here.
        unsafe { (self.lib.free)(property.value.cast()) };
        matches
    }

    fn capture_size(&self, browser: Window) -> io::Result<(u16, u16)> {
        let windows = self.windows()?;
        let index = windows
            .iter()
            .position(|&window| window == browser)
            .ok_or_else(|| io::Error::other("Chromium sign-in window closed"))?;
        let bounds = self.attributes(browser)?;
        if !bounds.visible()
            || bounds.x != 0
            || bounds.y != 0
            || !(i32::from(WIDTH) - 1..=i32::from(WIDTH)).contains(&bounds.width)
            || !(i32::from(HEIGHT) - 1..=i32::from(HEIGHT)).contains(&bounds.height)
        {
            return Err(io::Error::other(
                "Chromium sign-in window is not fullscreen",
            ));
        }
        let (width, height) = (bounds.width as u16, bounds.height as u16);
        for &window in &windows[index + 1..] {
            if self.attributes(window)?.overlaps(width, height) {
                let mut owner = 0;
                // SAFETY: The server grab keeps the window and its stacking order live.
                let transient =
                    unsafe { (self.lib.transient_for)(self.display.as_ptr(), window, &mut owner) };
                if transient == 0 || owner != browser {
                    return Err(io::Error::other("Chromium sign-in window is obscured"));
                }
            }
        }
        Ok((width, height))
    }

    pub fn keyboard(&self) -> io::Result<(u8, usize, Vec<KeySym>)> {
        let mut low = 0;
        let mut high = 0;
        let mut levels = 0;
        // SAFETY: The display is live and both bounds have writable storage.
        unsafe { (self.lib.keycodes)(self.display.as_ptr(), &mut low, &mut high) };
        if low < 8 || high < low || high > c_int::from(u8::MAX) {
            return Err(io::Error::other("invalid private X11 keyboard range"));
        }
        let count = high - low + 1;
        // SAFETY: The range came from XDisplayKeycodes. Xlib returns an
        // allocated array of count * levels keysyms or NULL on failure.
        let keys = NonNull::new(unsafe {
            (self.lib.keyboard_mapping)(self.display.as_ptr(), low as u8, count, &mut levels)
        })
        .ok_or_else(|| io::Error::other("invalid private X11 keyboard mapping"))?;
        let keys = Keyboard {
            lib: &self.lib,
            handle: keys,
        };
        if !(1..=256).contains(&levels) {
            return Err(io::Error::other("invalid private X11 keyboard levels"));
        }
        // SAFETY: This is the length defined by XGetKeyboardMapping.
        let symbols =
            unsafe { slice::from_raw_parts(keys.handle.as_ptr(), (count * levels) as usize) };
        Ok((low as u8, levels as usize, symbols.to_vec()))
    }

    pub fn bind_key(&self, key: u8, symbol: u32) {
        let mut symbols = [KeySym::from(symbol); 2];
        // SAFETY: The display is live, the key is from its keyboard mapping,
        // and symbols supplies two entries for one keycode.
        unsafe {
            (self.lib.change_keyboard_mapping)(
                self.display.as_ptr(),
                c_int::from(key),
                2,
                symbols.as_mut_ptr(),
                1,
            )
        };
    }

    pub fn key(&self, key: u8, down: bool) -> io::Result<()> {
        // SAFETY: The display is live and KeyCode is a byte-sized X11 value.
        sent(unsafe { (self.lib.fake_key)(self.display.as_ptr(), key.into(), down.into(), 0) })
    }

    pub fn button(&self, button: u8, down: bool) -> io::Result<()> {
        // SAFETY: The display is live and the caller validates the X11 button number.
        sent(unsafe {
            (self.lib.fake_button)(self.display.as_ptr(), button.into(), down.into(), 0)
        })
    }

    pub fn motion(&self, x: u16, y: u16) -> io::Result<()> {
        // SAFETY: The display is live. -1 uses the pointer's current screen.
        sent(unsafe { (self.lib.fake_motion)(self.display.as_ptr(), -1, x.into(), y.into(), 0) })
    }

    pub fn flush(&self) {
        // SAFETY: The display is live.
        unsafe { (self.lib.flush)(self.display.as_ptr()) };
    }
}

impl Drop for XConnection {
    fn drop(&mut self) {
        // SAFETY: This connection owns the Xlib display handle.
        unsafe { (self.lib.close_display)(self.display.as_ptr()) };
    }
}

struct ServerGrab<'a>(&'a XConnection);

impl Drop for ServerGrab<'_> {
    fn drop(&mut self) {
        // SAFETY: This guard owns the server grab for a live connection.
        unsafe { (self.0.lib.ungrab_server)(self.0.display.as_ptr()) };
        self.0.flush();
    }
}

struct Image<'a> {
    lib: &'a Xlib,
    handle: NonNull<ImageHeader>,
}

impl Drop for Image<'_> {
    fn drop(&mut self) {
        // SAFETY: XGetImage allocated and transferred ownership of this image.
        unsafe { (self.lib.destroy_image)(self.handle.as_ptr()) };
    }
}

struct Keyboard<'a> {
    lib: &'a Xlib,
    handle: NonNull<KeySym>,
}

impl Drop for Keyboard<'_> {
    fn drop(&mut self) {
        // SAFETY: XGetKeyboardMapping transfers ownership of this allocation.
        unsafe { (self.lib.free)(self.handle.as_ptr().cast()) };
    }
}

fn sent(result: c_int) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::other("private X11 display rejected input"))
    } else {
        Ok(())
    }
}
