// SPDX-License-Identifier: MPL-2.0

//! Bind the system X11 and XTEST libraries used by the private Xvfb display.

use greeter_browser::{HEIGHT, WIDTH};
use libc::{c_char, c_int, c_uchar, c_uint, c_ulong, c_void};
use libloading::Library;
use std::io;
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::OnceLock;

type DisplayHandle = c_void;
type Window = c_ulong;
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

    pub fn pixels(&self) -> io::Result<Vec<u8>> {
        const Z_PIXMAP: c_int = 2;
        const ROW_BYTES: usize = WIDTH as usize * 4;
        // SAFETY: Xlib owns the display. A successful call returns a newly
        // allocated image with the documented XImage prefix.
        let image = NonNull::new(unsafe {
            (self.lib.get_image)(
                self.display.as_ptr(),
                self.root,
                0,
                0,
                WIDTH.into(),
                HEIGHT.into(),
                c_ulong::MAX,
                Z_PIXMAP,
            )
        })
        .ok_or_else(|| io::Error::other("private X11 image unavailable"))?;
        let image = Image {
            lib: &self.lib,
            handle: image,
        };
        // SAFETY: The image is live until this guard drops.
        let header = unsafe { image.handle.as_ref() };
        if header.width != i32::from(WIDTH)
            || header.height != i32::from(HEIGHT)
            || header.bits_per_pixel != 32
            || header.bytes_per_line != ROW_BYTES as i32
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
        let pixels = unsafe { slice::from_raw_parts(header.data, ROW_BYTES * usize::from(HEIGHT)) };
        let mut frame = Vec::with_capacity(pixels.len() / 4 * 3);
        for pixel in pixels.chunks_exact(4) {
            frame.extend_from_slice(&[pixel[r], pixel[g], pixel[b]]);
        }
        Ok(frame)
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
