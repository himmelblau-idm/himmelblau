// SPDX-License-Identifier: MPL-2.0

use greeter_browser::{HEIGHT, WIDTH};
use std::collections::{HashMap, VecDeque};
use std::io;
use x11rb::connection::Connection;
use x11rb::protocol::xproto;
use x11rb::protocol::xproto::ConnectionExt as _;
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

fn x11_error(_: impl std::fmt::Debug) -> io::Error {
    io::Error::other("private X11 display")
}

pub struct Display {
    x: RustConnection,
    root: u32,
    spare_keys: VecDeque<u8>,
    keys: HashMap<u32, (u8, bool)>,
    pressed: HashMap<u32, u8>,
    little_endian: bool,
}

impl Display {
    pub fn open() -> io::Result<Self> {
        let (x, screen) = x11rb::connect(None).map_err(x11_error)?;
        let setup = x.setup();
        let screen = &setup.roots[screen];
        if screen.width_in_pixels != WIDTH
            || screen.height_in_pixels != HEIGHT
            || !setup
                .pixmap_formats
                .iter()
                .any(|f| f.depth == screen.root_depth && f.bits_per_pixel == 32)
            || !screen
                .allowed_depths
                .iter()
                .flat_map(|d| &d.visuals)
                .any(|visual| {
                    visual.visual_id == screen.root_visual
                        && visual.red_mask == 0xff0000
                        && visual.green_mask == 0x00ff00
                        && visual.blue_mask == 0x0000ff
                })
        {
            return Err(io::Error::other("unexpected private X11 pixel format"));
        }
        let count = setup.max_keycode - setup.min_keycode + 1;
        let mapping = x
            .get_keyboard_mapping(setup.min_keycode, count)
            .map_err(x11_error)?
            .reply()
            .map_err(x11_error)?;
        let mut keys = HashMap::new();
        let mut shifted_keys = Vec::new();
        let mut spare_keys = VecDeque::new();
        for (i, row) in mapping
            .keysyms
            .chunks(usize::from(mapping.keysyms_per_keycode))
            .enumerate()
        {
            let key = setup.min_keycode + i as u8;
            if row.iter().all(|&symbol| symbol == 0) {
                spare_keys.push_back(key);
            } else {
                if let Some(&symbol) = row.first().filter(|&&symbol| symbol != 0) {
                    keys.entry(symbol).or_insert((key, false));
                }
                if let Some(&symbol) = row.get(1).filter(|&&symbol| symbol != 0) {
                    shifted_keys.push((symbol, key));
                }
            }
        }
        // Prefer direct keycodes when a symbol is available in both levels.
        for (symbol, key) in shifted_keys {
            keys.entry(symbol).or_insert((key, true));
        }
        Ok(Self {
            root: screen.root,
            spare_keys,
            keys,
            pressed: HashMap::new(),
            little_endian: setup.image_byte_order == xproto::ImageOrder::LSB_FIRST,
            x,
        })
    }

    pub fn pixels(&self) -> io::Result<Vec<u8>> {
        let pixels = self
            .x
            .get_image(
                xproto::ImageFormat::Z_PIXMAP,
                self.root,
                0,
                0,
                WIDTH,
                HEIGHT,
                u32::MAX,
            )
            .map_err(x11_error)?
            .reply()
            .map_err(x11_error)?
            .data;
        if pixels.len() != usize::from(WIDTH) * usize::from(HEIGHT) * 4 {
            return Err(io::Error::other("invalid frame size"));
        }
        let (r, g, b) = if self.little_endian {
            (2, 1, 0)
        } else {
            (1, 2, 3)
        };
        let mut frame = Vec::with_capacity(pixels.len() / 4 * 3);
        for pixel in pixels.chunks_exact(4) {
            frame.extend_from_slice(&[pixel[r], pixel[g], pixel[b]]);
        }
        Ok(frame)
    }

    pub fn input(&mut self, message: [u8; 8]) -> io::Result<()> {
        let [kind, detail, x0, x1, y0, y1, y2, y3] = message;
        let x = u16::from_be_bytes([x0, x1]);
        let value = u32::from_be_bytes([y0, y1, y2, y3]);
        match (kind, detail) {
            (1, 0..=12) if x < WIDTH && value < u32::from(HEIGHT) => {
                self.fake(xproto::MOTION_NOTIFY_EVENT, 0, x as i16, value as i16)?;
                match detail {
                    1..=3 => self.fake(xproto::BUTTON_PRESS_EVENT, detail, 0, 0)?,
                    9..=11 => self.fake(xproto::BUTTON_RELEASE_EVENT, detail - 8, 0, 0)?,
                    4..=7 => {
                        self.fake(xproto::BUTTON_PRESS_EVENT, detail, 0, 0)?;
                        self.fake(xproto::BUTTON_RELEASE_EVENT, detail, 0, 0)?;
                    }
                    _ => (),
                }
            }
            (2, 1) => self.key(value, true)?,
            (2, 0) => self.key(value, false)?,
            _ => (),
        }
        self.x.flush().map_err(x11_error)
    }

    fn key(&mut self, symbol: u32, down: bool) -> io::Result<()> {
        const SHIFT_L: u32 = 0xffe1;
        const SHIFT_R: u32 = 0xffe2;

        if down {
            let (key, shifted) = if let Some(&mapped) = self.keys.get(&symbol) {
                mapped
            } else if let Some(&held) = self.pressed.get(&symbol) {
                (held, false)
            } else {
                let Some(index) = self
                    .spare_keys
                    .iter()
                    .position(|key| !self.pressed.values().any(|held| held == key))
                else {
                    return Ok(());
                };
                self.spare_keys.rotate_left(index);
                // Use a different spare keycode for the next unmapped symbol
                // so the browser can process queued events with the old map.
                let key = self.spare_keys[0];
                self.spare_keys.rotate_left(1);
                self.x
                    .change_keyboard_mapping(1, key, 2, &[symbol, symbol])
                    .map_err(x11_error)?
                    .check()
                    .map_err(x11_error)?;
                (key, false)
            };
            let synthetic_shift = self.keys.get(&SHIFT_L).map(|&(code, _)| code).filter(|_| {
                shifted
                    && !self.pressed.contains_key(&SHIFT_L)
                    && !self.pressed.contains_key(&SHIFT_R)
            });
            if let Some(shift) = synthetic_shift {
                self.fake(xproto::KEY_PRESS_EVENT, shift, 0, 0)?;
            }
            self.pressed.insert(symbol, key);
            self.fake(xproto::KEY_PRESS_EVENT, key, 0, 0)?;
            if let Some(shift) = synthetic_shift {
                self.fake(xproto::KEY_RELEASE_EVENT, shift, 0, 0)?;
            }
        } else if let Some(key) = self.pressed.remove(&symbol) {
            self.fake(xproto::KEY_RELEASE_EVENT, key, 0, 0)?;
        }
        Ok(())
    }

    fn fake(&self, kind: u8, detail: u8, x: i16, y: i16) -> io::Result<()> {
        self.x
            .xtest_fake_input(kind, detail, 0, self.root, x, y, 0)
            .map_err(x11_error)?;
        Ok(())
    }
}
