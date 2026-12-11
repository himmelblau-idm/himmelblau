// SPDX-License-Identifier: MPL-2.0

use crate::xlib::XConnection;
use greeter_browser::{HEIGHT, WIDTH};
use std::collections::{HashMap, VecDeque};
use std::io;

pub struct Display {
    x: XConnection,
    spare_keys: VecDeque<u8>,
    keys: HashMap<u32, (u8, bool)>,
    pressed: HashMap<u32, u8>,
}

impl Display {
    pub fn open() -> io::Result<Self> {
        let x = XConnection::open()?;
        let (lowest_keycode, levels, symbols) = x.keyboard()?;
        let mut keys = HashMap::new();
        let mut shifted_keys = Vec::new();
        let mut spare_keys = VecDeque::new();
        for (index, row) in symbols.chunks_exact(levels).enumerate() {
            let key = lowest_keycode + index as u8;
            if row.iter().all(|&symbol| symbol == 0) {
                spare_keys.push_back(key);
            } else {
                if let Some(&symbol) = row.first().filter(|&&symbol| symbol != 0) {
                    keys.entry(symbol as u32).or_insert((key, false));
                }
                if let Some(&symbol) = row.get(1).filter(|&&symbol| symbol != 0) {
                    shifted_keys.push((symbol as u32, key));
                }
            }
        }
        // Prefer direct keycodes when a symbol is available in both levels.
        for (symbol, key) in shifted_keys {
            keys.entry(symbol).or_insert((key, true));
        }
        Ok(Self {
            spare_keys,
            keys,
            pressed: HashMap::new(),
            x,
        })
    }

    pub fn input(&mut self, message: [u8; 8]) -> io::Result<()> {
        let [kind, detail, x0, x1, y0, y1, y2, y3] = message;
        let x = u16::from_be_bytes([x0, x1]);
        let value = u32::from_be_bytes([y0, y1, y2, y3]);
        match (kind, detail) {
            (1, 0..=12) if x < WIDTH && value < u32::from(HEIGHT) => {
                self.x.motion(x, value as u16)?;
                match detail {
                    1..=3 => self.x.button(detail, true)?,
                    9..=11 => self.x.button(detail - 8, false)?,
                    4..=7 => {
                        self.x.button(detail, true)?;
                        self.x.button(detail, false)?;
                    }
                    _ => (),
                }
            }
            (2, 1) => self.key(value, true)?,
            (2, 0) => self.key(value, false)?,
            _ => (),
        }
        self.x.flush();
        Ok(())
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
                self.x.bind_key(key, symbol);
                (key, false)
            };
            let synthetic_shift = self.keys.get(&SHIFT_L).map(|&(code, _)| code).filter(|_| {
                shifted
                    && !self.pressed.contains_key(&SHIFT_L)
                    && !self.pressed.contains_key(&SHIFT_R)
            });
            replay_press(
                &mut self.pressed,
                symbol,
                key,
                synthetic_shift,
                |key, down| self.x.key(key, down),
            )?;
        } else if let Some(key) = self.pressed.remove(&symbol) {
            self.x.key(key, false)?;
        }
        Ok(())
    }
}

fn replay_press(
    pressed: &mut HashMap<u32, u8>,
    symbol: u32,
    key: u8,
    synthetic_shift: Option<u8>,
    mut send: impl FnMut(u8, bool) -> io::Result<()>,
) -> io::Result<()> {
    // Xvfb's repeat timer is disabled. Each repeat from GDM must generate
    // a fresh press while leaving the key held until GDM sends its release.
    if let Some(&held) = pressed.get(&symbol) {
        send(held, false)?;
    }
    if let Some(shift) = synthetic_shift {
        send(shift, true)?;
    }
    pressed.insert(symbol, key);
    send(key, true)?;
    if let Some(shift) = synthetic_shift {
        send(shift, false)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeat_releases_the_held_key_before_pressing_it_again() {
        let symbol = u32::from('a');
        let key = 38;
        let mut pressed = HashMap::new();
        let mut events = Vec::new();

        for _ in 0..2 {
            replay_press(&mut pressed, symbol, key, None, |key, down| {
                events.push((key, down));
                Ok(())
            })
            .unwrap();
        }

        assert_eq!(events, [(key, true), (key, false), (key, true)]);
        assert_eq!(pressed.get(&symbol), Some(&key));
    }
}
