//! Sudoku v1 represents each octet by four clues of a unique 4x4 grid.
//! Only the permutation depends on the PSK. Share the grid masks and
//! encodings across nodes and connections, including config reloads.
use super::{invalid, seed::SEED};
use sha2::{Digest, Sha256};
use std::{io, sync::LazyLock};

type Grid = [u8; 16];
type Mask = [u64; 5];
type Clues = [u8; 4];
struct Tables {
    candidates: [Mask; 64],
    // Store each puzzle in entropy wire format. ASCII uses the same
    // positions and values, with the value bits shifted by one.
    puzzles: Vec<Vec<Clues>>,
}
fn enumerate(pos: usize, g: &mut Grid, grids: &mut Vec<Grid>) {
    if pos == 16 {
        grids.push(*g);
        return;
    }
    for value in 0..4 {
        if (0..pos)
            .any(|i| g[i] == value && (i / 4 == pos / 4 || i % 4 == pos % 4 || i & 10 == pos & 10))
        {
            continue;
        }
        g[pos] = value;
        enumerate(pos + 1, g, grids);
    }
}
impl Tables {
    #[inline]
    fn resolve(&self, h: Clues) -> Option<usize> {
        let [a, b, c, d] = h.map(|i| &self.candidates[usize::from(i)]);
        // A single bit must survive in exactly one lane. Test both
        // conditions so equal bit offsets in different lanes never alias.
        let [p, q, r, s, t]: Mask = std::array::from_fn(|i| a[i] & b[i] & c[i] & d[i]);
        let bits = p | q | r | s | t;
        let lanes = u32::from(p != 0)
            | (u32::from(q != 0) << 1)
            | (u32::from(r != 0) << 2)
            | (u32::from(s != 0) << 3)
            | (u32::from(t != 0) << 4);
        if !bits.is_power_of_two() || !lanes.is_power_of_two() {
            return None;
        }
        Some((64 * lanes.trailing_zeros() + bits.trailing_zeros()) as usize)
    }
    fn build() -> Self {
        let mut grids = Vec::with_capacity(288);
        enumerate(0, &mut [0; 16], &mut grids);
        let mut tables = Self {
            candidates: [[0; 5]; 64],
            puzzles: Vec::with_capacity(288),
        };
        for (index, g) in grids.iter().enumerate() {
            for (pos, &v) in g.iter().enumerate() {
                tables.candidates[pos * 4 + usize::from(v)][index / 64] |= 1 << (index % 64);
            }
        }
        for g in &grids {
            let mut puzzles = Vec::new();
            for a in 0..13 {
                for b in a + 1..14 {
                    for c in b + 1..15 {
                        for d in c + 1..16 {
                            let hints = [a, b, c, d].map(|i| i * 4 + g[usize::from(i)]);
                            if tables.resolve(hints).is_some() {
                                puzzles.push(hints.map(|h| (h >> 2) | ((h & 3) << 5)));
                            }
                        }
                    }
                }
            }
            tables.puzzles.push(puzzles);
        }
        tables
    }
}
static TABLES: LazyLock<Tables> = LazyLock::new(Tables::build);

// Fisher-Yates with Go math/rand's seeded lagged Fibonacci generator.
// This public permutation is used only for wire compatibility.
fn permutation(key: &str) -> [usize; 288] {
    let mut x = i64::from_be_bytes(Sha256::digest(key)[..8].try_into().unwrap())
        .rem_euclid(2147483647) as u64;
    if x == 0 {
        x = 89482311;
    }
    let mut step = || {
        x = x * 48271 % 2147483647;
        x
    };
    for _ in 0..20 {
        step();
    }
    let mut state = SEED.map(|s| s ^ (step() << 40) ^ (step() << 20) ^ step());
    let mut index = 334;
    let mut values = std::array::from_fn(|i| i);
    for n in (2u32..=288).rev() {
        loop {
            index = (index + 606) % 607;
            state[index] = state[index].wrapping_add(state[(index + 273) % 607]);
            let v = ((state[index] >> 31) as u32) as u64 * u64::from(n);
            if (v as u32) >= n.wrapping_neg() % n {
                values.swap(n as usize - 1, (v >> 32) as usize);
                break;
            }
        }
    }
    values
}

pub(super) struct Table {
    puzzles: [&'static [Clues]; 256],
    tables: &'static Tables,
    inverse: [u16; 288],
    ascii: bool,
}
impl Table {
    pub fn new(key: &str, ascii: bool) -> Self {
        let tables = LazyLock::force(&TABLES);
        let ids = permutation(key);
        let mut inverse = [0; 288];
        for (i, &v) in ids.iter().enumerate() {
            inverse[v] = i as u16;
        }
        Self {
            tables,
            puzzles: std::array::from_fn(|i| tables.puzzles[ids[i]].as_slice()),
            inverse,
            ascii,
        }
    }
    pub fn hint(&self, b: u8) -> Option<u8> {
        let (value, pos) = if self.ascii {
            let v = if b == 10 { 127 } else { b };
            if !(64..128).contains(&v) {
                return None;
            }
            ((v >> 4) & 3, v & 15)
        } else {
            if b & 0x90 != 0 {
                return None;
            }
            (b >> 5, b & 15)
        };
        Some(pos * 4 + value)
    }
    /// Fast path for a complete puzzle without padding or escaped DEL.
    pub fn four(&self, bytes: [u8; 4]) -> Option<Clues> {
        let word = u32::from_le_bytes(bytes);
        let values = if self.ascii {
            if word & 0xc0c0_c0c0 != 0x4040_4040 {
                return None;
            }
            word >> 4
        } else {
            if word & 0x9090_9090 != 0 {
                return None;
            }
            word >> 5
        };
        Some((((word & 0x0f0f_0f0f) << 2) | (values & 0x0303_0303)).to_le_bytes())
    }
    #[inline]
    pub fn resolve(&self, hints: Clues) -> io::Result<u8> {
        let i = self.tables.resolve(hints).ok_or_else(invalid)?;
        self.inverse[i].try_into().map_err(|_| invalid())
    }
    // All grids have 12..=128 encodings. Use the high 14 bits for
    // the puzzle and the low two for an independent rotation.
    pub fn encode(&self, byte: u8, draw: u16) -> Clues {
        let list = self.puzzles[usize::from(byte)];
        let index = (u32::from(draw >> 2) * list.len() as u32) >> 14;
        let word = u32::from_le_bytes(list[index as usize]).rotate_right(u32::from(draw & 3) * 8);
        if self.ascii {
            ((word & 0x0f0f_0f0f) | ((word & 0x6060_6060) >> 1) | 0x4040_4040)
                .to_le_bytes()
                .map(|b| if b == 127 { 10 } else { b })
        } else {
            word.to_le_bytes()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_unique_solutions_are_accepted() {
        // Exercise all unordered four-clue inputs, including duplicates.
        for a in 0..64 {
            for b in a..64 {
                for c in b..64 {
                    for d in c..64 {
                        let clues = [a, b, c, d];
                        let masks = clues.map(|i| &TABLES.candidates[usize::from(i)]);
                        let mut count = 0;
                        let mut index = 0;
                        for lane in 0..5 {
                            let hits = masks.iter().fold(u64::MAX, |v, m| v & m[lane]);
                            count += hits.count_ones();
                            if hits != 0 {
                                index = lane * 64 + hits.trailing_zeros() as usize;
                            }
                        }
                        assert_eq!(TABLES.resolve(clues), (count == 1).then_some(index));
                    }
                }
            }
        }
    }

    #[test]
    fn all_puzzles_round_trip_in_both_layouts() {
        for ascii in [true, false] {
            let table = Table::new("all-puzzles", ascii);
            for (byte, list) in table.puzzles.iter().enumerate() {
                assert!((12..=128).contains(&list.len()));
                for index in 0..list.len() {
                    let draw = (index * 16384).div_ceil(list.len()) as u16;
                    for rotation in 0..4 {
                        let wire = table.encode(byte as u8, (draw << 2) | rotation);
                        let hints = wire.map(|b| table.hint(b).unwrap());
                        if let Some(fast) = table.four(wire) {
                            assert_eq!(fast, hints);
                        }
                        assert_eq!(table.resolve(hints).unwrap(), byte as u8);
                    }
                }
            }
        }
    }
    #[test]
    fn all_octets_round_trip() {
        for ascii in [false, true] {
            let t = Table::new("rill-test", ascii);
            for byte in 0..=255 {
                let h = t
                    .encode(byte, u16::from(byte) * 137)
                    .map(|b| t.hint(b).unwrap());
                assert_eq!(t.resolve(h).unwrap(), byte);
            }
        }
    }
}
