use super::*;
use std::io::Read;
use std::path::Path;
const STRIDE: usize = 72;
const NONE: u16 = u16::MAX;
pub struct Routes {
    records: Vec<[u8; STRIDE]>,
    history: Vec<[u16; 4]>,
    last: u16,
}
fn address(r: &[u8; STRIDE]) -> (u32, u32) {
    (
        u32::from_le_bytes(r[..4].try_into().unwrap()),
        u32::from_le_bytes(r[4..8].try_into().unwrap()),
    )
}
impl Routes {
    pub fn open(path: &Path, signature: &[u8]) -> Option<Self> {
        let mut f = std::fs::File::open(path).ok()?;
        let n = f.metadata().ok()?.len() as usize;
        if !(144..=45001 * STRIDE).contains(&n) || n % STRIDE != 0 {
            return None;
        }
        let mut header = [0; 72];
        f.read_exact(&mut header).ok()?;
        if &header[..8] != b"ZPROUTE1" || &header[8..40] != signature {
            return None;
        }
        let mut records = vec![[0; STRIDE]; n / STRIDE - 1];
        f.read_exact(records.as_flattened_mut()).ok()?;
        if Sha256::digest(records.as_flattened())[..] != header[40..]
            || !records.windows(2).all(|p| address(&p[0]) < address(&p[1]))
        {
            return None;
        }
        Some(Self {
            history: vec![[NONE; 4]; records.len()],
            records,
            last: NONE,
        })
    }
    fn next(&self, id: u16) -> Option<u16> {
        let recent = self.history.get(id as usize)?;
        recent
            .iter()
            .copied()
            .find(|&v| v != NONE && recent.iter().filter(|&&other| other == v).count() >= 3)
    }
    pub fn observe(
        &mut self,
        file: u32,
        off: u64,
        n: usize,
        predict: bool,
        mut send: impl FnMut(usize, bool) -> bool,
    ) {
        let Ok(start) = u32::try_from(off) else {
            return;
        };
        let pos = self
            .records
            .partition_point(|r| address(r) <= (file, start))
            .saturating_sub(1);
        for id in pos..self.records.len().min(pos + 16) {
            let r = &self.records[id];
            let (f, begin) = address(r);
            if f < file {
                continue;
            }
            if f != file || begin as u64 >= off.saturating_add(n as u64) {
                break;
            }
            if u32::from_le_bytes(r[8..12].try_into().unwrap()) <= start {
                continue;
            }
            let current = id as u16;
            if self.last != current {
                if let Some(h) = self.history.get_mut(self.last as usize) {
                    h.rotate_right(1);
                    h[0] = current;
                }
                self.last = current;
            }
            let mut cursor = current;
            for step in 0..=if predict { 2 } else { 0 } {
                for b in self.records[cursor as usize][12..]
                    .chunks_exact(3)
                    .take(if step == 0 { 20 } else { 4 })
                {
                    let row = u32::from_le_bytes([b[0], b[1], b[2], 0]);
                    if row == 0xffffff {
                        break;
                    }
                    if !send(row as usize, step > 0) {
                        return;
                    }
                }
                let Some(next) = self.next(cursor) else { break };
                if next == current {
                    break;
                }
                cursor = next;
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn learns_two_and_forgets() {
        let records = (0u32..4)
            .map(|i| {
                let mut r = [255; 72];
                r[..4].copy_from_slice(&0u32.to_le_bytes());
                r[4..8].copy_from_slice(&(i * 100).to_le_bytes());
                r[8..12].copy_from_slice(&(i * 100 + 100).to_le_bytes());
                r[12..15].copy_from_slice(&[i as u8, 0, 0]);
                r
            })
            .collect();
        let mut t = Routes {
            records,
            history: vec![[NONE; 4]; 4],
            last: NONE,
        };
        let mut sample = |id, predict| {
            let mut v = vec![];
            t.observe(0, id, 50, predict, |i, p| {
                if p {
                    v.push(i)
                }
                true
            });
            v
        };
        for _ in 0..3 {
            assert!(sample(0, true).is_empty());
            sample(100, true);
            sample(200, true);
        }
        assert_eq!(sample(0, true), vec![1, 2]);
        sample(300, true);
        assert!(sample(0, false).is_empty());
        sample(300, true);
        assert!(sample(0, true).is_empty());
    }
}
