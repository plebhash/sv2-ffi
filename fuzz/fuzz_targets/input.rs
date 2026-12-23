// The input of a target, taken a piece at a time; once it runs out every
// piece is a default.

// each target uses the part of it it needs
#![allow(dead_code)]

pub struct Input<'a>(pub &'a [u8]);

impl Input<'_> {
    pub fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    pub fn u32(&mut self) -> u32 {
        let Some(b) = self.0.get(..4) else {
            self.0 = &[];
            return 0;
        };
        let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        self.0 = &self.0[4..];
        v
    }

    pub fn f32(&mut self) -> f32 {
        f32::from_bits(self.u32())
    }

    pub fn f64(&mut self) -> f64 {
        f64::from_bits(((self.u32() as u64) << 32) | self.u32() as u64)
    }

    pub fn bytes(&mut self, n: usize) -> &[u8] {
        let n = n.min(self.0.len());
        let (b, rest) = self.0.split_at(n);
        self.0 = rest;
        b
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        let b = self.bytes(N);
        a[..b.len()].copy_from_slice(b);
        a
    }
}

/// A byte range for a record field.
pub fn view(b: &[u8]) -> sv2_ffi::Sv2FfiBytes {
    sv2_ffi::Sv2FfiBytes {
        data: b.as_ptr(),
        len: b.len() as u32,
    }
}

/// Reward outputs, their count first: up to three outputs, each with a
/// value and a script of the input.  The values are of 32 bits: the crate
/// adds the values of the reward outputs up without a check, so their sum
/// is kept inside 64 bits.
pub fn reward(inp: &mut Input) -> Vec<u8> {
    let count = 1 + inp.byte().unwrap_or(0) % 3;
    let mut out = vec![count];
    for _ in 0..count {
        out.extend_from_slice(&(inp.u32() as u64).to_le_bytes());
        let n = inp.byte().unwrap_or(0) as usize % 40;
        let script = inp.bytes(n);
        out.push(script.len() as u8);
        out.extend_from_slice(script);
    }
    out
}
