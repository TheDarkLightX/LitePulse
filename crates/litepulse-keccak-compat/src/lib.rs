#![no_std]
#![forbid(unsafe_code)]

use sha3::{Digest, Keccak256};

pub trait Hasher {
    fn update(&mut self, input: &[u8]);
    fn finalize(self, output: &mut [u8]);
}

/// Compatibility for the Keccak-256 calls made by Alloy 0.4 and the fixture tests.
pub struct Keccak(Keccak256);

impl Keccak {
    pub fn v256() -> Self {
        Self(Keccak256::new())
    }
}

impl Hasher for Keccak {
    fn update(&mut self, input: &[u8]) {
        self.0.update(input);
    }

    fn finalize(self, output: &mut [u8]) {
        output.copy_from_slice(&self.0.finalize());
    }
}

#[cfg(test)]
mod tests {
    use super::{Hasher, Keccak};

    #[test]
    fn ethereum_keccak_of_empty_bytes() {
        let mut hash = Keccak::v256();
        hash.update(&[]);
        // Ethereum uses the 256-bit Keccak digest for empty bytecode.
        let mut output = [0; 32];
        hash.finalize(&mut output);
        assert_eq!(
            output,
            [
                0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
                0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
                0x5d, 0x85, 0xa4, 0x70,
            ]
        );
    }
}
