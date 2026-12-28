//! Verification of Izar signing roots and RANDAO reveals with the pinned leanVM libraries.

use ssz_types::FixedVector;
use typenum::U33;

use crate::{Hash256, Slot, core::Bytes40};

pub use xmss::{XmssPublicKey, XmssSignature};

pub type VrfRoot = Bytes40;
pub type VrfProof = FixedVector<Bytes40, U33>;

/// XMSS identifier assigned at Izar to a legacy BLS public key.
pub fn legacy_xmss_pubkey(bls_pubkey: &[u8; 48]) -> XmssPublicKey {
    XmssPublicKey::from(legacy_key_material(bls_pubkey, 0))
}

/// VRF root assigned at Izar to a legacy BLS public key.
pub fn legacy_vrf_root(bls_pubkey: &[u8; 48]) -> VrfRoot {
    VrfRoot::from(legacy_key_material(bls_pubkey, 1))
}

/// Izar's legacy deposit key is bound to the supplied withdrawal credentials.
pub fn legacy_deposit_pubkey(bls_pubkey: &[u8; 48], credentials: Hash256) -> XmssPublicKey {
    let mut preimage = [0; 81];
    preimage[..48].copy_from_slice(bls_pubkey);
    preimage[48..80].copy_from_slice(credentials.as_slice());
    preimage[80] = 2;
    let digest = alloy_primitives::keccak256(preimage);
    let mut output = [0; 40];
    output[..32].copy_from_slice(digest.as_slice());
    XmssPublicKey::from(output)
}

fn legacy_key_material(bls_pubkey: &[u8; 48], domain: u8) -> [u8; 40] {
    let mut preimage = [0; 49];
    preimage[..48].copy_from_slice(bls_pubkey);
    preimage[48] = domain;
    let digest = alloy_primitives::keccak256(preimage);
    let mut output = [0; 40];
    output[..32].copy_from_slice(digest.as_slice());
    output
}

pub fn verify_vrf(root: &VrfRoot, slot: Slot, proof: &VrfProof) -> bool {
    let Ok(parts) = <&[Bytes40; lean_vrf::VRF_TREE_DEPTH + 1]>::try_from(proof.as_ref()) else {
        return false;
    };
    lean_vrf::verify_vrf_proof(&root.0, slot.as_u64(), &parts.map(|part| part.0))
}

/// Izar signs the 32-byte signing root followed by zero padding to the XMSS message size.
pub fn verify_xmss(public_key: &XmssPublicKey, root: Hash256, signature: &XmssSignature) -> bool {
    let mut message = [0; xmss::XMSS_MESSAGE_BYTES_LEN];
    for (byte, root_byte) in message.iter_mut().zip(root.as_slice()) {
        *byte = *root_byte;
    }
    xmss::verify(public_key, &message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssz::{Decode, Encode};

    #[test]
    fn izar_verifies_native_vrf_proof_for_the_registered_slot() {
        let key = lean_vrf::VrfKey::pruned([9; 32], 0..=1023).unwrap();
        let proof = key.proof(513).unwrap();
        let encoded = proof.as_flattened();
        let decoded = VrfProof::from_ssz_bytes(encoded).unwrap();
        assert_eq!(decoded.as_ssz_bytes(), encoded);
        let root = VrfRoot::from(key.root());
        assert!(verify_vrf(&root, Slot::new(513), &decoded));
        assert!(!verify_vrf(&root, Slot::new(514), &decoded));
        assert!(!verify_vrf(&VrfRoot::ZERO, Slot::new(513), &decoded));
    }

    #[test]
    fn izar_verifies_native_xmss_signing_root() {
        let key = xmss::XmssSecretKey::from_seed_pruned(&[1; 32], 0..=3).unwrap();
        let root = Hash256::repeat_byte(2);
        let mut message = [0; xmss::XMSS_MESSAGE_BYTES_LEN];
        message[..32].copy_from_slice(root.as_slice());
        let signature = key.sign(&message, 2).unwrap();
        assert!(verify_xmss(&key.public_key(), root, &signature));
        assert!(!verify_xmss(&key.public_key(), Hash256::ZERO, &signature));
    }
}
