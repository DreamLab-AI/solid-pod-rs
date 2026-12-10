//! RFC 8032 §7.1 Ed25519 test vectors against the pinned `ed25519-dalek`.
//!
//! Ed25519 signing is deterministic, so a signature must equal the published
//! bytes exactly, and the public key must derive from the published secret.
//! These guard the crate's signature primitive across dependency bumps.

use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};

struct Vector {
    secret: &'static str,
    public: &'static str,
    message: &'static str,
    signature: &'static str,
}

const VECTORS: [Vector; 2] = [
    // TEST 1 (empty message)
    Vector {
        secret: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        public: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        message: "",
        signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                    5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    },
    // TEST 2 (one byte)
    Vector {
        secret: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        public: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        message: "72",
        signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                    085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    },
];

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector is hex")
}

#[test]
fn rfc8032_section_7_1_vectors() {
    for (i, v) in VECTORS.iter().enumerate() {
        let secret: [u8; 32] = h(v.secret).try_into().unwrap();
        let sk = SigningKey::from_bytes(&secret);
        let msg = h(v.message);
        assert_eq!(
            hex::encode(sk.verifying_key().to_bytes()),
            v.public,
            "TEST {} public",
            i + 1
        );
        let sig = sk.sign(&msg);
        assert_eq!(
            hex::encode(sig.to_bytes()),
            v.signature,
            "TEST {} signature",
            i + 1
        );
        let vk = VerifyingKey::from_bytes(&h(v.public).try_into().unwrap()).unwrap();
        vk.verify(&msg, &sig).expect("published signature verifies");
        // One flipped message bit must not verify.
        let mut bad = msg.clone();
        bad.push(0);
        assert!(vk.verify(&bad, &sig).is_err());
    }
}
