// SPDX-License-Identifier: MIT
//! SHA-256 contra vectores publicados (FIPS 180-4 / NIST CAVP) y contra una
//! implementación ajena en longitudes de borde.

use sotdb::sha256::sha256;

fn hex(digest: [u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn published_vectors() {
    assert_eq!(hex(sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(hex(sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(
        hex(sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        hex(sha256(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
              hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        )),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
    assert_eq!(
        hex(sha256(&vec![b'a'; 1_000_000])),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    );
}

/// Mensajes de 0 a 300 bytes (todos los casos de relleno) y de 4064, 4096 y
/// 8192 (lo que sotDB hashea). El valor esperado es el hash de la
/// concatenación de todos los hashes, calculado con `hashlib` de Python:
///   m_n = bytes((i*7 + n) & 0xff for i in range(n))
#[test]
fn every_padding_length_matches_another_implementation() {
    let lengths = (0..=300usize).chain([4064, 4096, 8192]);
    let mut all_digests = Vec::new();
    for n in lengths {
        let message: Vec<u8> = (0..n).map(|i| (i * 7 + n) as u8).collect();
        all_digests.extend_from_slice(&sha256(&message));
    }
    assert_eq!(hex(sha256(&all_digests)), "f09fb070d6102d8560e4c5c94040b8846dfba4b9e162921f0095ea72a5e4edb5");
}
