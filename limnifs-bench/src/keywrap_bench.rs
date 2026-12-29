//! Wrap/unwrap timing for the v1 X25519 and v2 hybrid X25519 +
//! ML-KEM-768 recipient key wraps (#570). Informational; no gates.
//!
//! Run: `cargo run --release -p limnifs-bench --features key-wrap-pq -- keywrap`

use std::hint::black_box;
use std::time::Instant;

use limnifs_core::key_wrap::{unwrap_key, wrap_key, KeyPair};
use limnifs_core::key_wrap_pq::{
    unwrap_key_hybrid, wrap_key_hybrid, HybridKeyPair, HYBRID_ENCAPS_KEY_LEN,
    HYBRID_KEM_CIPHERTEXT_LEN,
};

/// Warm up once, then return the mean microseconds per call over
/// `iters` runs.
fn bench<F: FnMut()>(iters: usize, mut f: F) -> f64 {
    f();
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    start.elapsed().as_secs_f64() * 1e6 / iters as f64
}

pub fn run(iters: usize) {
    let iters = iters.max(1);
    let master = [0x42u8; 32];

    // v1: X25519-only envelope (one ephemeral X25519 keypair + HKDF +
    // XChaCha20-Poly1305).
    let classic = KeyPair::from_secret_bytes([0x11; 32]);
    let classic_pub = classic.public();
    let classic_secret = classic.secret_bytes();
    let classic_env = wrap_key(&classic_pub, &master).expect("classic wrap");
    let classic_wrap_us = bench(iters, || {
        black_box(wrap_key(&classic_pub, &master).expect("classic wrap"));
    });
    let classic_unwrap_us = bench(iters, || {
        black_box(unwrap_key(&classic_secret, &classic_env).expect("classic unwrap"));
    });

    // v2: hybrid MLKEM768-X25519 envelope (ML-KEM-768 encapsulation +
    // ephemeral X25519 + SHA3-256 combiner + HKDF + XChaCha20-Poly1305).
    let seed = [0x21u8; 32];
    let hybrid = HybridKeyPair::from_seed(&seed).expect("hybrid keypair");
    let hybrid_pub = hybrid.public_key();
    let hybrid_env = wrap_key_hybrid(&hybrid_pub, &master).expect("hybrid wrap");
    let hybrid_keygen_us = bench(iters, || {
        black_box(HybridKeyPair::from_seed(&seed).expect("hybrid keypair"));
    });
    let hybrid_wrap_us = bench(iters, || {
        black_box(wrap_key_hybrid(&hybrid_pub, &master).expect("hybrid wrap"));
    });
    let hybrid_unwrap_us = bench(iters, || {
        black_box(unwrap_key_hybrid(&hybrid, &hybrid_env).expect("hybrid unwrap"));
    });

    println!("key wrap benchmark ({iters} iterations, mean µs/op)");
    println!("  v1 X25519 wrap            {classic_wrap_us:10.2} µs/op");
    println!("  v1 X25519 unwrap          {classic_unwrap_us:10.2} µs/op");
    println!("  v2 MLKEM768-X25519 keygen {hybrid_keygen_us:10.2} µs/op");
    println!("  v2 MLKEM768-X25519 wrap   {hybrid_wrap_us:10.2} µs/op");
    println!("  v2 MLKEM768-X25519 unwrap {hybrid_unwrap_us:10.2} µs/op");
    println!("  envelope record sizes (per recipient):");
    println!(
        "    v1 X25519:             {} B (pubkey 32 + ephemeral 32 + len 4 + wrapped {})",
        32 + 32 + 4 + classic_env.ciphertext.len(),
        classic_env.ciphertext.len()
    );
    println!(
        "    v2 MLKEM768-X25519:    {} B (hybrid ek {HYBRID_ENCAPS_KEY_LEN} + kem ct {HYBRID_KEM_CIPHERTEXT_LEN} + len 4 + wrapped {})",
        HYBRID_ENCAPS_KEY_LEN + HYBRID_KEM_CIPHERTEXT_LEN + 4 + hybrid_env.ciphertext.len(),
        hybrid_env.ciphertext.len()
    );
}
