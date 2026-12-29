//! Conformance vectors for the opt-in `key-wrap-pq` hybrid recipient
//! key wrap (#570): X25519 + ML-KEM-768 (`MLKEM768-X25519`).
//!
//! ## Combiner vector source
//!
//! The official vectors are Appendix B.2 of
//! `draft-irtf-cfrg-concrete-hybrid-kems-04` (the CG-framework
//! `MLKEM768-X25519` hybrid KEM registered for HPKE by
//! `draft-ietf-hpke-pq-05`, KEM id `0x647a`): a 32-byte seed expands
//! through SHAKE256 to the 64-byte ML-KEM-768 seed and the 32-byte
//! X25519 scalar; the 64-byte encapsulation randomness splits into the
//! ML-KEM `m` and the X25519 ephemeral scalar; the combined secret is
//! `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || \.//^\)`.
//!
//! The deterministic key-wrap vector pins the whole v2 envelope
//! construction on top of vector 0: HKDF-SHA256 with salt
//! `limnifs-keywrap-v2`, AEAD associated data
//! `limnifs-keywrap-v2 || ek(1216) || ct(1120)`, and
//! `XChaCha20-Poly1305` over a fixed 32-byte plaintext. The expected
//! ciphertext was produced independently (Python `hashlib` +
//! `cryptography` XChaCha20-Poly1305) and must match the Rust
//! implementation byte for byte.

#![cfg(feature = "key-wrap-pq")]
#![forbid(unsafe_code)]

use limnifs_core::key_wrap_pq::{
    hybrid_decaps, hybrid_encaps, unwrap_key_hybrid, wrap_key_hybrid_with, HybridKeyPair,
    HybridPublicKey, HYBRID_ENCAPS_KEY_LEN, HYBRID_KEM_CIPHERTEXT_LEN, HYBRID_SEED_LEN,
};

/// One Appendix B.2 `MLKEM768-X25519` vector.
struct OfficialVector {
    seed: &'static str,
    randomness: &'static str,
    encaps_key: &'static str,
    decaps_key_t: &'static str,
    ciphertext: &'static str,
    shared_secret: &'static str,
}

/// `draft-irtf-cfrg-concrete-hybrid-kems-04` Appendix B.2, vectors 0
/// and 1 (seeds `00*32` and `01*32`, randomness `64*64` and `65*64`).
const OFFICIAL_VECTORS: &[OfficialVector] = &[
    // `draft-irtf-cfrg-concrete-hybrid-kems-04` Appendix B.2, vector 0.
    OfficialVector {
        seed: "0000000000000000000000000000000000000000000000000000000000000000",
        randomness: "64646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464",
        encaps_key: "3d209f716752f6408e7f89bceef97ac388530045377927644ef046c0a7cae978c8841a0133aac4f1e1a7027277f671219cf58b85d29c8fec08edd432e787a3cf9936fe0026a113cb9efb1d7214049527bfe2141ea170b0294a59403ab0ce16760a8baa95b823cbb8aacdcc17ef32775223c791e3740163941f9bb3f63346bef1c050c31f932c62719429aff14c2bd438ab135bed692d56c77c04cbbffd6335b578318b513771e84b14ea821262141ca006ccb8bf2500aa1008970f216fe7f1ae34125aa290492c069a189222adc322f97649c762c7d3128ad3bb2667971d0744014bc3b67445cbcd0b3e7ea69fb1cb9f9c331f97487920187292926d04a25a2650abbd44982bb0c3c6301fe6a61330d24d8a3c7021dc3e3392c79a139b37613bba67a2984298507b84a4d61eef18acfb979af2d39caa4c0db4513815359d76fc378c63a7f4f3053b17168d0221cf0c2eec5514ba235f81d04d67c3b5c518094917671c26a7c046457533cc32844581277a03eb065c4529a779a9a5878f2aac3f81db9ed3d8c9345697058cbb99d379bca16d8fdb61d129960390524791b9d3e501b900bd1e5002e095be06c23f1fb212f5801f24b6b28c0c5493d246d02aa29fa3acfbe15ac4e212eb0b6f69ebbea259a2703aa4c308224bdb741c65c7a5d4bff788279507bbfe513d7aa5694e7b3cdf62ab36432742d4a0ca9b3570ba742fa803b46989c8526ea586cc4fc32866143b79601725fa545fd280b404530318bbc3371194710b6d74beaa629eb18a36a953b75915ae96999ba5c88cdc56a46861c50032c9b630bcc1445a30878979bc55a2c0955bf399b231203b90c651b6afe0e242b5a543250b142f7291ed753d816098f7913302a8ce91641716623d4fc2ac6772aa5f3674042b7c4a18a2186289a4ac4e200774596ca03e6798c7506b984999db6ac142586bae0799f1e776f9f5247dc574d8556ddf9bbbc4ca3643263457f74248010d62d4311268360aecb4902b450bf2050ecb8ba7a92820d233f5a14ed31225a1d17ca6f19e825894cfb1807d922cbd60761134be419144bcf72006366a4460137ad9136c113f05eb54c409520edc72e4150cc3a24b0f819eec11bbd19ca9645b0810a60b4a8a9e9c3955396a1653955b047bcf4f98433c27236c570d75f809e44aaf2dc33665826351872c293350ab324518c8c0c80b521c80c81a56bdc968a5650315a830c8bb17532c62ccc23b1d46412c256b224fd4674491803501d0143125c7577239689965b6989ca561793c0f85c62a9e13487da17662a7188c70b1040a67ed4c3f85e74e3691822fb96314d6134fe6a626b3cbe1461d62a7b573b2cc75579ffa22967e36ceb2a1aa0b71875a22751d706b72ca9ecd0c8100ad0aa58009a5c83fffe91759e6baa0a9345af99fe3b69509dbc84032868844ab3f65bb1df8beadf36442e48e339c967023a525411544c789a2f04dacd06ffef78302210450b931f6b4c32aab34a3f5260b810f4c9a946fc22d3baabaa80ba8d9955d6dc35e8609b4256b482cdc9d8977c1a47a354e7c527fdb1672e166917b95cd6351820261daab361f8a2dcbb240c55abd6a8105e5291b427b566d731e6b7047189cff20d8b120e0b3e72472d1b0086812200fd3698e23f06e4f4e08bbb54cc2f63601b7f85accfeea2d17964c66b5194b0f08e18519faaee194e3c102823062",
        decaps_key_t: "e00b3f9d338de90488973787b0916a4a9ae8bebf4e2bc07a7bc18f1a62215182",
        ciphertext: "d81018a94f8078e02105beaa814e003390befa4589bb614f77397af42d8e8150796f2c88a4efca81b8cf93c0ae3716c54ec1b045e3875f38c2dd12d7f717bd7fb701a9fecda5ed8b764c9a35d4a5c1d8930f6071f653eebb2d1afa77debb8302d16f17e0f5f3920a71a4d49beafa0e1c7e443f8abca64a65a9e81a97e7357bf902573363c0e1a12e5228036828e3f759121fada92441fe334e85d79347e470d2fed945541d832c54baaa3cb7526c3853954db4f73547cc7c27fd38398bfa7704952cb841e38b270e4db7435f0ee22f57d7ad3270bd0c88e71b4b864cf2277c65daa10a6dad4c7abecd95cc4ebec39c08404b522e4ecc1545713f76bebd3b5a0f2feb3461936065dbd13f6a1f61e1b142a2af2e5a482ba2c50cf0317049c0b3bfd6d5e9240eba9111d2030fdea17e33b6524020d30b0c4f8069285f3a6ca267d287d01e827d8422bf5426e11688bfc73756af1841b1c87e126cb50c914b5b2b8673488ad3b074cad77a3840eb12dd688f313ee1e9ff8c479a678f276356fc9d65e1d5b4c1e9855b4175db144f7767c12061769190fe6b5e51563b91f94d131a2b796bd2980ed0dab4ae7a7110e920007a757158a5eb8662cbf89ddffe9d8196821313cdc00108853fc4746b111d5b56da638d8ed2973918960f5dfe93ead3ae521e957cec3c8d843e8fce234c70ad055177f235439d6098bdd771b1cfcfadaab4f50a7378185c62409f383c8ff658c2a2af66498cfd81e962766ac6b774e88424fb4f331837d0a28502708477caf8780a156d723f68fca791e1cd2397bfc2b24c77c765d9b2af36f732d52107517efd8157b283b440a613f756c364ca108971a8878199a93f260baec3e850033cc032c2e53f823576affb4d3b116e2d16049152c35aaa263ab376f0ad5ede6a749607a283e3016e62191c0e8fde33e718cd989591c9a205d608d99fcb8a7471603d716cb01b56328d7d880aec2851f4e6d8b5016c25647e9026ebb441543e8012dbfcf078d4012b8c39184dd64f3821b4774ae4e36365f8baf2bd1f6667c017a1e65ff8a1554458fb3f367c02721752bfa56fc7fd566ae95ffb208f919ef12f4cf8a2fdd141a8df559bddb7b8d1f04ee6d4cf7805d142989caf216dfae985faaab9974f6d9f8aa1129084db8db912b1655f595ffbaa66491ab4655fd734cfd4bb0c0289d4bcc8fc5e9943b351cb147c8db059a24004d1c3e3bb4c14a881e5101acb736c65c5d579acb67ee85a560277b43338fe79d34b772c5da001da3b5a3383dd81319a0b4542e6d7e46eed5314cc70eb231de27b6e760db598ba19995cf69be0e4458e35f3f274aca2455d43fe3344e183c6dc47c857dbe9907b41e41006d91b25adcafc098fe66f7554be8dad493c4f4b1dbf7a51464139db474afab5572f92a2232b59be56a72c0505149dae5cde1e602877037de7802b5f6fa47a4c9a3e52d6ca15339920254e9ffb53c7b834cc0288ed9905a1841e9390ea94a8898bd4c6b6d6027e4d43c7867242515bbeefe12340fc6b3d57762f8badb69433f9c6d060f85f5e5c6b6803a816d141c075f63541ad10",
        shared_secret: "e5ba94031ea6efd69c09c254f6d9783136ba6037e2d4c43bcccf19d6f3f4343a",
    },
    // `draft-irtf-cfrg-concrete-hybrid-kems-04` Appendix B.2, vector 1.
    OfficialVector {
        seed: "0101010101010101010101010101010101010101010101010101010101010101",
        randomness: "65656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565",
        encaps_key: "ec7b50cddc8360f98b189bac73d395ef947b37d8453886a253269f7b18b9eb78c1b63212471a0f979793f9936b3f496f4b5394ea69c2a35729f91c688f6bbbb864cd5e87108676c4014c2ba98204f911becae33a71e832ac012bb827578810955f8c6e2d26c0b17b7ba574990884546ba58bf6785721f3854f434cfea602e8595c71642e8d4c70934b7e54c638f5a13e1a136bc86565e6b40abc163ca65650baf953de7bb99b138ac1b695023103c9b417853c9d42e54fdb816174659d85a783e3d4613db1cbbaa63fb667a4a636804b6c4ae821ac5d6556688bab1dc10d6779b485c63c0ddacb91837c4ff3402e6214188072b4186a39c65bde524c683c95d3c8b65e37104f551b6a3602eda50b787182d703ac6a221428b4553e3b99c2b251ef642e31256c329b21d1246a71456fce700d7f50cfe5390a1c37bc133809f102c22914a1402c205c0512b733afeea04411ca5ebb0bca9392b1ee23935eb196024732daa2a1f79358e6e74b73c965a9e74778dc6921442b19328f6216a5e814ccc0639a863a437a614def5a61f38852151011b04a37bbc78c1eba4d8d1b3a1622a0dff74d25c731abb2a5fe5919f835bd3dd97330cbb7dba0b74260c963402160c4017d92256a3713c9e77ea0f4901accbd38715511784c9ec287dd85a769e081854b32aba9322a3840f6065133228c41851afcb40ea509cfbb86145fb8853ce14c649691136b8660b0077f3b2f9da82d483c1414c39a9777665899131a8336fb828480986df102628d10b54239cc20231457d4bbb7016f76029661f14ffd3532e2f8494e1613430730ab915683c3c8c4db2b4373a3057a097e23333605398b15cc4d6ac3fbd0732f21026bb0cd51fb738a740467114e7c66256b830022f28c028392cff8013d617c77a47bbda11c4a522f8f2b49f2822cc06338605671fca4518df9b3c506532c9cca3175330f8733ce11cb3fd8b95239ceebc9483cb68bff43b622911fcf4a9c57c226caa38bf0b081535999f573016b14563ec4826dc281dbabc633868a1d903d59207fc662a293735085c01f40b5b56cbb795ecabfad709d611cac73eaca579768213c18c969c59be58fcef6bdd8a85192907cd0773f81eaa24be07e0d620e9685acb0c6b0f54b47dffb510384241c4b733fe08dacb2852b2b74cc014e974a5e9db35d80d7b83ad31da1487a0170ba7fbc1c551a6f1eecb572084180b256962748d5e3200b731ac7c3928585a153b167c92a48cd91668c773707c054af16aa7bfacaa161a620600e8d08cc97601a53391da0247e5fca60cd1bb65ec0417177a9eb78cde5aa1dfae34e948417b3cc0b223803f5f40e8ae3a382848ff80c4185824076423ae4c137bd30bd81f04095c20a01e0a49f664f8f2b7f6bf6a990993cbc0596a514ccebc578c6418e825903ae11ac52831c6a48c67727409ed7274eea03eef32094271b02d4535563aa4924a2666871a4b690540c78b06043bca31ca4e42a03650ecab74792017217d10615d0acdee124e3222c90d79362207e4f7779e097501cf140b1a3431ee0cf27b23a50373d59976d82b5b1ce165f4aa1361157afad564081c85777584dd6058a1a4663b53234d7264fbac6877351d1928c6780f77d47209337271e305370df9aeffb74d7c75de55c006e2b2a979aaa76aaed9e76fa61e2a0a9aff50c054b3f819ee2da1cc9134008b9f5ec05",
        decaps_key_t: "a20315485f73a3c17e18a3f155ac33e9a980896b2f17dc7f96a9495d95840560",
        ciphertext: "600ecf4026683898d0e339eeea9ebd437a4a802952bf32bfa326b48eb74946d0cdd5437e70df4b6b7acbf79efe60ddcde985acfd8c2d23775e1ecc54eb6ee03dcc9b4aac150172737831adfaf0e63a4782bad2a785b9c39bf5e34640ea3da447efc2a03e23a337ad1f542c32c2eb46f7b88d0bfba87d8efe8cd4456e6f21beebcf3dd502b53d537395750ce963d289eff74621545d4a5d9262bd14b3dddd4ef880e65cbe8f2f8aad826f57f727a60aaaeee8c69e89af6c539fd4f267c44bee8b5385a460a7c8e4a809959df86c1136ee23e7544cfa7524c6c04ed9ec29aed307b5dfd0108f29294aceeb517a098b8cdbad5911bc75e96258bbf38a20288c6911b2346f842c0943bf8e9c34a0a8e518e92c8761c6efe6b1d3ea8aed9b2c4feacfbf3559f3a5e46e4dfddf81936183d4d1f9c8c1616b14db2057435ad71655d743fad4987a19e821d0ac666ff3e46b7cc0e90b85e1966962279a48afe2e9bbce89c819a8ba52476af074a071495398bd497f4d4f34026025452975cfdaa3e7e183a962bda009108221ecb20d218c42e38774019d2dc32621278b5e88f99b62a9e746d16c1691ccf3e7e9185c3c493e7617f451f632c161fbe6d8ac3217f10ed4bfeee47e4960ec4a53e4852ca0241543848422044a67567a83e09d8e74b9d11af17d53c49565ca53deda7c4df076a3e1b6368b1931d81db93e87f75bea6924a321376fe73b5a5b07b80a98dc3ab8d14732540f1b4b7176e274a905d453eac1caafe2bfe4e6c904556ca91b01b2302215ab3dfe6b49f46963df632a9e7cb8439cd5ee56a1f8e2cd3faae5d8f3462d0ff931f5038cfa70259d963163d6163ef22b0c32081bff2763e98da87817048d4ce755e5d2b1cfe7d6eeab0fdbe766c95f125537a04bcf99026f9bd5be3b26b9b7614f132f6747dd6d96009a85ae6cbb1a14b9231099b67b04d7849875b6492f3b6482f8bdac305f7ec29f28ef4739934c6a7a2800fbdbff6eb2237d6a085ddfab8519db1d2b1e63aa6cb9b3b044278947dc3bcd329aa427d13267f93a6cf2aee8a2ab74d4288fe0b676ea85586834ab57e863d4805703eb8bf6e71fbb11a386e7b64a0d661dbd05f5e2924f1419bc799a089d44dda9066c6c503f8c80be8daa99bd48338daeb4911acf19328103c96f40a77ffd827d52294ba21ad1d52fc27e8b12ad65887024f41e63fcfe654152676ac363f2377c5b0b437e075897e33dd8d57227fc5a536629efad998a279103150e7d47e4b7d11a0d649d146c6560c48c9c0c56c811cfa6f3f62cf717ae571597bc297deed887672d8a8cec2929c2b55b95f26bd5d10ef30c0c4a6295d5ca601538f5a20ac1064d2f4c2a078af1b1629a0c203ad047125eb9dce0d1260eef19cd4ad8ec5d73a01ba23e266cc6dd266c5a81af58ccf1b5ce0440efdd1fe7bb42177679b5e5095ffa0d453bc17b8921008531c2d096a3a4a48563370462a59fe1faff2a81603f2d09ca2e0beac44204a4e03aa852745b1747bb6c424206ae093ecb917897fb41b1fcf75c1227fa08876056a5ed07ac44fe0c116ec2de80b8e523959d7824",
        shared_secret: "750300db25bff9620e893c2c6fcab9bf04d7f2e543b5b39420485626fa274908",
    },
];

/// Expected `XChaCha20-Poly1305` ciphertext for the deterministic
/// key-wrap vector below (independent Python computation).
const WRAP_VECTOR_CIPHERTEXT: &str = "1470f6d5b51cb677fa950ef0220d175e4349d32f64278e5725dc43a571950a864d9023baed9fe22c2e354f981e831660";

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length");
    let nibble = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            other => panic!("bad hex digit {other}"),
        }
    };
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

#[test]
fn draft_mlkem768_x25519_vectors_derive_encaps_decaps() {
    for (i, vector) in OFFICIAL_VECTORS.iter().enumerate() {
        let seed: [u8; HYBRID_SEED_LEN] = hex_decode(vector.seed).try_into().expect("32-byte seed");
        let keypair = HybridKeyPair::from_seed(&seed).expect("keypair");
        let expected_ek = hex_decode(vector.encaps_key);
        assert_eq!(
            expected_ek.len(),
            HYBRID_ENCAPS_KEY_LEN,
            "vector {i}: encapsulation key length"
        );
        assert_eq!(
            keypair.public_key().to_bytes().as_slice(),
            expected_ek.as_slice(),
            "vector {i}: DeriveKeyPair encapsulation key"
        );
        assert_eq!(
            keypair.x25519_secret_bytes().as_slice(),
            hex_decode(vector.decaps_key_t).as_slice(),
            "vector {i}: SHAKE256-expanded X25519 scalar"
        );

        let randomness: [u8; 64] = hex_decode(vector.randomness)
            .try_into()
            .expect("64-byte randomness");
        let recipient = HybridPublicKey::from_bytes(&expected_ek).expect("recipient key");
        let (shared, ciphertext) = hybrid_encaps(&recipient, &randomness).expect("encaps");
        assert_eq!(
            ciphertext.len(),
            HYBRID_KEM_CIPHERTEXT_LEN,
            "vector {i}: ciphertext length"
        );
        assert_eq!(
            ciphertext,
            hex_decode(vector.ciphertext),
            "vector {i}: Encaps ciphertext"
        );
        assert_eq!(
            shared.as_slice(),
            hex_decode(vector.shared_secret).as_slice(),
            "vector {i}: combiner shared secret"
        );
        assert_eq!(
            hybrid_decaps(&keypair, &ciphertext).expect("decaps"),
            shared,
            "vector {i}: Decaps shared secret"
        );
    }
}

#[test]
fn deterministic_hybrid_key_wrap_vector() {
    // Full v2 envelope construction over draft vector 0: recipient seed
    // 0x00*32, encapsulation randomness 0x64*64, plaintext 00..1f.
    let vector = &OFFICIAL_VECTORS[0];
    let seed: [u8; HYBRID_SEED_LEN] = hex_decode(vector.seed).try_into().expect("seed");
    let keypair = HybridKeyPair::from_seed(&seed).expect("keypair");
    let randomness: [u8; 64] = hex_decode(vector.randomness)
        .try_into()
        .expect("randomness");
    let plaintext: Vec<u8> = (0u8..32).collect();
    let wrapped =
        wrap_key_hybrid_with(&keypair.public_key(), &plaintext, &randomness).expect("wrap");
    assert_eq!(wrapped.kem_ciphertext, hex_decode(vector.ciphertext));
    assert_eq!(
        wrapped.ciphertext,
        hex_decode(WRAP_VECTOR_CIPHERTEXT),
        "AEAD ciphertext (HKDF salt limnifs-keywrap-v2, AAD transcript)"
    );
    assert_eq!(
        unwrap_key_hybrid(&keypair, &wrapped).expect("unwrap"),
        plaintext
    );

    // The combiner and AEAD transcript bind the recipient: the next
    // vector's identity cannot unwrap this envelope.
    let other_seed: [u8; HYBRID_SEED_LEN] = hex_decode(OFFICIAL_VECTORS[1].seed)
        .try_into()
        .expect("seed");
    let other = HybridKeyPair::from_seed(&other_seed).expect("other");
    assert!(unwrap_key_hybrid(&other, &wrapped).is_err());

    // A changed encapsulation randomness changes both halves (fresh
    // ML-KEM m and fresh X25519 ephemeral scalar).
    let mut randomness_b = randomness;
    randomness_b[0] ^= 0x01;
    let wrapped_b =
        wrap_key_hybrid_with(&keypair.public_key(), &plaintext, &randomness_b).expect("wrap b");
    assert_ne!(wrapped_b.kem_ciphertext, wrapped.kem_ciphertext);
    assert_ne!(wrapped_b.ciphertext, wrapped.ciphertext);
    assert_eq!(
        unwrap_key_hybrid(&keypair, &wrapped_b).expect("unwrap b"),
        plaintext
    );
}
