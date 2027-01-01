//! Seed corpora for the cargo-fuzz targets (`fuzz/seeds/<target>/`).
//!
//! `target_seeds` maps a fuzz target name to valid, deterministic seed
//! inputs built from in-tree conformance vectors and unit fixtures:
//!
//! - `codec_decode`: valid containers for the 0.4 codecs/transforms
//!   (`PCD1`/`PCD2`, `PCJ2`/`PCJ3`, `MLF1`, shuffle+xz, text-xform,
//!   xml-xform, brotli-lw), input `[selector][expected_len u32 LE][stream]`;
//! - `slab_decode`: valid `LIM1` slabs carrying those containers as drop
//!   records (one combined slab plus per-container slabs);
//! - `lmsk_frames`: valid `LMSK` v1/v2 containers for every codec the
//!   target's selector covers (the 12 seekable codecs plus the 0.4
//!   transforms), input `[selector][container]`;
//! - `metadata_blob`: valid inline metadata blobs from the conformance
//!   vectors.
//!
//! `None` means the target keeps the historical conformance-manifest
//! seeds written by `examples/dump_fuzz_seeds.rs`.
//!
//! The committed seed files under `fuzz/seeds/` are produced by:
//!
//! ```sh
//! cargo run -p limnifs-conformance --example dump_fuzz_seeds -- fuzz/seeds/<target>
//! ```

use std::collections::HashSet;
use std::fmt::Write as _;

use limnifs_core::codec::{
    self, CodecTunables, CODEC_BROTLI_LW, CODEC_ML_XFORM, CODEC_PRECOMP_DEFLATE,
    CODEC_PRECOMP_JPEG, CODEC_SHUFFLE_XZ, CODEC_TEXT_XFORM, CODEC_XML_XFORM, CODEC_XZ,
};
use limnifs_core::hash_section;
use limnifs_core::seekable::{encode_seekable, encode_seekable_v2};

use crate::builder::MetadataReferenceSpec;
use crate::vectors::all_vectors;

/// Codec selector order for the `codec_decode` fuzz target (keep in
/// sync with `CODECS` in `fuzz/fuzz_targets/codec_decode.rs`).
pub const CODEC_DECODE_CODECS: [u8; 7] = [
    CODEC_PRECOMP_DEFLATE,
    CODEC_PRECOMP_JPEG,
    CODEC_ML_XFORM,
    CODEC_SHUFFLE_XZ,
    CODEC_TEXT_XFORM,
    CODEC_XML_XFORM,
    CODEC_BROTLI_LW,
];

/// Codec selector order for the `lmsk_frames` fuzz target (keep in
/// sync with `CODECS` in `fuzz/fuzz_targets/lmsk_frames.rs`).
pub const LMSK_FRAMES_CODECS: [u8; 23] = [
    0x01, 0x13, 0x02, 0x03, 0x04, 0x05, 0x06, 0x10, 0x0C, 0x12, 0x14, 0x11, 0x32, 0x33, 0x34, 0x35,
    0x36, 0x37, 0x38, 0x0A, 0x0E, 0x0F, 0x3A,
];

/// One named seed vector (file name + bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzSeed {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// `slab_decode`'s plaintext cap (see the fuzz target).
const SLAB_DECODE_MAX_PLAINTEXT: usize = 64 * 1024;

/// A valid compressed stream of one codec plus the plaintext it decodes
/// to (used to build `codec_decode`, slab and LMSK seeds).
#[derive(Clone, Debug)]
pub struct CodecContainer {
    pub name: &'static str,
    pub codec_id: u8,
    pub plaintext: Vec<u8>,
    pub compressed: Vec<u8>,
}

/// Seed inputs for `target`, or `None` when the target uses the
/// historical conformance-manifest seeds.
#[must_use]
pub fn target_seeds(target: &str) -> Option<Vec<FuzzSeed>> {
    match target {
        "codec_decode" => Some(codec_decode_seeds()),
        "slab_decode" => Some(slab_decode_seeds()),
        "lmsk_frames" => Some(lmsk_frames_seeds()),
        "metadata_blob" => Some(metadata_blob_seeds()),
        _ => None,
    }
}

// ── fixtures ─────────────────────────────────────────────────────────

const JPEG_BASELINE_JPEG: &str = concat!(
    "ffd8ffe000104a46494600010100000100010000ffdb00430006040506050406060506070706080a100a0a09090a140e",
    "0f0c1017141818171416161a1d251f1a1b231c1616202c20232627292a29191f2d302d283025282928ffdb0043010707",
    "070a080a130a0a13281a161a282828282828282828282828282828282828282828282828282828282828282828282828",
    "2828282828282828282828282828ffc00011080030004003012200021101031101ffc4001f0000010501010101010100",
    "000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d010203000411051221",
    "31410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a",
    "434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a9293949596979899",
    "9aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1",
    "f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100",
    "020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f015",
    "6272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a63646566676869",
    "6a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4",
    "c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00d7",
    "d3ad195c162c14679c631eb5af1c61b7380c03b8031d0ff9c554b75126c0ef23e0fdd55c67f97a56ac40ab1cb1571f28",
    "dbd147a0cf73fe3e95cf522dbb9d53518c6cb6febf42d42bb8801cef63c1c60e3231fa0355fc413c90db46b922490938",
    "3d3030d8fcf9fc0d5eb64e0aaafcdbb24019f6f4fc2b135694cba9cbb76ec50132a3001079fc324fe06950a3cd52fd11",
    "cf453a956efa6a416a30e0ff000c6c718e7e523ae7f135a56998253cb14718257ae7b7f5aab6f17964164040ca9cfa7f",
    "77fcff00faf42171186c3743caca395fa735d757962af2d8deb49dee9eabfafc8b8b2f9c8b1c08e01e4961c1ff003fd2",
    "b135eba56d402c64b8b64dbf7b70de7fc8079ad8f3d960925768952352cde5f2d81e9cd72d1319652e54b3365c86c649",
    "3d4b7a77ae5a5885ccdd35b19e122e527564f52fdba190ba8462d9e99254e3d8715a16f19015897eb8dc3a76e38e9f87",
    "e355a15fde124a87e0004f3f8647f5ad08485750cdbb2304375c7bfa0ebea3e95bd5e586af6156973327793c9b79262a",
    "18aaee09d01e3803dcf23fce6b971b839dd83292486ddc127ae7df9ebefe95adafcf22dbc70804190e1875dca3dcfd47",
    "ff00aab2add4b94322e00eb9e4e727f13fe7be71952c4da3cd05b9ae1616839bddbfc17f4cb30392aa46d5e31d40e3fc",
    "38e9f4ad0b7521f00ed1804fcc3df800ff004aab6c854a2b03f776e47e3d3f5e47e26b4ed50804e320e371504f23fdde",
    "3f5ae3ab79bbbd4caac9dffafebfe014b5f94c76491c641595b04701b00e7b7be3f5ac8b68db1963f30e79e3db38edd8",
    "e4fad5ad667f3ef4c4acecb100a49ce3d49efcf6e9da9b0212148c124640fcbd3e9dabb6852e5a6afd4de9ae4a4bcf5f",
    "ebf02d21214655a35231c1dc0fd47357e04da412154e33c1e3ea0fb5558e3780ab1937237ca3d791d31ffebabf23adbc",
    "13ca5b88d0cc327001e781fcab827cd51eba9cb564eed2567fd7c8e7758916e35275f97f74366154e3a73fcc9c7d453a",
    "04624945cf5dc01c7ebfe7bfad410825cbb649cee66ffc780c7e2466b46de10426e907042e47040ce3fa1fcebd0f66a1",
    "1513b64b915bb7f5fd742d4298031bb71c70780463a9f6e78feb9ad042a2069082ca8a58b1623200ec07d38fe755ed63",
    "4707206de588e9900e001edffd7a8b5b6f32c36c99db2be029046ec1c93f9e07e759c69734944e0b7b59a82d6ffd7f5f",
    "d5f122491e47965085db258a1c104f52074fc055f802b3af43bba0fef1eb827d6aa451201be10d9519c03906ae5a9694",
    "ac848c3fc8f83f9119fa574d7c45386dab3beb269db6febfafeb7fffd9",
);
const JPEG_PROGRESSIVE_JPEG: &str = concat!(
    "ffd8ffe000104a46494600010100000100010000ffdb00430006040506050406060506070706080a100a0a09090a140e",
    "0f0c1017141818171416161a1d251f1a1b231c1616202c20232627292a29191f2d302d283025282928ffdb0043010707",
    "070a080a130a0a13281a161a282828282828282828282828282828282828282828282828282828282828282828282828",
    "2828282828282828282828282828ffc20011080030004003012200021101031101ffc400180001010101010000000000",
    "0000000000000304020501ffc4001801010101010100000000000000000000000302040001ffda000c03010002100310",
    "000001aec1acd54de1f0f14950d6d0d9cb297a0e8bedf2eb9669282a864245f1ad5ca802e77a74e875a0f139e27264d1",
    "ffc40020100003000300010501000000000000000000010203112112041022233141ffda0008010100010502c722423d",
    "436a649e3deccf5f64f444995ef24ad0b86f8bae7a4a37a9112677a8942fd4676fc64924ccf76bd9199f964423f8b7b4",
    "25a1fc5225128cdd8489e9ffc4001c1100030003000300000000000000000000000102031121122232ffda0008010301",
    "013f017a488f6a2d9896df932decc4b9b2993c9298f87d3d167fffc4001c110003010002030000000000000000000000",
    "0211010321122231ffda0008010201013f016c112b0d33e8bc9dfa8d305e4eae0dd88b14dac78cc862dd83f22e1fffc4",
    "00201000010401040300000000000000000000010010112151203141714261d1ffda0008010100063f027192ba680abc",
    "572e5bea26ab1a095ede073a00cab78c361ba79525b744e2db76be55295fffc400221000020201040300030000000000",
    "00000001110021314151617181a1e191c1f0ffda0008010100013f212836d46337660bd6cc0a7f1999f05ea7391da048",
    "09f30652c8b2ee05192e0094394715a40d00b72a490aa9a81c7c876bf1a2383080067542b1326eff00702c117ea6037d",
    "c34968352ddf9387430205ede628c05e6135cc1e0e54865f706f25c880d240481d941fabe4a6124520e20c6087e60ad8",
    "4014568a104e83b83db813e4006dc022433951491cfb8453606a106d84e6cf64fb985f0823d661d38163780cbd474dd4",
    "67ffda000c03010002000300000010a06059cb9e23648152ffc400211100020202010403000000000000000000011100",
    "f0213141516181a1b1c1e1ffda0008010301013f101406afd402d3c6611b0722fc4310d98c4499ec9f4298676fe405f7",
    "cdf50cc8011be202ae96f112c72edac082b56ddfffc400191100030101010000000000000000000000000111312141ff",
    "da0008010201013f106374ec78892e05534c36bc270e96f5f4997d2cef485088327acfffc40025100100010303040301",
    "01010000000000000111002131415161718191f0a1b1c1d1f1e1ffda0008010100013f1032a026f111bd0410061187d8",
    "a90039acc431247c0d4a44458710443cdfb3420ba888bdc667bb537ba385ca74fda8538dd459f7f2802276c4fd06f410",
    "c6ba09fada8a9286cd0362757fbb55b750204f1b76a5c72262011bf695ecd4a114254edebdd444306e37e8bd4cb53220",
    "6d7a676a43212ae5d9ad2a26962554705a9011ce218d2d6c76ef530050311b58396e7b3441d8b54c0ae679be79da9d43",
    "04642dfcb63a52111840b673607f29d60c24b1019d398f9a892acbdedc4c69a32ef570a8b405bf693f6902b821328e76",
    "33b9d28c022a0660e5ea7f948dc0199bb32f77dd661d11dc3be3e6e77694162462416e787cd4f9244b31baeb7d31a53a",
    "2215243c6dd34a6825022cc1ea5ea70a244d9b751e2b404da918bfdac7529cacd980c7cfbaef50845c8b361232f17b7e",
    "cd30c14924481a074b7dd1aee653845ca18ec51c13a0dd985de934c137b988ff00694f6289601bd8faa0ae659fa023ba",
    "4d0244b248b2131f8f9a0d90c91890600e3fed664b3109632be60f347229098191a4a8918ef849e95fffd9",
);
const DEFLATE_TEXT_PLAIN: &str = concat!(
    "66756e6374696f6e20627574746f6e5f302876616c756529207b2072657475726e2076616c7565202b20303b207d202f",
    "2f2068746d6c206c696e6520300a20202020636f6e7374206c6162656c203d20226974656d2d30223b202f2f20726570",
    "656174656420667261676d656e740a202020206966202876616c7565203c203229207b2076616c7565203d2076616c75",
    "65202a2033202b20313b207d0a66756e6374696f6e20627574746f6e5f312876616c756529207b2072657475726e2076",
    "616c7565202b20313b207d202f2f2068746d6c206c696e6520310a66756e6374696f6e20627574746f6e5f322876616c",
    "756529207b2072657475726e2076616c7565202b20323b207d202f2f2068746d6c206c696e6520320a66756e6374696f",
    "6e20627574746f6e5f332876616c756529207b2072657475726e2076616c7565202b20333b207d202f2f2068746d6c20",
    "6c696e6520330a66756e6374696f6e20627574746f6e5f342876616c756529207b2072657475726e2076616c7565202b",
    "20343b207d202f2f2068746d6c206c696e6520340a66756e6374696f6e20627574746f6e5f352876616c756529207b20",
    "72657475726e2076616c7565202b20353b207d202f2f2068746d6c206c696e6520350a20202020636f6e7374206c6162",
    "656c203d20226974656d2d35223b202f2f20726570656174656420667261676d656e740a66756e6374696f6e20627574",
    "746f6e5f362876616c756529207b2072657475726e2076616c7565202b20363b207d202f2f2068746d6c206c696e6520",
    "360a66756e6374696f6e20627574746f6e5f372876616c756529207b2072657475726e2076616c7565202b20373b207d",
    "202f2f2068746d6c206c696e6520370a202020206966202876616c7565203c203929207b2076616c7565203d2076616c",
    "7565202a2033202b20313b207d0a66756e6374696f6e20627574746f6e5f382876616c756529207b2072657475726e20",
    "76616c7565202b20383b207d202f2f2068746d6c206c696e6520380a66756e6374696f6e20627574746f6e5f39287661",
    "6c756529207b2072657475726e2076616c7565202b20393b207d202f2f2068746d6c206c696e6520390a66756e637469",
    "6f6e20627574746f6e5f31302876616c756529207b2072657475726e2076616c7565202b2031303b207d202f2f206874",
    "6d6c206c696e652031300a20202020636f6e7374206c6162656c203d20226974656d2d33223b202f2f20726570656174",
    "656420667261676d656e740a66756e6374696f6e20627574746f6e5f31312876616c756529207b2072657475726e2076",
    "616c7565202b2031313b207d202f2f2068746d6c206c696e652031310a66756e6374696f6e20627574746f6e5f313228",
    "76616c756529207b2072657475726e2076616c7565202b2031323b207d202f2f2068746d6c206c696e652031320a6675",
    "6e6374696f6e20627574746f6e5f302876616c756529207b2072657475726e2076616c7565202b2031333b207d202f2f",
    "2068746d6c206c696e652031330a66756e6374696f6e20627574746f6e5f312876616c756529207b2072657475726e20",
    "76616c7565202b2031343b207d202f2f2068746d6c206c696e652031340a202020206966202876616c7565203c203136",
    "29207b2076616c7565203d2076616c7565202a2033202b20313b207d0a66756e6374696f6e20627574746f6e5f322876",
    "616c756529207b2072657475726e2076616c7565202b2031353b207d202f2f2068746d6c206c696e652031350a202020",
    "20636f6e7374206c6162656c203d20226974656d2d31223b202f2f20726570656174656420667261676d656e740a6675",
    "6e6374696f6e20627574746f6e5f332876616c756529207b2072657475726e2076616c7565202b2031363b207d202f2f",
    "2068746d6c206c696e652031360a66756e6374696f6e20627574746f6e5f342876616c756529207b2072657475726e20",
    "76616c7565202b2031373b207d202f2f2068746d6c206c696e652031370a66756e6374696f6e20627574746f6e5f3528",
    "76616c756529207b2072657475726e2076616c7565202b2031383b207d202f2f2068746d6c206c696e652031380a6675",
    "6e6374696f6e20627574746f6e5f362876616c756529207b2072657475726e2076616c7565202b2031393b207d202f2f",
    "2068746d6c206c696e652031390a66756e6374696f6e20627574746f6e5f372876616c756529207b2072657475726e20",
    "76616c7565202b2032303b207d202f2f2068746d6c206c696e652032300a20202020636f6e7374206c6162656c203d20",
    "226974656d2d36223b202f2f20726570656174656420667261676d656e740a66756e6374696f6e20627574746f6e5f38",
    "2876616c756529207b2072657475726e2076616c7565202b2032313b207d202f2f2068746d6c206c696e652032310a20",
    "2020206966202876616c7565203c20323329207b2076616c7565203d2076616c7565202a2033202b20313b207d0a6675",
    "6e6374696f6e20627574746f6e5f392876616c756529207b2072657475726e2076616c7565202b2032323b207d202f2f",
    "2068746d6c206c696e652032320a66756e6374696f6e20627574746f6e5f31302876616c756529207b2072657475726e",
    "2076616c7565202b2032333b207d202f2f2068746d6c206c696e652032330a",
);
const DEFLATE_TEXT_L6: &str = concat!(
    "9595cb6e83301045f77cc528ab3e14856bf3549a6fa9486a5a24301535dd54fdf792a4abdc0c0236c81247d766e68ceb",
    "d19f42d37b398e21f4fe357ef8aedad13dca8f0c2e8c8397cb5a9e25decbafec76f211ba56dac63b8923999e53efbf82",
    "b4d5d1b572904d135cb78d37fbf3a783fb7455706f520fd57be77cb8004d2dd7107911730eba2e0effef27b1531aa6b4",
    "a8bed91cd4cd813607a28d4a1ba20dd156a52dd196e844a513a213a253954e894ed5a2a45a516ee332352ea3b88ce85c",
    "a573a2736a88725543146a56415905d1a54a974497dc8cba2a6057a0cb6297d60533fd7f47003600ba026007c012cc1c",
    "992d006b307300f600097507b255ed31735c1607ba39585a217d4880d501bba38f09b03cc8570c0ab010602374f3c14a",
    "809dd0dd37ac84d195c896fe707d001836c280ef1fbbaaa1f48961eedc21eccfcccc302c90b1d11f",
);

const PCJ1_BASELINE_CONTAINER: &str = concat!(
    "50434a31001d060000870d0000fd377a585a0000016922de36020021011800000047583a43e00d86061b5d000080220d",
    "46289b297bc4c94a23f42f7f6c8368a86b6273fd5585a74329b4ca0628a74dff51f7458170cb20a77e4eba1dd525659f",
    "89880278437e8fbc55122a65d6356a8bc694ad2f6425a85548b9d992c816261850a3b4c698e67e44e036437d3642d612",
    "4590aa685db3949d376d0f37e29a7fcf6d1628c85694cb7fa30ec7046715790a8247415e2bd45249dc0d9d8d5a9b1d1b",
    "c8ef42ab29238a2134324dc925791ee63c56824f3ff09d1bf1fcf568f64f267d1e5cfd6ecc82c38ef29b6f41663e47de",
    "9b8986f2f58466b9c1eb2f781a012d7fdecf0c8217e0f1006d0f8c4a75601fd4cc8d5b911281a5ba604fe9340acfbadd",
    "05eae8e8ae71215da5c71d2dd0373f7dc0a2e196d0843fb5bd4a3dbca7cf402cc9573fa300db140e6d3d4f97b2995d95",
    "4163834436e093486490d4d4ad5d6a48fc862b5e5f94bba50ab9502c69bebe05a176dac2254a4d1d371f3192682bfba6",
    "2309704e519c297062d09d3b9462b3a56a7389b56c9eb6a35717f8fa674bf665a1021ed1abcf5ad67b11f5475e71182c",
    "a9e0b578d9a2962f0e67c059f1a598f7c4415d768c2fa4ba225d34613d0a7b9047db3360059649ca23d30eddc2b95b8c",
    "3f4a7f277912dc94278a2e2ddbc071c745569326d5e4bef25be4ff92679fc48f49f2645b727abdeb0326c59571aeca32",
    "0a2e914a87ba0df37f3c5fa2ed5c9a11933e184feaa5b2007f0d3aa0562b915c841c0ee4c7cecb2ef88448141f5d0517",
    "9eaa4b063c9e8d9849db09353bc6b165a7da09d524c6580fd765039895e24d616afecb17690442ccae12c3883d30f14c",
    "83bb10f18d77fb1ff2fe0d764f663501e562f53868a7f5cdea1b3ddc8464032729dbb1b05ad4a982cb4040a21fcf5d1c",
    "83ba2507d49daed5f7a025eca3bd0f6dc1150ab38423937fa51f9e3073c486ffa0730ff6d12214f5f16ee6856fade101",
    "da707b96e47f8ee0763523c7e547d247f666dfeae22e4c281dc79df543d5914d6813acd2f4ab2148c6927e264d6c24ae",
    "8718c008abca37c8c5ca60619d7fd1f96bba4d0d8e9aa251c386629710f360359cb2904a98829f791651714e0f56cb40",
    "8b46f24fcdcd512c37d2ab4c218c3b297b3d8caf208028e7672aff1105de1c042e6c06b2e27fd62efeaf1cefb5c9bc21",
    "d2e0ae93062a5df8be6d3e21711f619de6845af0357cd0941eea948a342ea20bcdfa5506bbbaad811527a822a3695466",
    "16de8f4f9186744b0688783240295749fa154cfff3b4a3f0d5f293722765c8acf2511317029e49dabb76f251ad3dfb07",
    "583700e3ac966e07316fd148faef19c9c0065d71022280d616aa3857dd431ca86e5de4df484c6ad8d6b15bd74ff09ab9",
    "8a945fb96421357ff9867c3bd19af0d94df7d3ed999a69bec69fbc2fe48934974289f68e941d8411de91944dfb82f677",
    "2467d8d80f481ce09f2b5e8cbc982f4f08ce357570ae50db6477c73e8db58d0bdbfc9baba0cf04dbb53a0ed8431b8763",
    "46ad22e0437279fe987630b5e5a9f4ca07ad5d283154df8153de0727b12e8879b7bc1e5d40cb8300459294207302941b",
    "f0c946238a522c372495055b1c2079ef64ada23df5397d18069c68570c1c0caee76cf1d95f373fec0825ca93650c4d89",
    "dd8ee7322c33b271ca46c3d2de25710bc0a354b3f90994f02fece484bd8ad3e95e0ebc27df7a2b268505f84056198e53",
    "65a71bd7a7f4d67bb4e5825565f7d41a61708fd8d5d5caef0c22a2375edec7351323364478259d41682c8f0c420ebb8c",
    "1dc9f3f81d975b8958bfd9fa3dbff5e4770a84cbe8107715e18ccbbb5c1bcef2b4c4f269109a7d2302f92168cf7b4528",
    "81c0e0410708367e904ef35a86b261a747d277b6d71c15ac4ef98f94ccd6cb064be3f62b94e319ded7826e6fd79fcacc",
    "c27ac43e54b6fc0487d58bb9db6b494cf13af2c6cd0b071028bf016d393c7ac2a6d8f5962ef292fba407d90587d7f5c5",
    "265fc5c31a4f2151a0ca0d34a2d931c288cb46905e4cedcbe91bd48cbe18ab15fc49ac282d1dfffeaafd3d9af973ca81",
    "ea48f89214af8e619b0e08e35e04b2cb54a9af019acec039c0760f3f242fe9cd8aa1a1602ad88ff48d23ddb54cc270c0",
    "d8cd3b6924b727e4d8408249d8bd780600f7ccefc2c5a90b9d12d5817a73ebff3d5b8fdb1de1142622bbda83996d3405",
    "fc6718f2e4e75147202d4d3cd0c84f96411e885c9f3cad0000f71a33030001b30c871b0000149a06fa3e300d8b020000",
    "000001595a",
);

fn unhex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "even hex length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
        .collect()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// One dynamic-Huffman block coding `AAB` (from the precomp-deflate
/// unit-test fixtures); not zlib-produced, so the predictor does not
/// reproduce its token stream and the encoder keeps exact mode.
const DEFLATE_DYNAMIC_BLOCK_STREAM: &str =
    "058001040000004000000000000000000c00000000000000000000000000000000000000000000000203";
/// One stored block carrying `abc` with deliberately non-zero padding.
const DEFLATE_STORED_BLOCK_STREAM: &str = "a90300fcff616263";

fn gzip_member(plain: &[u8], raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
    out.extend_from_slice(raw);
    out.extend_from_slice(&crc32(plain).to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(plain.len())
            .expect("plaintext fits u32")
            .to_le_bytes(),
    );
    out
}

fn zip_entry(name: &str, raw: &[u8], crc: u32, usize_len: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes()); // method deflate
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(raw.len())
            .expect("raw fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(&usize_len.to_le_bytes());
    out.extend_from_slice(
        &u16::try_from(name.len())
            .expect("name fits u16")
            .to_le_bytes(),
    );
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(raw);
    out
}

/// xorshift64 byte stream (deterministic, no RNG dependency).
fn xorshift_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Text sample from the text-xform unit tests (word-dictionary path).
fn sample_text() -> Vec<u8> {
    let mut out = String::new();
    for i in 0..400 {
        let _ = writeln!(
            out,
            "    if (function_{n} < {i} && return_value != crate_name) return the function;",
            n = i % 17,
        );
        if i % 7 == 0 {
            out.push_str("  /* zend_string *value = zval_get_string(&input); */\n");
        }
        if i % 11 == 0 {
            out.push_str("The  quick   brown fox\tjumps\n\nover the lazy dog.\n");
        }
    }
    out.into_bytes()
}

/// Word-only source text (no XML markup) from the xml-xform unit tests.
fn word_only_text() -> Vec<u8> {
    let mut out = String::new();
    for i in 0..300 {
        let _ = writeln!(
            out,
            "    if (function_{n} < {i} && return_value != crate_name) return the function;",
            n = i % 17,
        );
    }
    out.into_bytes()
}

/// XML sample from the xml-xform unit tests (tag-token path).
fn sample_xml() -> Vec<u8> {
    let mut out = String::new();
    for i in 0..120 {
        let _ = writeln!(
            out,
            "<ATOM><NAME>Element_{n}</NAME><ATOMIC_WEIGHT>{w}</ATOMIC_WEIGHT><SYMBOL>E{i}</SYMBOL></ATOM>",
            n = i % 23,
            w = 100 + i,
        );
        if i % 5 == 0 {
            out.push_str("<BOILING_POINT UNITS=\"Kelvin\">3470</BOILING_POINT>\n");
        }
        if i % 7 == 0 {
            out.push_str(
                "  <DESCRIPTION>The quick brown fox jumps over the lazy dog.</DESCRIPTION>\n",
            );
        }
    }
    out.into_bytes()
}

/// Float32-looking payload from the shuffle+xz unit tests.
fn weights(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let b0 = u8::try_from(state & 0xFF).expect("fits u8");
        let b1 = u8::try_from((state >> 8) & 0xFF).expect("fits u8");
        let b2 = u8::try_from(((state >> 16) & 0x07) | 0x20).expect("fits u8");
        let b3 = u8::try_from(125 + ((state >> 24) % 3)).expect("fits u8");
        out.extend_from_slice(&[b0, b1, b2, b3]);
    }
    out.truncate(len);
    out
}

/// Minimal F32 `safetensors` file (the ml-xform unit-test shape).
fn build_safetensors() -> Vec<u8> {
    let mut payloads = Vec::new();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut sample_payload = |n: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let low = u8::try_from(state & 0x3F).expect("6 bits");
            let idx = u8::try_from(i & 0x0F).expect("4 bits");
            out.push(low ^ idx);
        }
        out
    };
    let entries: [(&str, &[u64]); 3] = [
        ("model.encoder.fc.weight", &[3, 2]),
        ("model.encoder.fc.bias", &[3]),
        ("model.decoder.embed.weight", &[4, 2]),
    ];
    let mut header = String::from("{");
    let mut offset = 0usize;
    for (i, (name, shape)) in entries.iter().enumerate() {
        let numel: usize = shape
            .iter()
            .map(|d| usize::try_from(*d).expect("dimension fits usize"))
            .product::<usize>();
        let payload = sample_payload(numel * 4);
        if i > 0 {
            header.push(',');
        }
        let dims = shape
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let _ = write!(
            header,
            "\"{name}\":{{\"dtype\":\"F32\",\"shape\":[{dims}],\"data_offsets\":[{offset},{}]}}",
            offset + payload.len()
        );
        offset += payload.len();
        payloads.push(payload);
    }
    header.push('}');
    let mut out = Vec::new();
    out.extend_from_slice(
        &u64::try_from(header.len())
            .expect("header fits u64")
            .to_le_bytes(),
    );
    out.extend_from_slice(header.as_bytes());
    for payload in &payloads {
        out.extend_from_slice(payload);
    }
    out
}

/// The gzip-wrapped zlib level-6 deflate fixture (predictor-mode PCD2).
fn precomp_deflate_gzip() -> Vec<u8> {
    let plain = unhex(DEFLATE_TEXT_PLAIN);
    let raw = unhex(DEFLATE_TEXT_L6);
    gzip_member(&plain, &raw)
}

// ── precomp-deflate PCD1 legacy container ────────────────────────────

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(*pos)?;
        *pos += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Convert a `PCD2` container whose streams all use exact metadata
/// (`meta_mode` 0) into the legacy `PCD1` layout: the payload is
/// identical except that `PCD2`'s per-stream `meta_mode` byte is
/// absent, and the magic is `PCD1`.
fn pcd2_exact_to_pcd1(pcd2: &[u8]) -> Option<Vec<u8>> {
    if pcd2.len() < 13 || &pcd2[..4] != b"PCD2" {
        return None;
    }
    let plaintext_len = u32::from_le_bytes([pcd2[5], pcd2[6], pcd2[7], pcd2[8]]);
    let payload_len = u32::from_le_bytes([pcd2[9], pcd2[10], pcd2[11], pcd2[12]]);
    let payload = codec::decompress(CODEC_XZ, &pcd2[13..], payload_len).ok()?;
    let mut out = Vec::with_capacity(payload.len());
    let mut pos = 0usize;
    let n_streams = read_varint(&payload, &mut pos)?;
    write_varint(&mut out, n_streams);
    for _ in 0..n_streams {
        let n_slices = read_varint(&payload, &mut pos)?;
        write_varint(&mut out, n_slices);
        // n_slices x (offset, len), then raw_off, raw_len, meta_off, meta_len.
        for _ in 0..(2 * n_slices + 4) {
            write_varint(&mut out, read_varint(&payload, &mut pos)?);
        }
        let mode = *payload.get(pos)?;
        pos += 1;
        if mode != 0 {
            return None; // PCD1 is exact-token metadata only
        }
    }
    out.extend_from_slice(payload.get(pos..)?);
    let inner = codec::compress(CODEC_XZ, &out).ok()?;
    let mut container = Vec::with_capacity(13 + inner.len());
    container.extend_from_slice(b"PCD1");
    container.push(0); // MODE_TRANSFORMED
    container.extend_from_slice(&plaintext_len.to_le_bytes());
    container.extend_from_slice(
        &u32::try_from(out.len())
            .expect("payload fits u32")
            .to_le_bytes(),
    );
    container.extend_from_slice(&inner);
    Some(container)
}

/// `PCJ2`/`PCJ3` container with its payload stored in the requested
/// mode: `0` = raw payload, `2` = xz-compressed payload. The encoder
/// picks one; both are valid containers the decoder accepts.
fn pcj_mode_variant(container: &[u8], desired_mode: u8) -> Option<Vec<u8>> {
    if container.len() < 13 || desired_mode != 0 && desired_mode != 2 {
        return None;
    }
    let magic = &container[..4];
    let mode = container[4];
    let plaintext_len = &container[5..9];
    let payload_len =
        u32::from_le_bytes([container[9], container[10], container[11], container[12]]);
    let body: Vec<u8> = if mode == desired_mode {
        return Some(container.to_vec());
    } else if mode == 0 && desired_mode == 2 {
        codec::compress(CODEC_XZ, &container[13..]).ok()?
    } else if mode == 2 && desired_mode == 0 {
        codec::decompress(CODEC_XZ, &container[13..], payload_len).ok()?
    } else {
        return None;
    };
    let mut out = Vec::with_capacity(13 + body.len());
    out.extend_from_slice(magic);
    out.push(desired_mode);
    out.extend_from_slice(plaintext_len);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

/// Convert a predictor-mode `PCD2` container whose stream has zero
/// deviations into the `PCD2` byte-exact re-encoder layout (meta mode
/// 2, issue #657): the metadata collapses to the predictor's single
/// config-id byte. Readers before #657 reject the unknown mode cleanly;
/// the #657 decoder re-encodes the stream from the config id.
fn pcd2_predictor_to_mode2(pcd2: &[u8]) -> Option<Vec<u8>> {
    if pcd2.len() < 13 || &pcd2[..4] != b"PCD2" {
        return None;
    }
    let plaintext_len = u32::from_le_bytes([pcd2[5], pcd2[6], pcd2[7], pcd2[8]]);
    let payload_len = u32::from_le_bytes([pcd2[9], pcd2[10], pcd2[11], pcd2[12]]);
    let payload = codec::decompress(CODEC_XZ, &pcd2[13..], payload_len).ok()?;
    let mut pos = 0usize;
    let n_streams = read_varint(&payload, &mut pos)?;
    if n_streams != 1 {
        return None;
    }
    let n_slices = read_varint(&payload, &mut pos)?;
    let mut table = Vec::new();
    write_varint(&mut table, n_streams);
    write_varint(&mut table, n_slices);
    for _ in 0..n_slices {
        let off = read_varint(&payload, &mut pos)?;
        let len = read_varint(&payload, &mut pos)?;
        write_varint(&mut table, off);
        write_varint(&mut table, len);
    }
    let raw_off = read_varint(&payload, &mut pos)?;
    let raw_len = read_varint(&payload, &mut pos)?;
    let meta_off = read_varint(&payload, &mut pos)?;
    let meta_len = read_varint(&payload, &mut pos)?;
    let mode = *payload.get(pos)?;
    pos += 1;
    let meta_len_us = usize::try_from(meta_len).ok()?;
    let meta_start = usize::try_from(meta_off).ok()?;
    // Once #657's re-encoder is in the tree the encoder may already
    // emit mode 2 for a zero-deviation stream: keep that container as
    // the mode-2 seed directly.
    if mode == 2 && meta_start == 0 && meta_len == 1 {
        return Some(pcd2.to_vec());
    }
    // Single stream: its metadata is the trailing meta_len bytes.
    if mode != 1 || meta_start != 0 || meta_len == 0 {
        return None;
    }
    let meta_pool_start = payload.len().checked_sub(meta_len_us)?;
    let config_id = *payload.get(meta_pool_start)?;
    write_varint(&mut table, raw_off);
    write_varint(&mut table, raw_len);
    write_varint(&mut table, 0); // new meta_off
    write_varint(&mut table, 1); // meta_len = one config-id byte
    table.push(2); // meta_mode = re-encoder
    let mut new_payload = Vec::with_capacity(table.len() + meta_pool_start + 1);
    new_payload.extend_from_slice(&table);
    new_payload.extend_from_slice(payload.get(pos..meta_pool_start)?);
    new_payload.push(config_id);
    let inner = codec::compress(CODEC_XZ, &new_payload).ok()?;
    let mut out = Vec::with_capacity(13 + inner.len());
    out.extend_from_slice(b"PCD2");
    out.push(0); // MODE_TRANSFORMED
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(new_payload.len())
            .expect("payload fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(&inner);
    Some(out)
}

fn compress(codec_id: u8, plaintext: &[u8]) -> Vec<u8> {
    codec::compress(codec_id, plaintext)
        .unwrap_or_else(|e| panic!("compress codec 0x{codec_id:02X}: {e}"))
}

// ── container inventory ──────────────────────────────────────────────

/// Valid containers for every 0.4 codec/transform (`codec_decode`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn codec_containers() -> Vec<CodecContainer> {
    let jpeg_baseline = unhex(JPEG_BASELINE_JPEG);
    let jpeg_progressive = unhex(JPEG_PROGRESSIVE_JPEG);
    let gzip = precomp_deflate_gzip();
    let safetensors = build_safetensors();
    let text = sample_text();
    let xml = sample_xml();
    let text_only = word_only_text();
    let weights = weights(2048);
    let binary = xorshift_bytes(2048, 0x1234_5678_9ABC_DEF0);

    let mut containers = Vec::new();
    let mut push = |name: &'static str, codec_id: u8, plaintext: Vec<u8>, compressed: Vec<u8>| {
        containers.push(CodecContainer {
            name,
            codec_id,
            plaintext,
            compressed,
        });
    };

    // precomp-deflate: PCD2 predictor mode (zlib L6 fixture) and the
    // PCD1 legacy layout derived from an exact-mode stream.
    let pcd2_predictor = compress(CODEC_PRECOMP_DEFLATE, &gzip);
    push(
        "precomp-deflate-pcd2-predictor",
        CODEC_PRECOMP_DEFLATE,
        gzip.clone(),
        pcd2_predictor.clone(),
    );
    let pcd2_exact_input = {
        let raw = unhex(DEFLATE_DYNAMIC_BLOCK_STREAM);
        let mut zip = zip_entry("legacy.js", &raw, crc32(b"AAB"), 3);
        zip.resize(256, 0); // above precomp-deflate's MIN_TRANSFORM_LEN
        zip
    };
    let pcd2_exact = compress(CODEC_PRECOMP_DEFLATE, &pcd2_exact_input);
    push(
        "precomp-deflate-pcd2-exact",
        CODEC_PRECOMP_DEFLATE,
        pcd2_exact_input.clone(),
        pcd2_exact.clone(),
    );
    if let Some(pcd1) = pcd2_exact_to_pcd1(&pcd2_exact) {
        push(
            "precomp-deflate-pcd1",
            CODEC_PRECOMP_DEFLATE,
            pcd2_exact_input,
            pcd1,
        );
    }

    let stored_input = {
        let raw = unhex(DEFLATE_STORED_BLOCK_STREAM);
        let mut gzip = gzip_member(b"abc", &raw);
        gzip.resize(256, 0);
        gzip
    };
    push(
        "precomp-deflate-pcd2-stored",
        CODEC_PRECOMP_DEFLATE,
        stored_input.clone(),
        compress(CODEC_PRECOMP_DEFLATE, &stored_input),
    );

    // precomp-jpeg: legacy PCJ1, PCJ2 (baseline) and PCJ3
    // (progressive), in both payload modes (0 raw, 2 xz).
    push(
        "precomp-jpeg-pcj1-baseline",
        CODEC_PRECOMP_JPEG,
        jpeg_baseline.clone(),
        unhex(PCJ1_BASELINE_CONTAINER),
    );
    for (label, plain) in [
        ("pcj2-baseline", &jpeg_baseline),
        ("pcj3-progressive", &jpeg_progressive),
    ] {
        let emitted = compress(CODEC_PRECOMP_JPEG, plain);
        for (suffix, mode) in [("raw", 0u8), ("xz", 2u8)] {
            if let Some(container) = pcj_mode_variant(&emitted, mode) {
                push(
                    match (label, suffix) {
                        ("pcj2-baseline", "raw") => "precomp-jpeg-pcj2-baseline-raw",
                        ("pcj2-baseline", _) => "precomp-jpeg-pcj2-baseline-xz",
                        ("pcj3-progressive", "raw") => "precomp-jpeg-pcj3-progressive-raw",
                        _ => "precomp-jpeg-pcj3-progressive-xz",
                    },
                    CODEC_PRECOMP_JPEG,
                    plain.clone(),
                    container,
                );
            }
        }
    }

    // ml-xform: MLF1 canonical (safetensors) and raw fallback.
    push(
        "ml-xform-mlf1-canonical",
        CODEC_ML_XFORM,
        safetensors.clone(),
        compress(CODEC_ML_XFORM, &safetensors),
    );
    let raw_model = b"not a model container; raw MLF1 mode fallback\n".repeat(24);
    push(
        "ml-xform-mlf1-raw",
        CODEC_ML_XFORM,
        raw_model.clone(),
        compress(CODEC_ML_XFORM, &raw_model),
    );

    // shuffle+xz.
    push(
        "shuffle-xz-weights",
        CODEC_SHUFFLE_XZ,
        weights.clone(),
        compress(CODEC_SHUFFLE_XZ, &weights),
    );

    // text-xform: word path and raw fallback.
    push(
        "text-xform-words",
        CODEC_TEXT_XFORM,
        text.clone(),
        compress(CODEC_TEXT_XFORM, &text),
    );
    push(
        "text-xform-raw",
        CODEC_TEXT_XFORM,
        binary.clone(),
        compress(CODEC_TEXT_XFORM, &binary),
    );

    // xml-xform: word+tag tokens, word-only (mode 2) and raw (mode 1).
    push(
        "xml-xform-tokens",
        CODEC_XML_XFORM,
        xml.clone(),
        compress(CODEC_XML_XFORM, &xml),
    );
    push(
        "xml-xform-words",
        CODEC_XML_XFORM,
        text_only.clone(),
        compress(CODEC_XML_XFORM, &text_only),
    );
    push(
        "xml-xform-raw",
        CODEC_XML_XFORM,
        binary.clone(),
        compress(CODEC_XML_XFORM, &binary),
    );

    // brotli-lw (large-window Brotli, codec 0x38).
    push(
        "brotli-lw",
        CODEC_BROTLI_LW,
        text.clone(),
        compress(CODEC_BROTLI_LW, &text),
    );

    containers
}

fn selector_index(selector: &[u8], codec_id: u8) -> u8 {
    let idx = selector
        .iter()
        .position(|&id| id == codec_id)
        .unwrap_or_else(|| panic!("codec 0x{codec_id:02X} missing from selector"));
    u8::try_from(idx).expect("selector fits u8")
}

fn codec_decode_seed(codec_id: u8, plaintext_len: usize, compressed: &[u8]) -> FuzzSeed {
    let selector = selector_index(&CODEC_DECODE_CODECS, codec_id);
    let mut bytes = Vec::with_capacity(5 + compressed.len());
    bytes.push(selector);
    bytes.extend_from_slice(
        &u32::try_from(plaintext_len)
            .expect("plaintext fits u32")
            .to_le_bytes(),
    );
    bytes.extend_from_slice(compressed);
    FuzzSeed {
        name: String::new(),
        bytes,
    }
}

fn codec_decode_seeds() -> Vec<FuzzSeed> {
    let containers = codec_containers();
    let mut seeds: Vec<FuzzSeed> = containers
        .iter()
        .map(|c| {
            let mut seed = codec_decode_seed(c.codec_id, c.plaintext.len(), &c.compressed);
            seed.name = format!("{}.bin", c.name);
            seed
        })
        .collect();
    // Forward-spec PCD2 meta mode 2 (issue #657, re-encoder layout):
    // a valid container of the newer spec; current readers reject the
    // unknown metadata mode cleanly, the #657 decoder rebuilds the
    // stream from the config id.
    if let Some(predictor) = containers
        .iter()
        .find(|c| c.name == "precomp-deflate-pcd2-predictor")
    {
        if let Some(mode2) = pcd2_predictor_to_mode2(&predictor.compressed) {
            let mut seed =
                codec_decode_seed(CODEC_PRECOMP_DEFLATE, predictor.plaintext.len(), &mode2);
            seed.name = "precomp-deflate-pcd2-mode2.bin".to_string();
            seeds.push(seed);
        }
    }
    seeds
}

/// Build a valid `LIM1` slab (header + drop records + solid window)
/// with one plain drop record per container.
fn build_slab(containers: &[&CodecContainer]) -> Vec<u8> {
    let window_len: usize = containers.iter().map(|c| c.compressed.len()).sum();
    let total = 56 + 50 * containers.len() + window_len;
    let mut slab = Vec::with_capacity(total);
    slab.extend_from_slice(b"LIM1");
    slab.extend_from_slice(&1u16.to_le_bytes());
    slab.extend_from_slice(&0u64.to_le_bytes()); // ordinal 0
    slab.extend_from_slice(&[0u8; 32]); // content hash
    slab.extend_from_slice(&u64::try_from(total).expect("slab fits u64").to_le_bytes());
    slab.push(0x00); // ec_descriptor
    slab.push(0x00); // crypto_hint
    let mut offset = 0u32;
    for c in containers {
        let drop_id = hash_section(&c.plaintext);
        slab.extend_from_slice(&drop_id);
        slab.extend_from_slice(
            &u32::try_from(c.plaintext.len())
                .expect("plaintext fits u32")
                .to_le_bytes(),
        );
        slab.extend_from_slice(&[c.codec_id, 0x00, 0x00]);
        slab.push(0x00); // solid_window_index
        slab.extend_from_slice(&offset.to_le_bytes());
        let len = u32::try_from(c.compressed.len()).expect("compressed fits u32");
        slab.extend_from_slice(&len.to_le_bytes());
        slab.push(limnifs_core::drop_record::NO_DICT);
        slab.push(0x00); // flags
        offset += len;
    }
    debug_assert_eq!(slab.len(), 56 + 50 * containers.len());
    for c in containers {
        slab.extend_from_slice(&c.compressed);
    }
    slab
}

fn slab_decode_seeds() -> Vec<FuzzSeed> {
    let containers = codec_containers();
    let eligible: Vec<&CodecContainer> = containers
        .iter()
        .filter(|c| c.plaintext.len() <= SLAB_DECODE_MAX_PLAINTEXT)
        .collect();
    let mut seeds = Vec::new();
    let all = build_slab(&eligible);
    seeds.push(FuzzSeed {
        name: "all-codecs-slab.bin".to_string(),
        bytes: all,
    });
    for c in &eligible {
        seeds.push(FuzzSeed {
            name: format!("slab-{}.bin", c.name),
            bytes: build_slab(&[c]),
        });
    }
    seeds
}

/// LMSK frame plaintext per codec id: the transform codecs need input
/// they can actually transform (a gzip, a JPEG, a model file); the
/// general codecs take the text sample.
fn lmsk_plaintext(codec_id: u8, containers: &[CodecContainer]) -> Vec<u8> {
    match codec_id {
        CODEC_PRECOMP_DEFLATE
        | CODEC_PRECOMP_JPEG
        | CODEC_ML_XFORM
        | CODEC_SHUFFLE_XZ
        | CODEC_TEXT_XFORM
        | CODEC_XML_XFORM
        | CODEC_BROTLI_LW => containers
            .iter()
            .find(|c| c.codec_id == codec_id)
            .map_or_else(|| b"fallback payload ".repeat(64), |c| c.plaintext.clone()),
        _ => sample_text(),
    }
}

fn lmsk_frames_seeds() -> Vec<FuzzSeed> {
    let containers = codec_containers();
    let tunables = CodecTunables::default();
    let mut seeds = Vec::new();
    for (index, &codec_id) in LMSK_FRAMES_CODECS.iter().enumerate() {
        let plaintext = lmsk_plaintext(codec_id, &containers);
        let selector = u8::try_from(index).expect("selector index fits u8");
        for (version, encoded) in [
            ("v1", encode_seekable(codec_id, &plaintext, &tunables)),
            ("v2", encode_seekable_v2(codec_id, &plaintext, &tunables)),
        ] {
            let container = encoded
                .unwrap_or_else(|e| panic!("encode LMSK {version} codec 0x{codec_id:02X}: {e}"));
            let mut bytes = Vec::with_capacity(1 + container.len());
            bytes.push(selector);
            bytes.extend_from_slice(&container);
            seeds.push(FuzzSeed {
                name: format!("lmsk-{version}-codec-{codec_id:02X}.bin"),
                bytes,
            });
        }
    }
    seeds
}

fn metadata_blob_seeds() -> Vec<FuzzSeed> {
    let mut seen = HashSet::new();
    let mut seeds = Vec::new();
    for vector in all_vectors() {
        let MetadataReferenceSpec::Inlined { metadata } = &vector.spec.metadata_reference else {
            continue;
        };
        if metadata.is_empty() || metadata.len() > 4096 || !seen.insert(metadata.clone()) {
            continue;
        }
        let name = vector.name.replace('/', "_");
        seeds.push(FuzzSeed {
            name: format!("metadata-{name}.bin"),
            bytes: metadata.clone(),
        });
    }
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_decode_back_to_their_plaintext() {
        for c in codec_containers() {
            let codec = match c.codec_id {
                CODEC_PRECOMP_DEFLATE => {
                    &limnifs_core::codec::precomp_deflate::PrecompDeflateCodec as &dyn codec::Codec
                }
                CODEC_PRECOMP_JPEG => &limnifs_core::codec::precomp_jpeg::PrecompJpegCodec,
                CODEC_ML_XFORM => &limnifs_core::codec::transform_ml::MlXformCodec,
                CODEC_SHUFFLE_XZ => &limnifs_core::codec::shuffle_xz::ShuffleXzCodec,
                CODEC_TEXT_XFORM => &limnifs_core::codec::transform_text::TextXformCodec,
                CODEC_XML_XFORM => &limnifs_core::codec::transform_xml::XmlXformCodec,
                CODEC_BROTLI_LW => &limnifs_core::codec::brotli_lw::BrotliLwCodec,
                other => panic!("unexpected codec 0x{other:02X}"),
            };
            let back = codec
                .decompress(
                    &c.compressed,
                    u32::try_from(c.plaintext.len()).expect("plaintext fits u32"),
                )
                .unwrap_or_else(|e| panic!("{}: decode: {e}", c.name));
            assert_eq!(back, c.plaintext, "{}: round trip", c.name);
        }
    }

    #[test]
    fn container_modes_cover_the_expected_layouts() {
        let containers = codec_containers();
        let find = |name: &str| {
            containers
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("missing container {name}"))
        };
        let deflate_legacy = find("precomp-deflate-pcd1");
        assert_eq!(&deflate_legacy.compressed[..4], b"PCD1");
        let jpeg_legacy = find("precomp-jpeg-pcj1-baseline");
        assert_eq!(&jpeg_legacy.compressed[..4], b"PCJ1");
        for (name, magic, mode) in [
            ("precomp-jpeg-pcj2-baseline-raw", b"PCJ2", 0u8),
            ("precomp-jpeg-pcj2-baseline-xz", b"PCJ2", 2u8),
            ("precomp-jpeg-pcj3-progressive-raw", b"PCJ3", 0u8),
            ("precomp-jpeg-pcj3-progressive-xz", b"PCJ3", 2u8),
        ] {
            let c = find(name);
            assert_eq!(&c.compressed[..4], magic, "{name}: magic");
            assert_eq!(c.compressed[4], mode, "{name}: payload mode");
        }
        let canonical = find("ml-xform-mlf1-canonical");
        assert_eq!(&canonical.compressed[..4], b"MLF1");
        assert_eq!(canonical.compressed[4], 0, "canonical MLF1 mode");
        let raw = find("ml-xform-mlf1-raw");
        assert_eq!(raw.compressed[4], 1, "raw MLF1 mode");
        assert_eq!(&find("text-xform-words").compressed[..4], b"TXF1");
        assert_eq!(find("text-xform-words").compressed[4], 0, "words mode");
        assert_eq!(find("text-xform-raw").compressed[4], 1, "raw mode");
        assert_eq!(&find("xml-xform-tokens").compressed[..4], b"XMF1");
        assert_eq!(find("xml-xform-tokens").compressed[4], 0, "tokens mode");
        assert_eq!(find("xml-xform-words").compressed[4], 2, "word-only mode");
        assert_eq!(find("xml-xform-raw").compressed[4], 1, "raw mode");
    }

    #[test]
    fn pcd2_mode2_seed_is_a_valid_forward_format() {
        let seeds = codec_decode_seeds();
        let seed = seeds
            .iter()
            .find(|s| s.name == "precomp-deflate-pcd2-mode2.bin")
            .expect("mode-2 PCD2 seed present");
        assert_eq!(seed.bytes[0], 0, "precomp-deflate selector");
        let expected =
            u32::from_le_bytes([seed.bytes[1], seed.bytes[2], seed.bytes[3], seed.bytes[4]]);
        let container = &seed.bytes[5..];
        assert_eq!(&container[..4], b"PCD2");
        // With #657 in the tree the mode-2 re-encoder layout decodes
        // byte-exactly; the seed exercises that path.
        let decoded = codec::decompress(CODEC_PRECOMP_DEFLATE, container, expected)
            .expect("mode-2 PCD2 decodes");
        assert_eq!(
            u32::try_from(decoded.len()).expect("fits u32"),
            expected,
            "mode-2 PCD2 decodes to the declared plaintext length"
        );
    }

    #[test]
    fn slab_seeds_parse_and_decode_every_drop() {
        let seeds = slab_decode_seeds();
        assert_ne!(seeds, Vec::new());
        for seed in seeds {
            let view = limnifs_core::parse_slab(&seed.bytes)
                .unwrap_or_else(|e| panic!("{}: parse_slab: {e}", seed.name));
            let records = view.drop_records().to_vec();
            assert!(!records.is_empty(), "{}: no records", seed.name);
            for record in records {
                assert!(record.plaintext_len <= 64 * 1024);
                let decoded = view
                    .plaintext_for(record.drop_id.as_bytes())
                    .unwrap_or_else(|| panic!("{}: drop not found", seed.name))
                    .unwrap_or_else(|e| panic!("{}: decode: {e}", seed.name));
                assert_eq!(decoded.len(), record.plaintext_len as usize);
            }
        }
    }

    #[test]
    fn lmsk_seeds_parse_and_decode() {
        let seeds = lmsk_frames_seeds();
        assert_eq!(seeds.len(), LMSK_FRAMES_CODECS.len() * 2);
        for seed in seeds {
            let selector = usize::from(seed.bytes[0]);
            let codec_id = LMSK_FRAMES_CODECS[selector];
            let container = &seed.bytes[1..];
            let footer = limnifs_core::seekable::parse_seek_footer(container)
                .unwrap_or_else(|e| panic!("{}: footer: {e}", seed.name));
            let total = footer.total_uncomp();
            let decoded = limnifs_core::seekable::decode_seekable(
                codec_id,
                container,
                u32::try_from(total).expect("total fits u32"),
            )
            .unwrap_or_else(|e| panic!("{}: decode: {e}", seed.name));
            assert_eq!(decoded.len() as u64, total);
        }
    }

    #[test]
    fn codec_decode_seeds_are_well_formed() {
        for seed in codec_decode_seeds() {
            assert!(seed.bytes.len() >= 5, "{}: short", seed.name);
            let selector = usize::from(seed.bytes[0]);
            assert!(selector < CODEC_DECODE_CODECS.len());
            let expected =
                u32::from_le_bytes([seed.bytes[1], seed.bytes[2], seed.bytes[3], seed.bytes[4]]);
            assert!(expected <= 1024 * 1024, "{}: expected_len cap", seed.name);
        }
    }

    #[test]
    fn metadata_blob_seeds_are_unique_and_bounded() {
        let seeds = metadata_blob_seeds();
        assert_ne!(seeds, Vec::new());
        let mut seen = HashSet::new();
        for seed in &seeds {
            assert_ne!(seed.bytes, Vec::<u8>::new());
            assert!(seed.bytes.len() <= 4096);
            assert!(seen.insert(seed.bytes.clone()));
        }
    }
}
