//! The epoch root keys of a release: the proof shapes a root covers, in shape order, with the
//! digests of their inner keys, and the key package a node loads.
//!
//! The shapes are every payment and stake proof kind of mainnet history and of the current
//! rules: suite 2 (`pa2-d2-pqzk`) at its eight shapes, the Keccak GKR shapes of suites 3 and 4
//! (`pa2-d2g-pqzk`, one key per shape for both suites), and the stake programs of suite 2
//! (`sa2-pqzk`). A shape's key digest is the per-file SHA3-512 of its suite manifest.
//!
//! The package is a directory with `manifest.txt` and the files it lists:
//!
//! ```text
//! epoch-roots 1
//! fan-in 4
//! shape <name> <SHA3-512 of the inner key>
//! dummy <name> <SHA3-512> dummy_<name>.bin
//! values <name> <SHA3-512> values_<name>.bin
//! root <depth> <SHA3-512> root_<depth>.bin
//! ```
//!
//! with the `shape`, `dummy` and `values` lines of every shape in shape order, then a `root`
//! line per depth from 0. `dummy` is the shape's dummy proof in the full engine encoding (the
//! leaf circuit takes full proofs: the pruned bytes of a transaction are filled in first),
//! `values` its public values (u32 little endian each), `root` the root key of the depth
//! (postcard). The SHA3-512 of `manifest.txt` is the pin ([`EPOCH_KEYS_MAIN`]), as for the
//! suite packages. Verifiers need the root keys and the values ([`load_verifier`]); producers
//! also the dummies ([`load`]).

use std::path::Path;

use openvm_stark_backend::p3_field::PrimeCharacteristicRing;
use p3_baby_bear::BabyBear;
use sha3::{Digest, Sha3_512};

use crate::tree::{NativeMixedKeys, TreeParams, Vk};

/// What a shape proves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    Payment { inputs: usize, outputs: usize },
    Stake(&'static str),
}

/// One proof shape of the epoch roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochShape {
    pub name: &'static str,
    /// Whether it is a stake program (otherwise a payment shape).
    pub stake: bool,
    /// The suites whose key for this shape is `key`.
    pub suites: &'static [u16],
    pub program: Program,
    /// The key file under the network directory.
    pub file: &'static str,
    /// SHA3-512 of the key file, hex.
    pub key: &'static str,
}

const fn payment(name: &'static str, suites: &'static [u16], inputs: usize, outputs: usize, file: &'static str, key: &'static str) -> EpochShape {
    EpochShape { name, stake: false, suites, program: Program::Payment { inputs, outputs }, file, key }
}

const fn stake(name: &'static str, program: &'static str, file: &'static str, key: &'static str) -> EpochShape {
    EpochShape { name, stake: true, suites: &[2], program: Program::Stake(program), file, key }
}

const D2: &[u16] = &[2];
const D2G: &[u16] = &[3, 4];
const D2G8: &[u16] = &[4];

/// The shapes of the main key package, in shape order.
pub const EPOCH_SHAPES: [EpochShape; 24] = [
    payment("d2-1x1", D2, 1, 1, "payment-suites/pa2-main/vk_1x1.bin", "5a1636f9ca4faf6d3620d12712dc3e92d1e2d72216570ea98612e02dd29227c7c311a6a305ad981e8f31fb246bd63f02f191576ee944194c248f78eea83104a0"),
    payment("d2-1x2", D2, 1, 2, "payment-suites/pa2-main/vk_1x2.bin", "44d27dd3af27927292d51981388f4c0f11cba6d800b834c1cac8862971b2a487d7b8ac2bb4dae09f476e519b6d2c9a2af39a80d733fc2379ddc71add3b073f89"),
    payment("d2-2x1", D2, 2, 1, "payment-suites/pa2-main/vk_2x1.bin", "77d8538cb4cb8c9cb179ae7824387094785cd206b3c44cd1654eac039803b3fcafe1171019b68474164db84d8167b8f813cdafa671912df94168063208c48dae"),
    payment("d2-2x2", D2, 2, 2, "payment-suites/pa2-main/vk_2x2.bin", "673652f72d63a8b8c97c110e293be517e45bcb20652175f56791d961fa8884be1c428819011b971fd7081d87b138107631f400b238abafbb20430b4d4f0a24d2"),
    payment("d2-3x2", D2, 3, 2, "payment-suites/pa2-main/vk_3x2.bin", "4a4f283791959fe01c27cea3998b96b52f76c82f68f50124dba02c175f4f4ef4400d780029bc87379d12daf8ec257e2628e65604f59618706de36d1bcd7535a3"),
    payment("d2-4x2", D2, 4, 2, "payment-suites/pa2-main/vk_4x2.bin", "b3c3b23b324dc1ebc38e5be27e67afc464f634b997027c50b86aed15ce1750476feac216e01101aa2fde4e8dcc370bd5f377c70d1b1e9e0adacf27c2c5b8a931"),
    payment("d2-6x2", D2, 6, 2, "payment-suites/pa2-main/vk_6x2.bin", "a7eb90b851006363ac337f87b101aa506ea09b6d3d8863915244b8c9c0d62647b26481d7e90c5feafbbe8743cca238bce1ac902066cb6609c34ea0981805b7ca"),
    payment("d2-8x2", D2, 8, 2, "payment-suites/pa2-main/vk_8x2.bin", "ae5d95390d9e32ac51738cf0dbdcc3ca2c78bfe620e07062638780a2a3fc9e5fde8562a9c967a8b3e102f33ca63b3bc7547237d50c501c1a86dedb34d9f450c0"),
    payment("d2g-1x1", D2G, 1, 1, "payment-suites/pa2-main-d2g8/vk_1x1.bin", "0fdac437e882dc9ca327cf19cf5f7b3b245386f29a6b457bbf69741757bd1a84fa7209dfbc6fddc5230e76533ea3994962c43a8209c3cdb9023d93871b3bbc74"),
    payment("d2g-1x2", D2G, 1, 2, "payment-suites/pa2-main-d2g8/vk_1x2.bin", "4fd692374fd9c5470adaf855631b957931ab43e40799ee18c3a1150fa03408aeae5f49ce82c706613d46f089a33815e4467a45b905225f90d785be6e1335982c"),
    payment("d2g-2x1", D2G, 2, 1, "payment-suites/pa2-main-d2g8/vk_2x1.bin", "e6b2d34eee28975df9856c0963f78fdb64c43b8055e71300706bbd934f4031a149614a4f30d07aee8521778c4fd190f36137eadae8a831ba04872f338b99f889"),
    payment("d2g-2x2", D2G, 2, 2, "payment-suites/pa2-main-d2g8/vk_2x2.bin", "e61065592baafeeaa3674819ce5a3d095b012e53c421c2ceedd059ed5f4df57e19e37a38b7cef80066375b6f6991cc3fb0d8cd94368d5e4c69f846c47d31cb52"),
    payment("d2g-3x2", D2G, 3, 2, "payment-suites/pa2-main-d2g8/vk_3x2.bin", "e86ca53df7e15b152cb96e9ba4b408d20b8d9853cadc2fe8b50428f6796f88e0f6db76c50a86ff21113fe1a25f1424ed11c7e09390fbdedf5296795de764fdba"),
    payment("d2g-4x2", D2G, 4, 2, "payment-suites/pa2-main-d2g8/vk_4x2.bin", "f65b97558eba70db904242ac81879177b3cacd0b65638349602d71d3a66c112499aad10dfa5a0be06f6aad63e598e0eb2369f4728349fcc35340e93880352beb"),
    payment("d2g-6x2", D2G, 6, 2, "payment-suites/pa2-main-d2g8/vk_6x2.bin", "ccb04efb94b799ab68657fd8985bd7c1ff7a7f98658507912c795af05a3b81f06892c19e96275d129f88981703d9cae5e4642f3c29ded91234b5cbb1a7002bb9"),
    payment("d2g-8x2", D2G, 8, 2, "payment-suites/pa2-main-d2g8/vk_8x2.bin", "9fd984660f2865a0db109f5d4feda1605aa52889e563062393f38e464d6cb5094d8f76094767f04d39cd0b1a4289b13d6baa1f58f1aeaf7b54eae224ad2a0599"),
    payment("d2g-1x4", D2G8, 1, 4, "payment-suites/pa2-main-d2g8/vk_1x4.bin", "491ada88ac2c9a08a589fbb62031bfdc0c55bef8b4bd3eb1140bf02d76599faf134b88060e01df625eb20f966816ce98d4dab93e93ef6cbb00ca6e02571c9a5e"),
    payment("d2g-1x8", D2G8, 1, 8, "payment-suites/pa2-main-d2g8/vk_1x8.bin", "857ae94d1aba669d514047fe40d871d16cdc1aa2ae75b1a5e5787b098a462dd82849f20816ae9d39dfa3201b912de6fa7623bdebc5ef66a4af170387b9c198be"),
    payment("d2g-2x8", D2G8, 2, 8, "payment-suites/pa2-main-d2g8/vk_2x8.bin", "1df491d08bcdcaadc807f60fdf45661c9bbd765d5715a0ec4c69fc49af89377ffb6ab6fe8781b8830d5c8c31e971113872e6f172ca880dda099dc16ac31dcbf6"),
    stake("sa2-attest", "attest", "stake-suites/sa2-main/vk_attest.bin", "fa0304e6480830766e89e5a7bedcb020ce0f899ea3829c374790267bafdc44e2c1198b9a7a330453580a0f97b0db1c26c9e06cf9685f9c49890e5dbd32b39985"),
    stake("sa2-create1", "create1", "stake-suites/sa2-main/vk_create1.bin", "8ecad9db0fde3190b6a435f1cff9136fe6717b13fa1a44da6dabe5a00c7182a4647caa6322ca3c9c588c58b963de27aa4f115a0ef06ab1914efe5c2e57ec2781"),
    stake("sa2-create2", "create2", "stake-suites/sa2-main/vk_create2.bin", "db00b6710918b107ff5555ea8a22bb9aee83c0e6cf791030a835d51c437a88fc44283de3fd5c9b8c0f0ea3cfffbca6a7fd7b67a3146781e53f4f01593a317662"),
    stake("sa2-unbond", "unbond", "stake-suites/sa2-main/vk_unbond.bin", "68c25e6638050df1aba404ae29d5b8d6cc20df2cda241ade85618624983120ae5d3c33aed57bf81401c6a7c668a60e82afb6dda2f45ecf85f8e116b525758c6b"),
    stake("sa2-exit", "exit", "stake-suites/sa2-main/vk_exit.bin", "2b53bd2c0eccccd8c39849cea945c632629e0859cb80b1c046d88a7a98ff54a8398943b6b3b19f57ce0ea84bd6be2f5d517fc5dd1ba03b7a75e4e8d8a5213347"),
];

/// The tree parameters of epoch roots.
pub const EPOCH_PARAMS: TreeParams = TreeParams::EPOCH;

/// The deepest tree of the main package: up to `4^6` proofs of one shape in an epoch. An epoch
/// with more falls back to checking its proofs one by one.
pub const EPOCH_MAX_DEPTH: usize = 6;

/// SHA3-512 of the main package's `manifest.txt`.
pub const EPOCH_KEYS_MAIN: &str =
    "6643659541ed15c4d8c5470504dfa981a9f4d5ac716319e58cacf1797faa775646c4840979f2a00583bd86adf38f2a567637daf2d3c8d51cd9d03998670bed5b";

/// The shape of a payment proof of `suite` with `inputs` x `outputs`.
pub fn payment_shape(suite: u16, inputs: usize, outputs: usize) -> Option<usize> {
    EPOCH_SHAPES.iter().position(|s| !s.stake && s.suites.contains(&suite) && s.program == Program::Payment { inputs, outputs })
}

/// The shape of a proof of the stake `program` of `suite` (registrations are `attest`).
pub fn stake_shape(suite: u16, program: &str) -> Option<usize> {
    EPOCH_SHAPES.iter().position(|s| s.stake && s.suites.contains(&suite) && matches!(s.program, Program::Stake(p) if p == program))
}

/// SHA3-512 of `bytes`, hex.
pub fn sha3_hex(bytes: &[u8]) -> String {
    Sha3_512::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Public values as a `values` file.
pub fn values_file(values: &[BabyBear]) -> Vec<u8> {
    use openvm_stark_backend::p3_field::PrimeField32;
    values.iter().flat_map(|v| v.as_canonical_u32().to_le_bytes()).collect()
}

/// The manifest of a package over `shapes`: per shape the dummy proof and its public values,
/// then the root keys by depth.
pub fn manifest(fan_in: usize, shapes: &[EpochShape], dummies: &[Vec<u8>], values: &[Vec<u8>], roots: &[Vec<u8>]) -> String {
    let mut m = format!("epoch-roots 1\nfan-in {fan_in}\n");
    for ((s, d), v) in shapes.iter().zip(dummies).zip(values) {
        m += &format!("shape {} {}\n", s.name, s.key);
        m += &format!("dummy {} {} dummy_{}.bin\n", s.name, sha3_hex(d), s.name);
        m += &format!("values {} {} values_{}.bin\n", s.name, sha3_hex(v), s.name);
    }
    for (depth, r) in roots.iter().enumerate() {
        m += &format!("root {depth} {} root_{depth}.bin\n", sha3_hex(r));
    }
    m
}

/// A loaded key package.
pub struct EpochKeys {
    /// What a verifier needs: the root keys and the dummies' public values.
    pub keys: NativeMixedKeys,
    /// The dummy proofs, in shape order.
    pub dummies: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageError {
    Read(String),
    /// `manifest.txt` is not the pinned one.
    Pin,
    /// A manifest line that is not the expected one.
    Manifest(usize),
    /// A file whose digest is not the manifest's.
    File(String),
    /// A root key or values file that does not decode.
    Decode(String),
}

/// Loads the package in `dir` whose manifest has the SHA3-512 `pin`, over `shapes`.
pub fn load(dir: &Path, pin: &str, shapes: &[EpochShape]) -> Result<EpochKeys, PackageError> {
    read_package(dir, pin, shapes, true)
}

/// [`load`] without the dummy proofs, which only a producer needs: the manifest still pins
/// them, but their files need not be present. `dummies` is empty.
pub fn load_verifier(dir: &Path, pin: &str, shapes: &[EpochShape]) -> Result<EpochKeys, PackageError> {
    read_package(dir, pin, shapes, false)
}

fn read_package(dir: &Path, pin: &str, shapes: &[EpochShape], with_dummies: bool) -> Result<EpochKeys, PackageError> {
    let read = |name: &str| std::fs::read(dir.join(name)).map_err(|e| PackageError::Read(format!("{name}: {e}")));
    let manifest = read("manifest.txt")?;
    if sha3_hex(&manifest) != pin {
        return Err(PackageError::Pin);
    }
    let text = String::from_utf8(manifest).map_err(|_| PackageError::Manifest(0))?;
    let mut lines = text.lines().enumerate();
    let mut next = |want: &[&str]| -> Result<Vec<String>, PackageError> {
        let (i, line) = lines.next().ok_or(PackageError::Manifest(usize::MAX))?;
        let words: Vec<String> = line.split(' ').map(str::to_string).collect();
        let fixed = words.len() == want.len() && words.iter().zip(want).all(|(w, k)| k.is_empty() || w == k);
        fixed.then_some(words).ok_or(PackageError::Manifest(i + 1))
    };
    let checked = |name: &str, digest: &str| -> Result<Vec<u8>, PackageError> {
        let bytes = read(name)?;
        (sha3_hex(&bytes) == digest).then_some(bytes).ok_or_else(|| PackageError::File(name.into()))
    };
    next(&["epoch-roots", "1"])?;
    let fan_in: usize = next(&["fan-in", ""])?[1].parse().map_err(|_| PackageError::Manifest(2))?;
    let (mut dummies, mut values) = (Vec::new(), Vec::new());
    for s in shapes {
        next(&["shape", s.name, s.key])?;
        let d = next(&["dummy", s.name, "", &format!("dummy_{}.bin", s.name)])?;
        if with_dummies {
            dummies.push(checked(&d[3], &d[2])?);
        }
        let v = next(&["values", s.name, "", &format!("values_{}.bin", s.name)])?;
        let bytes = checked(&v[3], &v[2])?;
        if bytes.is_empty() || bytes.len() % 4 != 0 {
            return Err(PackageError::Decode(v[3].clone()));
        }
        values.push(bytes.chunks(4).map(|c| BabyBear::from_u32(u32::from_le_bytes(c.try_into().unwrap()))).collect::<Vec<_>>());
    }
    let mut keys = Vec::new();
    for depth in 0.. {
        let r = match next(&["root", &depth.to_string(), "", &format!("root_{depth}.bin")]) {
            Ok(r) => r,
            Err(PackageError::Manifest(usize::MAX)) if depth > 0 => break,
            Err(e) => return Err(e),
        };
        let vk: Vk = postcard::from_bytes(&checked(&r[3], &r[2])?).map_err(|_| PackageError::Decode(r[3].clone()))?;
        keys.push((vk.inner.params.clone(), vk));
    }
    let leaf_lens = values.iter().map(Vec::len).collect();
    Ok(EpochKeys { keys: NativeMixedKeys { fan_in, leaf_lens, dummies: values, keys }, dummies })
}
