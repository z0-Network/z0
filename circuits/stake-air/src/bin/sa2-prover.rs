//! `sa2-prover`: the wallet's stake-air prover process (stake suite `SA2-V1`), the stake
//! counterpart of payment-air's `pa2-prover`.
//!
//! ```text
//! sa2-prover prove --keys <dir> --manifest <sha3-512 hex> --cache <dir> --input <file|-> --out <file>
//!                  [--duty <64 hex>]
//! sa2-prover info
//! sa2-prover binding --public-key <hex ML-DSA-87 public key>
//! ```
//!
//! `prove` reads a private prover stake input (bond creation, bond exit or attestation
//! transport bytes; it carries the ledger context), proves it with the CPU engine, verifies the
//! proof against the pinned key of its program, and writes the encoded proof to `--out`.
//! `--duty` is the attestation duty the ledger expects (a finality session-key registration:
//! `session_key_duty_id(q)`); absent, the checkpoint duty. Progress goes to stdout as one JSON
//! object per line (`{"phase": .., "elapsed_s": ..}`, no secrets); the last line is
//! `{"phase":"done", ...}` or `{"error": ..}` (exit status 1). `--input -` reads the
//! input from stdin; an input file belongs to the caller, which zeroes and removes it.
//!
//! `info` prints the build (`backend`, `zeroize_on_free`, `params_id`, `stdin`) as one JSON line.
//!
//! `binding` prints `{"binding":"<128 hex>"}`, the d2 owner key binding of a public key (as
//! payment-air's `pa2-prover binding --kind pa2-d2...`): a wallet whose capability carries the d2
//! binding derives its staking claim capabilities with it. The key is public; nothing secret is
//! passed.

use std::io::Read;
use std::path::PathBuf;

#[cfg(all(target_os = "linux", feature = "jemalloc"))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use stake_air::{prover::StakeProver, suite::PARAMS_ID};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn need(args: &[String], name: &str) -> Result<String, String> {
    arg(args, name).ok_or_else(|| format!("missing {name}"))
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

struct Zeroed(Vec<u8>);
impl Drop for Zeroed {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|b| *b = 0);
        std::hint::black_box(&self.0);
    }
}

/// Largest input read from stdin.
const MAX_INPUT: usize = 4 << 20;

/// Standard input without the buffer of `std::io::Stdin`, which would keep part of the input.
#[cfg(unix)]
fn raw_stdin() -> std::io::Result<std::fs::File> {
    use std::os::fd::AsFd;
    Ok(std::io::stdin().as_fd().try_clone_to_owned()?.into())
}

#[cfg(windows)]
fn raw_stdin() -> std::io::Result<std::fs::File> {
    use std::os::windows::io::AsHandle;
    Ok(std::io::stdin().as_handle().try_clone_to_owned()?.into())
}

fn read_input(from: &str) -> Result<Zeroed, String> {
    if from != "-" {
        return Ok(Zeroed(std::fs::read(from).map_err(|e| format!("{from}: {e}"))?));
    }
    // One allocation: growing the buffer would leave copies of the input behind.
    let mut input = Zeroed(Vec::with_capacity(MAX_INPUT + 1));
    let stdin = raw_stdin().map_err(|e| format!("stdin: {e}"))?;
    stdin.take(MAX_INPUT as u64 + 1).read_to_end(&mut input.0).map_err(|e| format!("stdin: {e}"))?;
    if input.0.len() > MAX_INPUT {
        return Err("the input on stdin is too long".into());
    }
    Ok(input)
}

fn duty(args: &[String]) -> Result<Option<[u8; 32]>, String> {
    let Some(h) = arg(args, "--duty") else { return Ok(None) };
    let h = h.trim();
    if h.len() != 64 {
        return Err("--duty must be 64 hex characters".into());
    }
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|_| "--duty is not hex")?;
    }
    Ok(Some(d))
}

fn prove(args: &[String]) -> Result<(), String> {
    let p = StakeProver {
        keys: PathBuf::from(need(args, "--keys")?),
        manifest_sha3_512: need(args, "--manifest")?,
        cache: PathBuf::from(need(args, "--cache")?),
        log_stacked_height: 20,
    };
    let duty = duty(args)?;
    p.check_pin()?;
    let out = PathBuf::from(need(args, "--out")?);
    let input = read_input(&need(args, "--input")?)?;
    let program = stake_air::suite::StakeProgram::of_input(&input.0).ok_or("the input is not a supported stake input")?;
    println!("{{\"phase\":\"start\",\"elapsed_s\":0,\"program\":{}}}", json_str(&program.name()));
    let proof = p.prove(&input.0, duty, &mut |e| println!("{{\"phase\":{},\"elapsed_s\":{:.3}}}", json_str(e.phase), e.elapsed_s))?;
    drop(input);
    let tmp = out.with_extension("tmp");
    std::fs::write(&tmp, &proof).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &out).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(())
}

fn binding(args: &[String]) -> Result<(), String> {
    let h = need(args, "--public-key")?;
    let h = h.trim();
    if h.len() != 2 * payment_air::mldsa::PK_BYTES {
        return Err(format!("--public-key must be {} hex characters", 2 * payment_air::mldsa::PK_BYTES));
    }
    let pk: Vec<u8> = (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16)).collect::<Result<_, _>>().map_err(|_| "--public-key is not hex")?;
    let b = payment_air::mldsa::D2Key::from_pk(&pk).binding();
    println!("{{\"binding\":\"{}\"}}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    #[cfg(feature = "pqzk")]
    if matches!(args.get(1).map(String::as_str), Some("prove" | "info")) && !payment_air::arith_self_check() {
        println!("{{\"error\":{}}}", json_str("this build fails its arithmetic self-check on this CPU"));
        std::process::exit(1);
    }
    let r = match args.get(1).map(String::as_str) {
        Some("prove") => prove(&args),
        Some("binding") => binding(&args),
        Some("info") => {
            println!(
                "{{\"name\":\"sa2-prover\",\"version\":{},\"backend\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":{},\"kind\":{},\"stdin\":true}}",
                json_str(env!("CARGO_PKG_VERSION")),
                json_str(PARAMS_ID),
                json_str(stake_air::suite::KIND)
            );
            Ok(())
        }
        _ => Err("usage: sa2-prover prove --keys <dir> --manifest <hex> --cache <dir> --input <file|-> --out <file> [--duty <hex>] | sa2-prover info | sa2-prover binding --public-key <hex>".into()),
    };
    if let Err(e) = r {
        println!("{{\"error\":{}}}", json_str(&e));
        std::process::exit(1);
    }
}
