//! Opening the statements index reads the entry heads, not the entries: memory and time stay
//! flat however large the file is. Its own test binary, so the peak RSS is this test's.
#![cfg(target_os = "linux")]

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

use z0_mining::header::HEADER_BYTES;
use z0_node::statements::{StatementsIndex, INDEX_FILE, MAGIC};

const ENTRIES: u64 = 64;
const LEN: u32 = 32 << 20;

fn peak_rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[test]
fn opening_a_large_index_reads_only_the_entry_heads() {
    let dir = std::env::temp_dir().join(format!("z0-statements-open-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // 2 GiB of entries whose bodies are holes in a sparse file.
    {
        let mut f = OpenOptions::new().create(true).truncate(true).write(true).open(dir.join(INDEX_FILE)).unwrap();
        f.write_all(MAGIC).unwrap();
        for i in 0..ENTRIES {
            f.write_all(&(i * 1000).to_be_bytes()).unwrap();
            f.write_all(&[i as u8; 64]).unwrap();
            f.write_all(&LEN.to_be_bytes()).unwrap();
            f.seek(SeekFrom::Current(LEN as i64 + 32)).unwrap();
        }
        let end = f.stream_position().unwrap();
        f.set_len(end).unwrap();
    }
    let header = [7u8; HEADER_BYTES];
    {
        // The last entry fails its check and is cut; a good one goes in its place.
        let index = StatementsIndex::open(&dir).unwrap();
        assert_eq!(index.len_of((ENTRIES - 1) * 1000), None);
        assert_eq!(index.len_of(0), Some(LEN as usize));
        // A body in digest form with no proof dropped: two empty lists, then the body.
        index.put(7, &[9; 64], &header, &[&[0u8; 8][..], b"last"].concat()).unwrap();
    }
    let before = peak_rss_kib();
    let started = Instant::now();
    let index = StatementsIndex::open(&dir).unwrap();
    let took = started.elapsed();
    let grew = peak_rss_kib().saturating_sub(before);
    assert!(grew < 64 << 10, "opening a 2 GiB index took {grew} KiB");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(index.len_of(1000), Some(LEN as usize));
    assert_eq!(index.get(7, &[9; 64]), Some((header.to_vec(), b"last".to_vec())));
    assert_eq!(index.get(1000, &[1; 64]), None, "a damaged entry is not used");
    drop(index);
    std::fs::remove_dir_all(&dir).unwrap();
}
