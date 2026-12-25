use serde::Serialize;
use sha2::{Digest, Sha256};
use std::alloc::{alloc_zeroed, dealloc, Layout};

use crate::protocol::ExpectMode;

pub const ALIGN_BYTES: usize = 4096;

/// Page-aligned buffer suitable for `O_DIRECT` block I/O.
pub struct AlignedBuffer {
    ptr: *mut u8,
    layout: Layout,
    len: usize,
}

unsafe impl Send for AlignedBuffer {}

impl AlignedBuffer {
    pub fn new(len: usize) -> Result<Self, String> {
        if len == 0 || len % ALIGN_BYTES != 0 {
            return Err(format!("aligned buffer length must be a non-zero multiple of {ALIGN_BYTES}"));
        }
        let layout = Layout::from_size_align(len, ALIGN_BYTES).map_err(|e| e.to_string())?;
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err("aligned allocation failed".into());
        }
        Ok(Self { ptr, layout, len })
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.ptr
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        unsafe {
            dealloc(self.ptr, self.layout);
        }
    }
}

/// Exact `splitmix64` matching Flash Eraser's `overwrite-stream.js` (`fillStream`).
#[inline]
pub fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChunkAnalysis {
    pub content_class: &'static str,
    pub zero_blocks: u64,
    pub ff_blocks: u64,
    pub data_blocks: u64,
    pub mismatch_blocks: u64,
    pub mismatch_offsets: Vec<u64>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanChunkEvent {
    pub kind: &'static str,
    pub offset: u64,
    pub len: usize,
    pub latency_us: u64,
    pub error: Option<String>,
    pub content_class: &'static str,
    pub zero_blocks: u64,
    pub ff_blocks: u64,
    pub data_blocks: u64,
    pub mismatch_blocks: u64,
    pub mismatch_offsets: Vec<u64>,
    pub bad_sectors: Vec<u64>,
    pub reread1_us: Option<u64>,
    pub reread2_us: Option<u64>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub ok: bool,
    pub read_only: bool,
    pub direct_io: bool,
    pub engine: String,
    pub size: u64,
    pub sector: u64,
    pub offset: u64,
    pub length: u64,
    pub bytes_read: u64,
    pub chunks_read: u64,
    pub unreadable_chunks: u64,
    pub unreadable_sectors: u64,
    pub zero_blocks: u64,
    pub ff_blocks: u64,
    pub data_blocks: u64,
    pub mismatch_blocks: u64,
    pub stopped: bool,
    pub stop_reason: Option<String>,
}

pub fn classify_and_verify_chunk(
    buf: &[u8],
    abs_offset: u64,
    expect: &ExpectMode,
    compute_hash: bool,
) -> ChunkAnalysis {
    let mut zero_blocks = 0u64;
    let mut ff_blocks = 0u64;
    let mut data_blocks = 0u64;
    let mut mismatch_blocks = 0u64;
    let mut mismatch_offsets = Vec::new();

    for (blk_idx, blk) in buf.chunks(4096).enumerate() {
        let all_zero = blk.iter().all(|&b| b == 0x00);
        let all_ff = !all_zero && blk.iter().all(|&b| b == 0xFF);
        if all_zero {
            zero_blocks += 1;
        } else if all_ff {
            ff_blocks += 1;
        } else {
            data_blocks += 1;
        }

        let block_abs = abs_offset + (blk_idx as u64) * 4096;
        let matches = match expect {
            ExpectMode::None => true,
            ExpectMode::Zeros => all_zero,
            ExpectMode::Ones => all_ff,
            ExpectMode::Pattern(pat) => {
                let pl = pat.len();
                pl > 0
                    && blk
                        .iter()
                        .enumerate()
                        .all(|(i, &b)| b == pat[((block_abs as usize) + i) % pl])
            }
            ExpectMode::Seed(seed) => {
                let first_word = (block_abs / 4096) * 512;
                blk.chunks_exact(8).enumerate().all(|(k, w)| {
                    let got = u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
                    got == splitmix64(seed ^ (first_word + k as u64))
                })
            }
        };
        if !matches {
            mismatch_blocks += 1;
            if mismatch_offsets.len() < 50 {
                mismatch_offsets.push(block_abs);
            }
        }
    }

    let content_class = if zero_blocks > 0 && ff_blocks == 0 && data_blocks == 0 {
        "zeros"
    } else if ff_blocks > 0 && zero_blocks == 0 && data_blocks == 0 {
        "0xff"
    } else if data_blocks > 0 && zero_blocks == 0 && ff_blocks == 0 {
        "data"
    } else {
        "mixed"
    };

    let sha256 = if compute_hash {
        let mut h = Sha256::new();
        h.update(buf);
        Some(format!("{:x}", h.finalize()))
    } else {
        None
    };

    ChunkAnalysis {
        content_class,
        zero_blocks,
        ff_blocks,
        data_blocks,
        mismatch_blocks,
        mismatch_offsets,
        sha256,
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    fn target_size_and_sector(path: &str, f: &File) -> Result<(u64, u64), String> {
        if let Some(name) = path.strip_prefix("/dev/") {
            let sys_size = format!("/sys/class/block/{name}/size");
            if let Ok(s) = std::fs::read_to_string(&sys_size) {
                if let Ok(sectors) = s.trim().parse::<u64>() {
                    let mut sector = 512u64;
                    if let Ok(ls) = std::fs::read_to_string(format!("/sys/block/{name}/queue/logical_block_size")) {
                        if let Ok(v) = ls.trim().parse::<u64>() {
                            if v > 0 {
                                sector = v;
                            }
                        }
                    }
                    return Ok((sectors * 512, sector));
                }
            }
        }
        let meta = f.metadata().map_err(|e| format!("stat failed: {e}"))?;
        let sz = meta.len();
        Ok((sz - (sz % 4096), 4096))
    }

    fn open_read_direct(path: &str) -> Result<(File, bool), String> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)
        {
            Ok(f) => Ok((f, true)),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                // e.g. tmpfs test fixtures do not support O_DIRECT
                let f = OpenOptions::new()
                    .read(true)
                    .open(path)
                    .map_err(|e2| format!("open failed: {e2}"))?;
                Ok((f, false))
            }
            Err(e) => Err(format!("open(O_RDONLY|O_DIRECT) failed: {e}")),
        }
    }

    fn read_exact_at(
        f: &File,
        buf: &mut [u8],
        pos: u64,
        ring: Option<&mut io_uring::IoUring>,
    ) -> Result<(), String> {
        if let Some(ring) = ring {
            let mut got = 0usize;
            while got < buf.len() {
                let want = (buf.len() - got) as u32;
                let ptr = unsafe { buf.as_mut_ptr().add(got) };
                let entry = io_uring::opcode::Read::new(io_uring::types::Fd(f.as_raw_fd()), ptr, want)
                    .offset(pos + got as u64)
                    .build()
                    .user_data(1);
                unsafe {
                    ring.submission()
                        .push(&entry)
                        .map_err(|_| "io_uring submission queue full".to_string())?;
                }
                ring.submit_and_wait(1).map_err(|e| format!("io_uring submit: {e}"))?;
                let cqe = ring
                    .completion()
                    .next()
                    .ok_or_else(|| "io_uring missing completion".to_string())?;
                let res = cqe.result();
                if res <= 0 {
                    return Err(if res < 0 {
                        format!("io_uring read errno {}", -res)
                    } else {
                        "short read".into()
                    });
                }
                got += res as usize;
            }
            return Ok(());
        }

        let mut got = 0usize;
        while got < buf.len() {
            let n = f
                .read_at(&mut buf[got..], pos + got as u64)
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("short read".into());
            }
            got += n;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_scan_direct(
        path: &str,
        offset: u64,
        length: Option<u64>,
        chunk_bytes: usize,
        threads: usize,
        samples: usize,
        reread: bool,
        hash: bool,
        expect: &ExpectMode,
        no_bisect: bool,
        max_bad_chunks: u64,
        time_budget_seconds: f64,
        use_io_uring: bool,
    ) -> Result<ScanSummary, String> {
        let (probe_file, direct_io) = open_read_direct(path)?;
        let (total_size, sector) = target_size_and_sector(path, &probe_file)?;
        drop(probe_file);

        let raw_len = length.unwrap_or_else(|| total_size.saturating_sub(offset));
        let len = raw_len - (raw_len % sector);
        let n_chunks = len.div_ceil(chunk_bytes as u64) as usize;
        let indices: Vec<usize> = if samples > 0 && samples < n_chunks {
            (0..samples)
                .map(|i| {
                    if samples == 1 {
                        0
                    } else {
                        ((i as u64 * (n_chunks as u64 - 1)) / (samples as u64 - 1)) as usize
                    }
                })
                .collect()
        } else {
            (0..n_chunks).collect()
        };

        let indices = Arc::new(indices);
        let counter = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let bad_chunks_count = Arc::new(AtomicU64::new(0));
        let stop_reason = Arc::new(Mutex::new(None::<String>));
        let stdout_lock = Arc::new(Mutex::new(std::io::stdout()));
        let start_time = Instant::now();
        let engine_used = Arc::new(Mutex::new(if use_io_uring { "io_uring" } else { "pread_o_direct" }.to_string()));

        let summary_acc = Arc::new(Mutex::new(ScanSummary {
            ok: true,
            read_only: true,
            direct_io,
            engine: if use_io_uring { "io_uring".into() } else { "pread_o_direct".into() },
            size: total_size,
            sector,
            offset,
            length: len,
            bytes_read: 0,
            chunks_read: 0,
            unreadable_chunks: 0,
            unreadable_sectors: 0,
            zero_blocks: 0,
            ff_blocks: 0,
            data_blocks: 0,
            mismatch_blocks: 0,
            stopped: false,
            stop_reason: None,
        }));

        let expect = Arc::new(expect.clone());
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let path = path.to_string();
            let indices = Arc::clone(&indices);
            let counter = Arc::clone(&counter);
            let stop = Arc::clone(&stop);
            let bad_chunks_count = Arc::clone(&bad_chunks_count);
            let stop_reason = Arc::clone(&stop_reason);
            let stdout_lock = Arc::clone(&stdout_lock);
            let summary_acc = Arc::clone(&summary_acc);
            let expect = Arc::clone(&expect);
            let engine_used = Arc::clone(&engine_used);

            handles.push(std::thread::spawn(move || {
                let Ok((file, _)) = open_read_direct(&path) else {
                    stop.store(true, Ordering::Relaxed);
                    return;
                };
                let mut ring = if use_io_uring {
                    match io_uring::IoUring::new(16) {
                        Ok(r) => Some(r),
                        Err(_) => {
                            *engine_used.lock().unwrap() = "pread_fallback".into();
                            None
                        }
                    }
                } else {
                    None
                };
                let Ok(mut buf) = AlignedBuffer::new(chunk_bytes) else {
                    stop.store(true, Ordering::Relaxed);
                    return;
                };
                let mut tmp_buf = if reread {
                    AlignedBuffer::new(chunk_bytes).ok()
                } else {
                    None
                };

                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if time_budget_seconds > 0.0
                        && start_time.elapsed().as_secs_f64() > time_budget_seconds
                    {
                        *stop_reason.lock().unwrap() = Some("time budget reached".into());
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    let k = counter.fetch_add(1, Ordering::Relaxed) as usize;
                    if k >= indices.len() {
                        break;
                    }
                    let ci = indices[k];
                    let rel = (ci as u64) * (chunk_bytes as u64);
                    let n = ((len - rel) as usize).min(chunk_bytes);
                    let aligned_n = n.div_ceil(ALIGN_BYTES) * ALIGN_BYTES;
                    let at = offset + rel;

                    let t0 = Instant::now();
                    let read_res = read_exact_at(&file, &mut buf.as_mut_slice()[..aligned_n], at, ring.as_mut());
                    let latency_us = t0.elapsed().as_micros() as u64;

                    let mut err_msg = None;
                    let mut bad_sectors = Vec::new();
                    let mut whole_unreadable = false;
                    if let Err(e) = read_res {
                        err_msg = Some(e);
                        if no_bisect {
                            buf.as_mut_slice()[..n].fill(0);
                            whole_unreadable = true;
                            let bc = bad_chunks_count.fetch_add(1, Ordering::Relaxed) + 1;
                            if max_bad_chunks > 0 && bc >= max_bad_chunks {
                                *stop_reason.lock().unwrap() = Some("too many unreadable chunks".into());
                                stop.store(true, Ordering::Relaxed);
                            }
                        } else {
                            let step = sector.max(ALIGN_BYTES as u64) as usize;
                            for s in (0..n).step_by(step) {
                                let sn = (n - s).min(step);
                                let slice = &mut buf.as_mut_slice()[s..s + sn];
                                if read_exact_at(&file, slice, at + s as u64, ring.as_mut()).is_err()
                                    && read_exact_at(&file, slice, at + s as u64, ring.as_mut()).is_err()
                                {
                                    slice.fill(0);
                                    bad_sectors.push((at + s as u64) / sector);
                                }
                            }
                        }
                    }

                    let mut r1 = None;
                    let mut r2 = None;
                    if reread && err_msg.is_none() && latency_us > 150_000 {
                        if let Some(ref mut tmp) = tmp_buf {
                            let a1 = Instant::now();
                            let _ = read_exact_at(&file, &mut tmp.as_mut_slice()[..aligned_n], at, ring.as_mut());
                            r1 = Some(a1.elapsed().as_micros() as u64);
                            let a2 = Instant::now();
                            let _ = read_exact_at(&file, &mut tmp.as_mut_slice()[..aligned_n], at, ring.as_mut());
                            r2 = Some(a2.elapsed().as_micros() as u64);
                        }
                    }

                    let analysis = classify_and_verify_chunk(&buf.as_slice()[..n], at, &expect, hash);
                    let ev = ScanChunkEvent {
                        kind: "chunk",
                        offset: at,
                        len: n,
                        latency_us,
                        error: err_msg,
                        content_class: analysis.content_class,
                        zero_blocks: analysis.zero_blocks,
                        ff_blocks: analysis.ff_blocks,
                        data_blocks: analysis.data_blocks,
                        mismatch_blocks: analysis.mismatch_blocks,
                        mismatch_offsets: analysis.mismatch_offsets,
                        bad_sectors: bad_sectors.clone(),
                        reread1_us: r1,
                        reread2_us: r2,
                        sha256: analysis.sha256,
                    };

                    if let Ok(line) = serde_json::to_string(&ev) {
                        let mut out = stdout_lock.lock().unwrap();
                        let _ = writeln!(out, "{line}");
                    }

                    let mut acc = summary_acc.lock().unwrap();
                    acc.bytes_read += n as u64;
                    acc.chunks_read += 1;
                    if whole_unreadable {
                        acc.unreadable_chunks += 1;
                        acc.unreadable_sectors += (n as u64) / sector;
                    } else {
                        acc.unreadable_sectors += bad_sectors.len() as u64;
                    }
                    acc.zero_blocks += analysis.zero_blocks;
                    acc.ff_blocks += analysis.ff_blocks;
                    acc.data_blocks += analysis.data_blocks;
                    acc.mismatch_blocks += analysis.mismatch_blocks;
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        let mut final_sum = summary_acc.lock().unwrap().clone();
        final_sum.engine = engine_used.lock().unwrap().clone();
        final_sum.stopped = stop.load(Ordering::Relaxed);
        final_sum.stop_reason = stop_reason.lock().unwrap().clone();
        Ok(final_sum)
    }
}

#[cfg(target_os = "linux")]
pub use linux::run_scan_direct;

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
pub fn run_scan_direct(
    _path: &str,
    _offset: u64,
    _length: Option<u64>,
    _chunk_bytes: usize,
    _threads: usize,
    _samples: usize,
    _reread: bool,
    _hash: bool,
    _expect: &ExpectMode,
    _no_bisect: bool,
    _max_bad_chunks: u64,
    _time_budget_seconds: f64,
    _use_io_uring: bool,
) -> Result<ScanSummary, String> {
    Err("scan-direct O_DIRECT is Linux-only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_buffer_is_4k_aligned() {
        let mut buf = AlignedBuffer::new(8192).unwrap();
        assert_eq!((buf.as_ptr() as usize) % ALIGN_BYTES, 0);
        assert_eq!(buf.as_slice().len(), 8192);
        buf.as_mut_slice()[0] = 0x5A;
        assert_eq!(buf.as_slice()[0], 0x5A);
        assert!(AlignedBuffer::new(100).is_err());
    }

    #[test]
    fn classifies_zeros_ff_data_pattern_and_seed() {
        let zeros = vec![0u8; 8192];
        let a = classify_and_verify_chunk(&zeros, 0, &ExpectMode::Zeros, true);
        assert_eq!(a.content_class, "zeros");
        assert_eq!(a.zero_blocks, 2);
        assert_eq!(a.mismatch_blocks, 0);
        assert!(a.sha256.is_some());

        let ones = vec![0xFFu8; 4096];
        let b = classify_and_verify_chunk(&ones, 0, &ExpectMode::Ones, false);
        assert_eq!(b.content_class, "0xff");
        assert_eq!(b.ff_blocks, 1);
        assert_eq!(b.mismatch_blocks, 0);

        // Seed verification: fill block 3 with seed 0x12345678
        let seed = 0x1234_5678u64;
        let mut seeded = vec![0u8; 4096];
        for (k, chunk) in seeded.chunks_exact_mut(8).enumerate() {
            let v = splitmix64(seed ^ (3 * 512 + k as u64));
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        let c = classify_and_verify_chunk(&seeded, 3 * 4096, &ExpectMode::Seed(seed), false);
        assert_eq!(c.content_class, "data");
        assert_eq!(c.mismatch_blocks, 0);

        seeded[10] ^= 1;
        let d = classify_and_verify_chunk(&seeded, 3 * 4096, &ExpectMode::Seed(seed), false);
        assert_eq!(d.mismatch_blocks, 1);
        assert_eq!(d.mismatch_offsets, vec![3 * 4096]);
    }
}
