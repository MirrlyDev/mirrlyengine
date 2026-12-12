use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use byteorder::{ByteOrder, LittleEndian};

type Aes256Ctr = ctr::Ctr64BE<aes::Aes256>;

// ---------------------------------------------------------------------------
// TrackedStream — Go cipher.Stream emulation with Clone() support
// ---------------------------------------------------------------------------

pub struct TrackedStream {
    key: Vec<u8>,
    iv: Vec<u8>,
    processed: u64,
    stream: Aes256Ctr,
}

impl TrackedStream {
    pub fn new(key: &[u8], iv: &[u8]) -> TrackedStream {
        let stream = Aes256Ctr::new(key.into(), iv.into());
        TrackedStream {
            key: key.to_vec(),
            iv: iv.to_vec(),
            processed: 0,
            stream,
        }
    }

    // XOR in place
    pub fn xor(&mut self, data: &mut [u8]) {
        self.stream.apply_keystream(data);
        self.processed += data.len() as u64;
    }

    pub fn processed(&self) -> u64 {
        self.processed
    }

    pub fn clone_state(&self) -> TrackedStream {
        let mut clone_stream =
            Aes256Ctr::new(self.key.as_slice().into(), self.iv.as_slice().into());

        if self.processed == 0 {
            // Newly initialized stream is already at offset 0.
        } else if self.processed <= 64 {
            // Fast-path for MTProto handshake (processed <= 64 bytes):
            // Use a compact 64-byte stack buffer without loops or dynamic allocations.
            let mut dummy = [0u8; 64];
            clone_stream.apply_keystream(&mut dummy[..self.processed as usize]);
        } else {
            // General case: seek directly using AES-CTR block offset positioning (O(1)).
            // Ctr64BE supports byte-level positioning via StreamCipherSeek.
            if clone_stream.try_seek(self.processed).is_err() {
                // Defensive fallback in case try_seek fails or overflows counter:
                let mut dummy = [0u8; 1024];
                let mut rem = self.processed;
                while rem > 0 {
                    let n = rem.min(1024) as usize;
                    clone_stream.apply_keystream(&mut dummy[..n]);
                    rem -= n as u64;
                }
            }
        }

        TrackedStream {
            key: self.key.clone(),
            iv: self.iv.clone(),
            processed: self.processed,
            stream: clone_stream,
        }
    }
}

impl Clone for TrackedStream {
    fn clone(&self) -> Self {
        self.clone_state()
    }
}

pub fn new_aes_ctr(key: &[u8], iv: &[u8]) -> TrackedStream {
    TrackedStream::new(key, iv)
}

// ---------------------------------------------------------------------------
// MTProto Splitter
// ---------------------------------------------------------------------------

pub const PROTO_ABRIDGED: i32 = 0;
pub const PROTO_INTERMEDIATE: i32 = 1;
pub const PROTO_PADDED_INTERMEDIATE: i32 = 2;
pub const MAX_MTPROTO_PACKET_LEN: i64 = 16 * 1024 * 1024; // 16 MB Full Buffer Limit

pub fn proto_tag_to_type(proto: u32) -> i32 {
    match proto {
        0xEEEEEEEE => PROTO_INTERMEDIATE,
        0xDDDDDDDD => PROTO_PADDED_INTERMEDIATE,
        _ => PROTO_ABRIDGED,
    }
}

pub struct MsgSplitter {
    proto_type: i32,
    plain_buf: Vec<u8>,
    read_pos: usize,
    disabled: bool,
}

impl MsgSplitter {
    pub fn new(proto: u32) -> MsgSplitter {
        MsgSplitter {
            proto_type: proto_tag_to_type(proto),
            plain_buf: Vec::new(),
            read_pos: 0,
            disabled: false,
        }
    }

    #[inline]
    pub fn proto_type(&self) -> i32 {
        self.proto_type
    }

    /// Processes incoming encrypted chunk in-place from client socket:
    /// 1. Decrypts chunk with client decryptor (in-place, zero allocation).
    /// 2. Parses MTProto discrete packet frames directly from `chunk` when no partial remainder
    ///    is buffered, or via `plain_buf` with cursor advancing (avoiding `Vec::drain` shifts).
    /// 3. Re-encrypts each complete discrete packet with upstream encryptor.
    /// 4. Returns vector of encrypted discrete frames ready for WebSocket transmission.
    pub fn process_in_place(
        &mut self,
        chunk: &mut [u8],
        clt_dec: &mut TrackedStream,
        tg_enc: &mut TrackedStream,
    ) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }

        clt_dec.xor(chunk);

        if self.disabled {
            tg_enc.xor(chunk);
            return vec![chunk.to_vec()];
        }

        // Fast path: no unframed trailing bytes buffered from previous reads -> slice directly out of `chunk`.
        if self.read_pos == self.plain_buf.len() {
            if !self.plain_buf.is_empty() {
                self.plain_buf.clear();
            }
            self.read_pos = 0;

            let mut parts: Vec<Vec<u8>> = Vec::new();
            let mut offset = 0usize;
            while offset < chunk.len() {
                let rem = &mut chunk[offset..];
                let pkt_len = next_packet_len_slice(self.proto_type, rem);
                if pkt_len < 0 {
                    self.plain_buf.extend_from_slice(rem);
                    break;
                }
                if pkt_len <= 0 || pkt_len > MAX_MTPROTO_PACKET_LEN {
                    self.disabled = true;
                    tg_enc.xor(rem);
                    parts.push(rem.to_vec());
                    break;
                }
                let pkt_len = pkt_len as usize;
                let pkt = &mut rem[..pkt_len];
                tg_enc.xor(pkt);
                parts.push(pkt.to_vec());
                offset += pkt_len;
            }
            return parts;
        }

        // Slow path: append to existing buffered partial tail and advance `read_pos` cursor in O(1).
        self.plain_buf.extend_from_slice(chunk);

        let mut parts: Vec<Vec<u8>> = Vec::new();
        while self.read_pos < self.plain_buf.len() {
            let pkt_len = next_packet_len_slice(self.proto_type, &self.plain_buf[self.read_pos..]);
            if pkt_len < 0 {
                // Need more bytes to complete current packet frame
                break;
            }
            if pkt_len <= 0 || pkt_len > MAX_MTPROTO_PACKET_LEN {
                // Unknown/invalid format or packet exceeding limit: disable splitter and pass through
                self.disabled = true;
                let mut remaining = self.plain_buf[self.read_pos..].to_vec();
                self.plain_buf.clear();
                self.read_pos = 0;
                tg_enc.xor(&mut remaining);
                parts.push(remaining);
                return parts;
            }
            let pkt_len = pkt_len as usize;
            let mut packet = self.plain_buf[self.read_pos..self.read_pos + pkt_len].to_vec();
            self.read_pos += pkt_len;
            tg_enc.xor(&mut packet);
            parts.push(packet);
        }

        if self.read_pos >= self.plain_buf.len() {
            self.plain_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 32 * 1024 {
            self.plain_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }

        parts
    }

    /// Zero-allocation variant of [`Self::process_in_place`] for hot-path bridges.
    /// Fast-path packets remain in-place inside `chunk` and are indexed as `(true, start, end)` in `ranges`;
    /// reassembled slow-path packets are appended to `scratch` and indexed as `(false, start, end)`.
    pub fn process_in_place_into(
        &mut self,
        chunk: &mut [u8],
        clt_dec: &mut TrackedStream,
        tg_enc: &mut TrackedStream,
        scratch: &mut Vec<u8>,
        ranges: &mut Vec<(bool, usize, usize)>,
    ) {
        scratch.clear();
        ranges.clear();
        if chunk.is_empty() {
            return;
        }

        clt_dec.xor(chunk);

        if self.disabled {
            tg_enc.xor(chunk);
            ranges.push((true, 0, chunk.len()));
            return;
        }

        if self.read_pos == self.plain_buf.len() {
            if !self.plain_buf.is_empty() {
                self.plain_buf.clear();
            }
            self.read_pos = 0;

            let mut offset = 0usize;
            while offset < chunk.len() {
                let rem = &mut chunk[offset..];
                let pkt_len = next_packet_len_slice(self.proto_type, rem);
                if pkt_len < 0 {
                    self.plain_buf.extend_from_slice(rem);
                    break;
                }
                if pkt_len <= 0 || pkt_len > MAX_MTPROTO_PACKET_LEN {
                    self.disabled = true;
                    tg_enc.xor(rem);
                    ranges.push((true, offset, chunk.len()));
                    break;
                }
                let pkt_len = pkt_len as usize;
                tg_enc.xor(&mut rem[..pkt_len]);
                ranges.push((true, offset, offset + pkt_len));
                offset += pkt_len;
            }
            return;
        }

        self.plain_buf.extend_from_slice(chunk);

        while self.read_pos < self.plain_buf.len() {
            let pkt_len = next_packet_len_slice(self.proto_type, &self.plain_buf[self.read_pos..]);
            if pkt_len < 0 {
                break;
            }
            if pkt_len <= 0 || pkt_len > MAX_MTPROTO_PACKET_LEN {
                self.disabled = true;
                let s = scratch.len();
                scratch.extend_from_slice(&self.plain_buf[self.read_pos..]);
                self.plain_buf.clear();
                self.read_pos = 0;
                tg_enc.xor(&mut scratch[s..]);
                ranges.push((false, s, scratch.len()));
                return;
            }
            let pkt_len = pkt_len as usize;
            let s = scratch.len();
            scratch.extend_from_slice(&self.plain_buf[self.read_pos..self.read_pos + pkt_len]);
            self.read_pos += pkt_len;
            tg_enc.xor(&mut scratch[s..]);
            ranges.push((false, s, scratch.len()));
        }

        if self.read_pos >= self.plain_buf.len() {
            self.plain_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 32 * 1024 {
            self.plain_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    /// Processes incoming encrypted chunk from client socket (delegates to [`Self::process_in_place`]).
    pub fn process(
        &mut self,
        chunk: &[u8],
        clt_dec: &mut TrackedStream,
        tg_enc: &mut TrackedStream,
    ) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        let mut decrypted = chunk.to_vec();
        self.process_in_place(&mut decrypted, clt_dec, tg_enc)
    }

    /// Flushes any pending un-framed plaintext buffer (e.g. at end of stream).
    pub fn flush(&mut self, tg_enc: &mut TrackedStream) -> Vec<Vec<u8>> {
        if self.read_pos >= self.plain_buf.len() {
            self.plain_buf.clear();
            self.read_pos = 0;
            return Vec::new();
        }
        let mut tail = self.plain_buf[self.read_pos..].to_vec();
        self.plain_buf.clear();
        self.read_pos = 0;
        tg_enc.xor(&mut tail);
        vec![tail]
    }
}

fn next_packet_len_slice(proto_type: i32, slice: &[u8]) -> i64 {
    if slice.is_empty() {
        return -1;
    }
    match proto_type {
        PROTO_ABRIDGED => {
            let first = slice[0];
            let header_len;
            let payload_len;
            if first == 0x7F || first == 0xFF {
                if slice.len() < 4 {
                    return -1;
                }
                payload_len = ((slice[1] as i64)
                    | ((slice[2] as i64) << 8)
                    | ((slice[3] as i64) << 16))
                    * 4;
                header_len = 4;
            } else {
                payload_len = ((first & 0x7F) as i64) * 4;
                header_len = 1;
            }
            if payload_len <= 0 || payload_len > MAX_MTPROTO_PACKET_LEN {
                return 0;
            }
            let pkt_len = header_len + payload_len;
            if (slice.len() as i64) < pkt_len {
                return -1;
            }
            pkt_len
        }
        PROTO_INTERMEDIATE | PROTO_PADDED_INTERMEDIATE => {
            if slice.len() < 4 {
                return -1;
            }
            let payload_len = (LittleEndian::read_u32(&slice[..4]) & 0x7FFFFFFF) as i64;
            if payload_len <= 0 || payload_len > MAX_MTPROTO_PACKET_LEN {
                return 0;
            }
            let pkt_len = 4 + payload_len;
            if (slice.len() as i64) < pkt_len {
                return -1;
            }
            pkt_len
        }
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// XOR mask (websocket frame masking)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn xor_mask_neon_aarch64(dst: *mut u8, n: usize, mask: [u8; 4]) {
    use core::arch::aarch64::{uint8x16_t, veorq_u8, vld1q_u8, vst1q_u8};
    let m16_bytes = [
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3], mask[0],
        mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ];
    let mv: uint8x16_t = vld1q_u8(m16_bytes.as_ptr());
    let mut i = 0usize;
    while i + 64 <= n {
        let p0 = dst.add(i);
        let p1 = dst.add(i + 16);
        let p2 = dst.add(i + 32);
        let p3 = dst.add(i + 48);
        vst1q_u8(p0, veorq_u8(vld1q_u8(p0), mv));
        vst1q_u8(p1, veorq_u8(vld1q_u8(p1), mv));
        vst1q_u8(p2, veorq_u8(vld1q_u8(p2), mv));
        vst1q_u8(p3, veorq_u8(vld1q_u8(p3), mv));
        i += 64;
    }
    while i + 16 <= n {
        let p = dst.add(i);
        vst1q_u8(p, veorq_u8(vld1q_u8(p), mv));
        i += 16;
    }
    let slice = core::slice::from_raw_parts_mut(dst.add(i), n - i);
    xor_mask_scalar_tail(slice, &mask, i);
}

#[inline]
fn xor_mask_scalar_tail(data: &mut [u8], mask: &[u8; 4], offset: usize) {
    let mut i = 0usize;
    let rot = offset & 3;
    let rm = [
        mask[rot],
        mask[(rot + 1) & 3],
        mask[(rot + 2) & 3],
        mask[(rot + 3) & 3],
    ];
    let mask8: u64 = (rm[0] as u64)
        | ((rm[1] as u64) << 8)
        | ((rm[2] as u64) << 16)
        | ((rm[3] as u64) << 24)
        | ((rm[0] as u64) << 32)
        | ((rm[1] as u64) << 40)
        | ((rm[2] as u64) << 48)
        | ((rm[3] as u64) << 56);
    while i + 8 <= data.len() {
        let v = LittleEndian::read_u64(&data[i..]);
        LittleEndian::write_u64(&mut data[i..], v ^ mask8);
        i += 8;
    }
    while i < data.len() {
        data[i] ^= rm[i & 3];
        i += 1;
    }
}

pub fn xor_mask_in_place(data: &mut [u8], mask: &[u8]) {
    let n = data.len();
    if n == 0 || mask.len() < 4 {
        return;
    }
    let m4 = [mask[0], mask[1], mask[2], mask[3]];

    #[cfg(target_arch = "aarch64")]
    {
        if n >= 16 {
            unsafe {
                xor_mask_neon_aarch64(data.as_mut_ptr(), n, m4);
            }
            return;
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let m16_bytes = [
            m4[0], m4[1], m4[2], m4[3], m4[0], m4[1], m4[2], m4[3], m4[0], m4[1], m4[2], m4[3],
            m4[0], m4[1], m4[2], m4[3],
        ];
        let mask16 = u128::from_ne_bytes(m16_bytes);
        let mut i = 0usize;
        while i + 16 <= n {
            let chunk: &mut [u8; 16] = (&mut data[i..i + 16]).try_into().unwrap();
            let v = u128::from_ne_bytes(*chunk);
            *chunk = (v ^ mask16).to_ne_bytes();
            i += 16;
        }
        if i < n {
            xor_mask_scalar_tail(&mut data[i..], &m4, i);
        }
        return;
    }

    #[allow(unreachable_code)]
    xor_mask_scalar_tail(data, &m4, 0);
}

/// Appends `data` to `out` while applying 4-byte WebSocket masking in a single memory pass.
#[inline]
pub fn append_xor_masked(out: &mut Vec<u8>, data: &[u8], mask: &[u8; 4]) {
    let n = data.len();
    if n == 0 {
        return;
    }
    let m4 = *mask;
    let start = out.len();
    out.reserve(n);

    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::{uint8x16_t, veorq_u8, vld1q_u8, vst1q_u8};
        let m16_bytes = [
            m4[0], m4[1], m4[2], m4[3], m4[0], m4[1], m4[2], m4[3], m4[0], m4[1], m4[2], m4[3],
            m4[0], m4[1], m4[2], m4[3],
        ];
        let mv: uint8x16_t = vld1q_u8(m16_bytes.as_ptr());
        let src = data.as_ptr();
        let dst = out.as_mut_ptr().add(start);
        let mut i = 0usize;
        while i + 64 <= n {
            vst1q_u8(dst.add(i), veorq_u8(vld1q_u8(src.add(i)), mv));
            vst1q_u8(dst.add(i + 16), veorq_u8(vld1q_u8(src.add(i + 16)), mv));
            vst1q_u8(dst.add(i + 32), veorq_u8(vld1q_u8(src.add(i + 32)), mv));
            vst1q_u8(dst.add(i + 48), veorq_u8(vld1q_u8(src.add(i + 48)), mv));
            i += 64;
        }
        while i + 16 <= n {
            vst1q_u8(dst.add(i), veorq_u8(vld1q_u8(src.add(i)), mv));
            i += 16;
        }
        while i < n {
            *dst.add(i) = *src.add(i) ^ m4[i & 3];
            i += 1;
        }
        out.set_len(start + n);
        return;
    }

    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        let m16_bytes = [
            m4[0], m4[1], m4[2], m4[3], m4[0], m4[1], m4[2], m4[3], m4[0], m4[1], m4[2], m4[3],
            m4[0], m4[1], m4[2], m4[3],
        ];
        let mask16 = u128::from_ne_bytes(m16_bytes);
        let src = data.as_ptr();
        let dst = out.as_mut_ptr().add(start);
        let mut i = 0usize;
        while i + 16 <= n {
            let v = core::ptr::read_unaligned(src.add(i) as *const u128);
            core::ptr::write_unaligned(dst.add(i) as *mut u128, v ^ mask16);
            i += 16;
        }
        while i < n {
            *dst.add(i) = *src.add(i) ^ m4[i & 3];
            i += 1;
        }
        out.set_len(start + n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tracked_stream_clone_state_handshake_size() {
        let key = [0x5Au8; 32];
        let iv = [0x7Eu8; 16];

        for &handshake_len in &[0usize, 1, 16, 32, 48, 64] {
            let mut original = TrackedStream::new(&key, &iv);
            let mut handshake_data = vec![0xA5u8; handshake_len];
            original.xor(&mut handshake_data);
            assert_eq!(original.processed(), handshake_len as u64);

            let mut cloned = original.clone_state();
            assert_eq!(cloned.processed(), original.processed());

            // Next 512 bytes must be encrypted identically by original and cloned
            let payload = (0..512).map(|i| (i % 255) as u8).collect::<Vec<u8>>();
            let mut payload_orig = payload.clone();
            let mut payload_cloned = payload.clone();

            original.xor(&mut payload_orig);
            cloned.xor(&mut payload_cloned);

            assert_eq!(payload_orig, payload_cloned, "Mismatch after handshake_len {}", handshake_len);
            assert_eq!(original.processed(), (handshake_len + 512) as u64);
            assert_eq!(cloned.processed(), (handshake_len + 512) as u64);
        }
    }

    #[test]
    fn test_tracked_stream_clone_state_large_stream_seek() {
        let key = [0x12u8; 32];
        let iv = [0x34u8; 16];

        // Test transitions past 64 bytes into seek territory (including 1 MB)
        for &pre_processed in &[65usize, 128, 512, 1024, 16384, 65536, 1_000_000] {
            let mut original = TrackedStream::new(&key, &iv);
            let mut pre_buf = vec![0x3Cu8; pre_processed];
            original.xor(&mut pre_buf);
            assert_eq!(original.processed(), pre_processed as u64);

            let mut cloned = original.clone_state();
            assert_eq!(cloned.processed(), pre_processed as u64);

            let test_chunk = (0..2048).map(|i| (i * 7 % 251) as u8).collect::<Vec<u8>>();
            let mut chunk_orig = test_chunk.clone();
            let mut chunk_cloned = test_chunk.clone();

            original.xor(&mut chunk_orig);
            cloned.xor(&mut chunk_cloned);

            assert_eq!(chunk_orig, chunk_cloned, "Mismatch at pre_processed {}", pre_processed);
        }
    }

    #[test]
    fn test_tracked_stream_clone_state_unaligned_offsets() {
        let key = [0xFEu8; 32];
        let iv = [0xDCu8; 16];

        // Offsets across 16-byte AES block boundaries
        for &offset in &[1usize, 7, 15, 17, 31, 33, 63, 65, 71, 127, 129, 999] {
            let mut original = TrackedStream::new(&key, &iv);
            let mut unaligned_data = vec![0x77u8; offset];
            original.xor(&mut unaligned_data);

            let mut cloned = original.clone_state();
            assert_eq!(cloned.processed(), offset as u64);

            let mut tail_orig = [0x11u8; 100];
            let mut tail_cloned = [0x11u8; 100];

            original.xor(&mut tail_orig);
            cloned.xor(&mut tail_cloned);

            assert_eq!(tail_orig, tail_cloned, "Mismatch at unaligned offset {}", offset);
        }
    }

    #[test]
    fn test_tracked_stream_decryption_roundtrip_after_clone() {
        let key = [0xABu8; 32];
        let iv = [0xCDu8; 16];

        // 1. Encryptor transmits 64-byte handshake + 256-byte MTProto payload
        let mut encryptor = TrackedStream::new(&key, &iv);
        let original_handshake = vec![0x16u8; 64];
        let original_payload = (0..256).map(|i| (i % 256) as u8).collect::<Vec<u8>>();

        let mut cipher_handshake = original_handshake.clone();
        let mut cipher_payload = original_payload.clone();
        encryptor.xor(&mut cipher_handshake);
        encryptor.xor(&mut cipher_payload);

        // 2. Decryptor processes 64-byte handshake
        let mut decryptor = TrackedStream::new(&key, &iv);
        let mut dec_handshake = cipher_handshake.clone();
        decryptor.xor(&mut dec_handshake);
        assert_eq!(dec_handshake, original_handshake);
        assert_eq!(decryptor.processed(), 64);

        // 3. Clone decryptor state at boundary (as done in dispatch_mtproto_uplink)
        let mut cloned_decryptor = decryptor.clone(); // tests Clone trait
        assert_eq!(cloned_decryptor.processed(), 64);

        // 4. Cloned decryptor continues decrypting MTProto payload
        let mut dec_payload = cipher_payload.clone();
        cloned_decryptor.xor(&mut dec_payload);
        assert_eq!(dec_payload, original_payload);
    }

    #[test]
    fn test_msg_splitter_abridged_reassembly() {
        let key_clt = [0x11u8; 32];
        let iv_clt = [0x22u8; 16];
        let key_tg = [0x33u8; 32];
        let iv_tg = [0x44u8; 16];

        let mut clt_client_side = new_aes_ctr(&key_clt, &iv_clt);
        let mut clt_proxy_side = new_aes_ctr(&key_clt, &iv_clt);

        let mut tg_proxy_side = new_aes_ctr(&key_tg, &iv_tg);
        let mut tg_server_side = new_aes_ctr(&key_tg, &iv_tg);

        // Create Packet 1 (Abridged short: 10 words = 40 bytes payload + 1 byte header)
        let mut pkt1 = vec![10u8];
        pkt1.extend_from_slice(&[0xAA; 40]);

        // Create Packet 2 (Abridged long: 300 words = 1200 bytes payload + 4 bytes header)
        let words = 300u32;
        let mut pkt2 = vec![
            0x7Fu8,
            (words & 0xFF) as u8,
            ((words >> 8) & 0xFF) as u8,
            ((words >> 16) & 0xFF) as u8,
        ];
        pkt2.extend_from_slice(&[0xBB; 1200]);

        // Merge and encrypt from client side
        let mut stream = Vec::new();
        stream.extend_from_slice(&pkt1);
        stream.extend_from_slice(&pkt2);
        clt_client_side.xor(&mut stream);

        // Feed to MsgSplitter in fragmented chunks (e.g. 17 bytes each)
        let mut splitter = MsgSplitter::new(0xEFEFEFEF);
        let mut received_frames = Vec::new();
        for chunk in stream.chunks(17) {
            let frames = splitter.process(chunk, &mut clt_proxy_side, &mut tg_proxy_side);
            received_frames.extend(frames);
        }

        assert_eq!(received_frames.len(), 2);
        assert_eq!(received_frames[0].len(), pkt1.len());
        assert_eq!(received_frames[1].len(), pkt2.len());

        // Decrypt frames on upstream server side
        let mut rec1 = received_frames[0].clone();
        tg_server_side.xor(&mut rec1);
        assert_eq!(rec1, pkt1);

        let mut rec2 = received_frames[1].clone();
        tg_server_side.xor(&mut rec2);
        assert_eq!(rec2, pkt2);
    }

    #[test]
    fn test_msg_splitter_intermediate_large_media_chunk() {
        let key_clt = [0x55u8; 32];
        let iv_clt = [0x66u8; 16];
        let key_tg = [0x77u8; 32];
        let iv_tg = [0x88u8; 16];

        let mut clt_client_side = new_aes_ctr(&key_clt, &iv_clt);
        let mut clt_proxy_side = new_aes_ctr(&key_clt, &iv_clt);

        let mut tg_proxy_side = new_aes_ctr(&key_tg, &iv_tg);
        let mut tg_server_side = new_aes_ctr(&key_tg, &iv_tg);

        // 128 KB media chunk in MTProto Intermediate format
        let payload_len = 128 * 1024;
        let mut pkt = vec![0u8; 4 + payload_len];
        LittleEndian::write_u32(&mut pkt[0..4], payload_len as u32);
        for i in 4..pkt.len() {
            pkt[i] = (i % 251) as u8;
        }

        let mut client_cipher = pkt.clone();
        clt_client_side.xor(&mut client_cipher);

        let mut splitter = MsgSplitter::new(0xEEEEEEEE);
        let mut received_frames = Vec::new();

        // Feed in 8KB TCP fragments
        for chunk in client_cipher.chunks(8192) {
            let frames = splitter.process(chunk, &mut clt_proxy_side, &mut tg_proxy_side);
            received_frames.extend(frames);
        }

        assert_eq!(received_frames.len(), 1);
        assert_eq!(received_frames[0].len(), pkt.len());

        let mut rec = received_frames[0].clone();
        tg_server_side.xor(&mut rec);
        assert_eq!(rec, pkt);
    }

    #[test]
    fn test_msg_splitter_in_place_multi_frame_and_partial_tail() {
        let key_clt = [0x91u8; 32];
        let iv_clt = [0x82u8; 16];
        let key_tg = [0x73u8; 32];
        let iv_tg = [0x64u8; 16];

        let mut clt_client_side = new_aes_ctr(&key_clt, &iv_clt);
        let mut clt_proxy_side = new_aes_ctr(&key_clt, &iv_clt);
        let mut tg_proxy_side = new_aes_ctr(&key_tg, &iv_tg);
        let mut tg_server_side = new_aes_ctr(&key_tg, &iv_tg);

        let mut pkt1 = vec![0u8; 4 + 32];
        LittleEndian::write_u32(&mut pkt1[0..4], 32);
        pkt1[4..].fill(0xA1);

        let mut pkt2 = vec![0u8; 4 + 48];
        LittleEndian::write_u32(&mut pkt2[0..4], 48);
        pkt2[4..].fill(0xB2);

        let mut raw_stream = Vec::new();
        raw_stream.extend_from_slice(&pkt1);
        raw_stream.extend_from_slice(&pkt2);
        let mut cipher = raw_stream.clone();
        clt_client_side.xor(&mut cipher);

        let mut splitter = MsgSplitter::new(0xDDDDDDDD);
        let mut out_frames = Vec::new();

        // First chunk ends mid-way through pkt2 -> hits fast path + leaves tail in plain_buf
        let split_at = pkt1.len() + 10;
        let mut first = cipher[..split_at].to_vec();
        out_frames.extend(splitter.process_in_place(&mut first, &mut clt_proxy_side, &mut tg_proxy_side));

        // Second chunk finishes pkt2 -> hits slow path + drains plain_buf back to read_pos == 0
        let mut second = cipher[split_at..].to_vec();
        out_frames.extend(splitter.process_in_place(&mut second, &mut clt_proxy_side, &mut tg_proxy_side));
        out_frames.extend(splitter.flush(&mut tg_proxy_side));

        assert_eq!(out_frames.len(), 2);
        let mut d1 = out_frames[0].clone();
        tg_server_side.xor(&mut d1);
        assert_eq!(d1, pkt1);

        let mut d2 = out_frames[1].clone();
        tg_server_side.xor(&mut d2);
        assert_eq!(d2, pkt2);
    }

    #[test]
    fn test_xor_mask_and_append_single_pass_match_scalar() {
        fn ref_mask(buf: &[u8], mask: &[u8; 4]) -> Vec<u8> {
            buf.iter()
                .enumerate()
                .map(|(i, b)| b ^ mask[i & 3])
                .collect()
        }
        let mask = [0x13u8, 0x57, 0x9B, 0xDF];
        for &len in &[0usize, 1, 3, 7, 15, 16, 17, 31, 63, 64, 65, 129, 4099] {
            let src: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
            let expected = ref_mask(&src, &mask);

            let mut in_place = src.clone();
            xor_mask_in_place(&mut in_place, &mask);
            assert_eq!(in_place, expected, "xor_mask_in_place len={len}");

            let mut appended = vec![0xAA, 0xBB, 0xCC];
            append_xor_masked(&mut appended, &src, &mask);
            assert_eq!(&appended[..3], &[0xAA, 0xBB, 0xCC]);
            assert_eq!(&appended[3..], expected.as_slice(), "append_xor_masked len={len}");
        }
    }
}
