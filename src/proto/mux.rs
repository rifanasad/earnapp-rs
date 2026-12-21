#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxFrame {
    pub vfd: u32,
    pub payload: Vec<u8>,
}

impl MuxFrame {
    pub const HEADER_LEN: usize = 8;

    pub fn encode(vfd: u32, payload: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(Self::HEADER_LEN.saturating_add(payload.len()));
        Self::encode_into(vfd, payload, &mut output);
        output
    }

    pub fn encode_into(vfd: u32, payload: &[u8], output: &mut Vec<u8>) {
        output.reserve(Self::HEADER_LEN.saturating_add(payload.len()));
        output.extend_from_slice(&vfd.to_be_bytes());
        output.extend_from_slice(&0_u32.to_be_bytes());
        output.extend_from_slice(payload);
    }

    pub fn decode(input: &[u8]) -> Option<Self> {
        if input.len() < Self::HEADER_LEN {
            return None;
        }
        let vfd = u32::from_be_bytes(input.get(..4)?.try_into().ok()?);
        let _reserved = u32::from_be_bytes(input.get(4..8)?.try_into().ok()?);
        Some(Self {
            vfd,
            payload: input.get(Self::HEADER_LEN..)?.to_vec(),
        })
    }

    /// Mengurai frame dari buffer milik pemanggil tanpa mengalokasikan ulang
    /// payload: header digeser keluar dengan `copy_within` lalu buffer dipotong.
    pub fn decode_owned(mut input: Vec<u8>) -> Option<Self> {
        if input.len() < Self::HEADER_LEN {
            return None;
        }
        let vfd = u32::from_be_bytes(input.get(..4)?.try_into().ok()?);
        let _reserved = u32::from_be_bytes(input.get(4..8)?.try_into().ok()?);
        let payload_len = input.len().saturating_sub(Self::HEADER_LEN);
        input.copy_within(Self::HEADER_LEN.., 0);
        input.truncate(payload_len);
        Some(Self {
            vfd,
            payload: input,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::MuxFrame;

    #[test]
    fn payload_biner_round_trip_tanpa_perubahan() {
        let payload = (0..=255).collect::<Vec<u8>>();
        let mut encoded = Vec::new();
        MuxFrame::encode_into(0x0102_0304, &payload, &mut encoded);
        assert_eq!(encoded.len(), payload.len() + 8);
        let decoded = MuxFrame::decode(&encoded).expect("frame");
        assert_eq!(decoded.vfd, 0x0102_0304);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn frame_pendek_dan_payload_kosong_ditangani() {
        assert!(MuxFrame::decode(&[0; 7]).is_none());
        let decoded = MuxFrame::decode(&[0, 0, 0, 9, 0, 0, 0, 0]).expect("empty");
        assert_eq!(decoded.vfd, 9);
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn decode_owned_memakai_ulang_alokasi_frame() {
        let encoded = MuxFrame::encode(0x0102_0304, b"payload");
        let allocation = encoded.as_ptr();
        let decoded = MuxFrame::decode_owned(encoded).expect("owned");
        assert_eq!(decoded.vfd, 0x0102_0304);
        assert_eq!(decoded.payload, b"payload");
        assert_eq!(decoded.payload.as_ptr(), allocation);
        assert!(MuxFrame::decode_owned(vec![0; 7]).is_none());
        let empty = MuxFrame::decode_owned(vec![0, 0, 0, 3, 0, 0, 0, 0]).expect("kosong");
        assert_eq!(empty.vfd, 3);
        assert!(empty.payload.is_empty());
    }
}
