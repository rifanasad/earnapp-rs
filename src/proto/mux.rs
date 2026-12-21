#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxFrame {
    pub vfd: u32,
    pub payload: Vec<u8>,
}

impl MuxFrame {
    pub fn encode_into(vfd: u32, payload: &[u8], output: &mut Vec<u8>) {
        output.reserve(8_usize.saturating_add(payload.len()));
        output.extend_from_slice(&vfd.to_be_bytes());
        output.extend_from_slice(&0_u32.to_be_bytes());
        output.extend_from_slice(payload);
    }

    pub fn decode(input: &[u8]) -> Option<Self> {
        if input.len() < 8 {
            return None;
        }
        let vfd = u32::from_be_bytes(input.get(..4)?.try_into().ok()?);
        let _reserved = u32::from_be_bytes(input.get(4..8)?.try_into().ok()?);
        Some(Self {
            vfd,
            payload: input.get(8..)?.to_vec(),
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
}
