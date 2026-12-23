use super::*;

// Synthetic full-speed configuration based on the UAC1 descriptor grammar.
fn configuration(rate: &[u8], endpoint: [u8; 9], attributes: u8) -> std::vec::Vec<u8> {
    let mut bytes = std::vec::Vec::new();
    bytes.extend_from_slice(&[9, 2, 0, 0, 2, 4, 0, 0x80, 0]); // Configuration
    bytes.extend_from_slice(&[9, 4, 0, 0, 0, 1, 1, 0, 0]); // AudioControl
    bytes.extend_from_slice(&[9, 0x24, 1, 0, 1, 21, 0, 1, 1]); // UAC1 collection
    bytes.extend_from_slice(&[12, 0x24, 2, 1, 1, 1, 0, 2, 3, 0, 0, 0]); // Input terminal
    bytes.extend_from_slice(&[9, 4, 1, 0, 0, 1, 2, 0, 0]); // Idle
    bytes.extend_from_slice(&[9, 4, 1, 2, 1, 1, 2, 0, 0]); // Active
    bytes.extend_from_slice(&[7, 0x24, 1, 1, 0, 1, 0]); // PCM format tag
    bytes.extend_from_slice(&[(7 + rate.len()) as u8, 0x24, 2, 1, 2, 2, 16]);
    bytes.extend_from_slice(rate);
    bytes.extend_from_slice(&endpoint);
    bytes.extend_from_slice(&[7, 0x25, 1, attributes, 0, 0, 0]);
    set_length(&mut bytes);
    bytes
}

fn set_length(bytes: &mut [u8]) {
    let length = bytes.len() as u16;
    bytes[2..4].copy_from_slice(&length.to_le_bytes());
}

const FIXED_RATE: [u8; 4] = [1, 0x80, 0xbb, 0];
const OUT: [u8; 9] = [9, 5, 3, 0x0d, 192, 0, 1, 0, 0];

#[test]
fn selects_fixed_rate_stereo_and_builds_configuration_and_interface_requests() {
    let selection = select_full_speed(&configuration(&FIXED_RATE, OUT, 0))
        .unwrap()
        .unwrap();
    assert_eq!(selection.configuration, 4);
    assert_eq!(selection.interface, 1);
    assert_eq!(selection.alternate, 2);
    assert_eq!(selection.endpoint, 3);
    assert_eq!(selection.max_packet, 192);
    assert_eq!(
        selection.set_configuration().to_le_bytes(),
        [0, 9, 4, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        selection.set_interface(true).to_le_bytes(),
        [1, 11, 2, 0, 1, 0, 0, 0]
    );
    assert_eq!(
        selection.set_interface(false).to_le_bytes(),
        [1, 11, 0, 0, 1, 0, 0, 0]
    );
    assert_eq!(selection.set_sampling_frequency(), None);
}

#[test]
fn sets_48_khz_on_the_advertised_endpoint_for_discrete_and_continuous_rates() {
    for rates in [
        [2, 0x44, 0xac, 0, 0x80, 0xbb, 0],
        [0, 0x44, 0xac, 0, 0x00, 0x77, 1],
    ] {
        let selection = select_full_speed(&configuration(&rates, OUT, 1))
            .unwrap()
            .unwrap();
        let (setup, data) = selection.set_sampling_frequency().unwrap();
        assert_eq!(setup.to_le_bytes(), [0x22, 1, 0, 1, 3, 0, 3, 0]);
        assert_eq!(data, [0x80, 0xbb, 0]);
    }
}

#[test]
fn rejects_truncation_even_after_a_valid_alternate() {
    let bytes = configuration(&FIXED_RATE, OUT, 0);
    for end in 0..bytes.len() {
        assert!(select_full_speed(&bytes[..end]).is_err(), "end={end}");
    }
    let mut bytes = bytes;
    bytes.extend_from_slice(&[3, 0x24]);
    set_length(&mut bytes);
    assert!(select_full_speed(&bytes).is_err());
    *bytes.iter_mut().rev().nth(1).unwrap() = 0;
    assert!(select_full_speed(&bytes).is_err());
}

#[test]
fn requires_separate_idle_setting_and_uac1_collection() {
    for offset in [22, 26, 42, 46] {
        let mut bytes = configuration(&FIXED_RATE, OUT, 0);
        bytes[offset] = match offset {
            22 => 2,    // bcdADC becomes 0x0200
            26 => 0,    // AC header points to a different interface
            42 => 1,    // idle alternate is no longer zero
            46 => 0x20, // idle interface protocol is UAC2
            _ => unreachable!(),
        };
        assert!(
            !matches!(select_full_speed(&bytes), Ok(Some(_))),
            "offset={offset}"
        );
    }
}

#[test]
fn rejects_unsupported_format_rate_and_endpoint_profiles() {
    for rates in [[1, 0x44, 0xac, 0], [2, 0x80, 0xbb, 0]] {
        assert!(!matches!(
            select_full_speed(&configuration(&rates, OUT, 0)),
            Ok(Some(_))
        ));
    }
    for (offset, value) in [
        (2, 0x83),
        (2, 0x13),
        (2, 0),
        (3, 5),
        (3, 0x1d),
        (3, 3),
        (4, 191),
        (5, 4),
        (6, 2),
        (8, 0x81),
    ] {
        let mut endpoint = OUT;
        endpoint[offset] = value;
        assert!(!matches!(
            select_full_speed(&configuration(&FIXED_RATE, endpoint, 0)),
            Ok(Some(_))
        ));
    }
    for (offset, value) in [(67, 2), (68, 6), (69, 3), (70, 24)] {
        let mut bytes = configuration(&FIXED_RATE, OUT, 0);
        bytes[offset] = value;
        assert!(
            !matches!(select_full_speed(&bytes), Ok(Some(_))),
            "offset={offset}"
        );
    }
}

#[test]
fn never_combines_descriptors_from_different_alternates() {
    let mut bytes = configuration(&FIXED_RATE, OUT, 0);
    bytes[52] = 0; // alternate 2 declares no endpoints
    bytes.splice(75..75, [9, 4, 1, 3, 1, 1, 2, 0, 0]);
    set_length(&mut bytes);
    assert_eq!(select_full_speed(&bytes), Ok(None));
}

#[test]
fn pcm_packetizer_retries_whole_block_and_preserves_tail() {
    use crate::pcm_output::Error;

    let mut pcm = Packetizer::new();
    assert_eq!(
        pcm.submit(&[1; 188], |_| panic!("partial packet published")),
        Ok(())
    );
    assert_eq!(
        pcm.submit(&[2; 196], |bytes| {
            assert_eq!(bytes.len(), 384);
            assert_eq!(&bytes[..188], &[1; 188]);
            assert_eq!(&bytes[188..], &[2; 196]);
            Err(Error::Full)
        }),
        Err(Error::Full)
    );
    assert_eq!(
        pcm.submit(&[3; 1920], |bytes| {
            assert_eq!(bytes.len(), 1920);
            assert_eq!(&bytes[..188], &[1; 188]);
            assert_eq!(&bytes[188..], &[3; 1732]);
            Ok(())
        }),
        Ok(())
    );
    assert_eq!(
        pcm.submit(&[4; 4], |bytes| {
            assert_eq!(&bytes[..188], &[3; 188]);
            assert_eq!(&bytes[188..], &[4; 4]);
            Ok(())
        }),
        Ok(())
    );
}

#[test]
fn pcm_packetizer_discard_never_carries_samples_into_later_writes() {
    use crate::pcm_output::Error;

    let mut pcm = Packetizer::new();
    assert_eq!(
        pcm.submit(&[1; 4], |_| panic!("partial packet published")),
        Ok(())
    );
    assert_eq!(
        pcm.submit(&[2; 3], |_| panic!("invalid frames published")),
        Err(Error::Invalid)
    );
    assert_eq!(pcm.discard(), 1);
    assert_eq!(pcm.discard(), 0);
    assert_eq!(
        pcm.submit(&[3; 192], |bytes| {
            assert_eq!(bytes, &[3; 192]);
            Ok(())
        }),
        Ok(())
    );
}
