//! Frozen-Proof verifier oracle for `hexcore-llm-ipc` `HXIP` frame codec,
//! sealed `memfd` primitives, and SHA-256 `Zone1BlobCache`.

use hexcore_llm_ipc::{
    FLAG_HAS_SEALED_FD, FRAME_MAGIC, FRAME_VERSION, FrameHeader, FrameKind, HEADER_LEN, IpcError,
    MAX_INLINE_PAYLOAD_BYTES, MAX_SEALED_BLOB_BYTES, SEALED_BLOB_THRESHOLD_BYTES, decode_header,
    encode_header, fnv1a64,
};

#[test]
fn hxip_header_roundtrip_and_strict_rejection() {
    let kinds = [
        FrameKind::Request,
        FrameKind::ReasoningDelta,
        FrameKind::VisibleTextDelta,
        FrameKind::ToolCallFragment,
        FrameKind::UsageReceipt,
        FrameKind::Control,
    ];
    for (idx, kind) in kinds.iter().copied().enumerate() {
        let header = FrameHeader {
            kind,
            flags: if idx % 2 == 0 { 0 } else { FLAG_HAS_SEALED_FD },
            payload_len: if idx % 2 == 0 {
                (idx as u32) * 128
            } else {
                (SEALED_BLOB_THRESHOLD_BYTES + 1024) as u32
            },
            epoch_id: 0x0102_0300 + idx as u32,
        };
        let wire = encode_header(&header).expect("valid header must encode");
        assert_eq!(wire.len(), HEADER_LEN);
        assert_eq!(&wire[0..4], &FRAME_MAGIC);
        assert_eq!(wire[4], FRAME_VERSION);
        assert_eq!(wire[5], kind as u8);
        assert_eq!(wire[6], header.flags);
        assert_eq!(wire[7], 0);
        assert_eq!(&wire[8..12], &header.payload_len.to_le_bytes());
        assert_eq!(&wire[12..16], &header.epoch_id.to_le_bytes());
        assert_eq!(decode_header(&wire).expect("valid wire decodes"), header);
    }

    let base = encode_header(&FrameHeader {
        kind: FrameKind::Request,
        flags: 0,
        payload_len: 16,
        epoch_id: 7,
    })
    .expect("base encodes");

    let mut bad_magic = base;
    bad_magic[0] = b'X';
    assert_eq!(decode_header(&bad_magic), Err(IpcError::InvalidMagic));

    let mut bad_ver = base;
    bad_ver[4] = 99;
    assert_eq!(
        decode_header(&bad_ver),
        Err(IpcError::UnsupportedVersion(99))
    );

    let mut bad_kind = base;
    bad_kind[5] = 0x7f;
    assert_eq!(
        decode_header(&bad_kind),
        Err(IpcError::InvalidFrameKind(0x7f))
    );

    let mut bad_flags = base;
    bad_flags[6] = 0x02;
    assert_eq!(decode_header(&bad_flags), Err(IpcError::InvalidFlags(0x02)));

    let mut bad_reserved = base;
    bad_reserved[7] = 1;
    assert_eq!(
        decode_header(&bad_reserved),
        Err(IpcError::NonZeroReserved(1))
    );

    let over_inline = (MAX_INLINE_PAYLOAD_BYTES + 1) as u32;
    assert_eq!(
        encode_header(&FrameHeader {
            kind: FrameKind::Request,
            flags: 0,
            payload_len: over_inline,
            epoch_id: 1,
        }),
        Err(IpcError::PayloadTooLarge {
            len: MAX_INLINE_PAYLOAD_BYTES + 1,
            max: MAX_INLINE_PAYLOAD_BYTES,
        })
    );

    let mut over_wire = base;
    over_wire[8..12].copy_from_slice(&over_inline.to_le_bytes());
    assert_eq!(
        decode_header(&over_wire),
        Err(IpcError::PayloadTooLarge {
            len: MAX_INLINE_PAYLOAD_BYTES + 1,
            max: MAX_INLINE_PAYLOAD_BYTES,
        })
    );

    assert_eq!(
        encode_header(&FrameHeader {
            kind: FrameKind::Request,
            flags: FLAG_HAS_SEALED_FD,
            payload_len: (MAX_SEALED_BLOB_BYTES + 1) as u32,
            epoch_id: 1,
        }),
        Err(IpcError::PayloadTooLarge {
            len: MAX_SEALED_BLOB_BYTES + 1,
            max: MAX_SEALED_BLOB_BYTES,
        })
    );
}

#[test]
fn fnv1a64_matches_reference_vectors_and_display_is_non_empty() {
    assert_eq!(fnv1a64(&[]), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
    assert_ne!(fnv1a64(b"hexcore-zone-1"), fnv1a64(b"hexcore-zone-2"));
    assert!(!IpcError::InvalidCapacity.to_string().is_empty());
    assert!(!IpcError::UnsealedFd.to_string().is_empty());
}

#[cfg(target_os = "linux")]
mod linux_blobs {
    use hexcore_llm_ipc::{
        IpcError, MAX_SEALED_BLOB_BYTES, SEALED_BLOB_THRESHOLD_BYTES, SealedBlob, Zone1BlobCache,
        fnv1a64, verify_sealed_fd,
    };
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn sealed_memfd_roundtrip_empty_and_kernel_immutability() {
        let empty = SealedBlob::create(&[]).expect("empty sealed blob created");
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.read_all().expect("empty read"), Vec::<u8>::new());

        let payload: Vec<u8> = (0..(SEALED_BLOB_THRESHOLD_BYTES + 8192))
            .map(|i| (i % 251) as u8)
            .collect();
        let blob = SealedBlob::create(&payload).expect("sealed blob created");
        assert!(!blob.is_empty());
        assert_eq!(blob.len(), payload.len());
        assert_eq!(blob.fnv1a64(), fnv1a64(&payload));
        assert_eq!(
            verify_sealed_fd(blob.fd(), MAX_SEALED_BLOB_BYTES),
            Ok(payload.len() as u64)
        );

        let mut dup = std::fs::File::from(blob.fd().as_fd().try_clone_to_owned().expect("dup"));
        assert!(
            dup.write_all(b"tamper").is_err(),
            "kernel must block writes to sealed memfd"
        );

        let received = SealedBlob::from_received_fd(blob.into_fd(), payload.len() as u64)
            .expect("received sealed fd passes streaming verification");
        assert_eq!(received.fnv1a64(), fnv1a64(&payload));
        assert_eq!(received.read_all().expect("read sealed"), payload);
    }

    #[test]
    fn verify_sealed_fd_rejects_unsealed_and_every_single_missing_seal() {
        let cases = [
            SealFlags::empty(),
            SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
            SealFlags::WRITE | SealFlags::GROW | SealFlags::SEAL,
            SealFlags::WRITE | SealFlags::SHRINK | SealFlags::SEAL,
            SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW,
        ];
        for seals in cases {
            let fd = memfd_create(
                "seal-check",
                MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
            )
            .expect("memfd_create");
            let mut f = std::fs::File::from(fd.try_clone().expect("clone"));
            f.write_all(b"mutable").expect("write");
            drop(f);
            if !seals.is_empty() {
                fcntl_add_seals(&fd, seals).expect("apply partial seals");
            }
            assert_eq!(
                verify_sealed_fd(&fd, MAX_SEALED_BLOB_BYTES),
                Err(IpcError::UnsealedFd),
                "expected UnsealedFd for seals={seals:?}"
            );
        }
    }

    #[test]
    fn from_received_fd_rejects_length_mismatch() {
        let blob = SealedBlob::create(b"0123456789abcdef").expect("create sealed");
        assert!(matches!(
            SealedBlob::from_received_fd(blob.into_fd(), 999),
            Err(IpcError::SealedFdLengthMismatch {
                expected: 999,
                actual: 16,
            })
        ));
    }

    #[test]
    fn zone1_cache_reuses_evicts_fifo_and_isolates_distinct_content() {
        assert!(matches!(
            Zone1BlobCache::new(0),
            Err(IpcError::InvalidCapacity)
        ));
        let mut cache = Zone1BlobCache::new(2).expect("cache created");
        assert!(cache.is_empty());

        let z1 = vec![0x11; SEALED_BLOB_THRESHOLD_BYTES + 4096];
        let z2 = vec![0x22; SEALED_BLOB_THRESHOLD_BYTES + 4096];
        let z3 = vec![0x33; SEALED_BLOB_THRESHOLD_BYTES + 4096];

        let (ino1, hit1) = {
            let (b, hit) = cache.get_or_create(1, &z1).expect("insert z1");
            let meta = std::fs::File::from(b.fd().as_fd().try_clone_to_owned().expect("dup"))
                .metadata()
                .expect("meta");
            (meta.ino(), hit)
        };
        assert!(!hit1);
        assert!(!cache.is_empty());
        assert_eq!(cache.len(), 1);

        let (ino1_hit, hit1_again) = {
            let (b, hit) = cache.get_or_create(1, &z1).expect("reuse z1");
            let meta = std::fs::File::from(b.fd().as_fd().try_clone_to_owned().expect("dup"))
                .metadata()
                .expect("meta");
            (meta.ino(), hit)
        };
        assert!(hit1_again);
        assert_eq!(ino1_hit, ino1);

        let (ino2, hit2) = {
            let (b, hit) = cache.get_or_create(1, &z2).expect("insert z2 same bp");
            let meta = std::fs::File::from(b.fd().as_fd().try_clone_to_owned().expect("dup"))
                .metadata()
                .expect("meta");
            (meta.ino(), hit)
        };
        assert!(!hit2);
        assert_ne!(ino2, ino1);
        assert_eq!(cache.len(), 2);

        let (_, hit3) = cache.get_or_create(3, &z3).expect("insert z3 evicts z1");
        assert!(!hit3);
        assert_eq!(cache.len(), 2);

        let (_, hit1_after_evict) = cache.get_or_create(1, &z1).expect("re-insert z1");
        assert!(!hit1_after_evict);
        assert_eq!(cache.len(), 2);
    }
}
