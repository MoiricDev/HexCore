//! Frozen-Proof verifier oracle for `hexcore-llm-ipc` `AF_UNIX` `SOCK_SEQPACKET`,
//! `SO_PEERCRED` (`nix` `PeerCredentials`), `SCM_RIGHTS`, and socket-path validation.

use hexcore_llm_ipc::{IpcError, validate_socket_path};
use std::path::Path;

#[test]
fn validate_socket_path_rejects_aliases_symlinks_nul_and_overflow() {
    let long_path = format!("/run/user/1000/{}.sock", "a".repeat(100));
    let rejected = [
        "",
        "hexcore.sock",
        "./hexcore.sock",
        "../hexcore.sock",
        "/tmp/hexcore.sock",
        "/tmp/sub/hexcore.sock",
        "/dev/shm/hexcore.sock",
        "/run/shm/hexcore.sock",
        "/var/run/shm/hx.sock",
        "/proc/self/root/tmp/hx.sock",
        "/run/user/1000/../tmp/hexcore.sock",
        "/run/user/1000/",
        "/run/user/1000/.",
        "/run/user/1000/a\0b.sock",
        "/",
        long_path.as_str(),
    ];
    for p in rejected {
        assert!(
            matches!(
                validate_socket_path(Path::new(p)),
                Err(IpcError::InvalidSocketPath(_))
            ),
            "expected InvalidSocketPath for `{p:?}`"
        );
    }
    assert_eq!(
        validate_socket_path(Path::new("/run/user/1000/hexcore-ipc.sock")),
        Ok(())
    );
    assert_eq!(
        validate_socket_path(Path::new("/data/tmp/hexcore-ipc.sock")),
        Ok(())
    );

    #[cfg(target_os = "linux")]
    {
        let base = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("h3b-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create test dir");
        let link_dir = base.join("to-tmp");
        std::os::unix::fs::symlink("/tmp", &link_dir).expect("create symlink dir");
        let res_nested = validate_socket_path(&link_dir.join("sub/hx.sock"));
        let link_sock = base.join("sock-link");
        std::os::unix::fs::symlink("/tmp/hx.sock", &link_sock).expect("create symlink sock");
        let res_leaf = validate_socket_path(&link_sock);
        let _ = std::fs::remove_dir_all(&base);
        assert!(matches!(res_nested, Err(IpcError::InvalidSocketPath(_))));
        assert!(matches!(res_leaf, Err(IpcError::InvalidSocketPath(_))));
    }
}

#[cfg(target_os = "linux")]
mod linux_transport {
    use hexcore_llm_ipc::{
        FLAG_HAS_SEALED_FD, FrameHeader, FrameKind, IpcError, MAX_INLINE_PAYLOAD_BYTES,
        ReceivedPayload, SEALED_BLOB_THRESHOLD_BYTES, SealedBlob, SeqpacketChannel, encode_header,
    };
    use rustix::fs::{MemfdFlags, memfd_create};
    use rustix::net::{
        AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
        SocketType, sendmsg, socket_with, socketpair,
    };
    use std::io::{IoSlice, Write};
    use std::mem::MaybeUninit;
    use std::os::fd::AsFd;

    #[test]
    fn seqpacket_inline_roundtrip_and_exact_256k_ceiling() {
        let (tx, rx) = SeqpacketChannel::pair().expect("pair succeeds");
        tx.send_inline(FrameKind::Control, 1, &[])
            .expect("empty control sends");
        tx.send_inline(FrameKind::ReasoningDelta, 42, b"think-delta")
            .expect("delta sends");
        let max_buf = vec![0x3c; MAX_INLINE_PAYLOAD_BYTES];
        tx.send_inline(FrameKind::Request, 99, &max_buf)
            .expect("exact 256 KiB inline frame sends");

        let f0 = rx.recv_frame().expect("f0");
        assert_eq!(f0.header.kind, FrameKind::Control);
        assert!(matches!(f0.payload, ReceivedPayload::Inline(ref b) if b.is_empty()));

        let f1 = rx.recv_frame().expect("f1");
        assert_eq!(f1.header.epoch_id, 42);
        assert!(matches!(f1.payload, ReceivedPayload::Inline(ref b) if b == b"think-delta"));

        let f2 = rx.recv_frame().expect("f2 256 KiB");
        assert_eq!(f2.header.epoch_id, 99);
        assert!(matches!(f2.payload, ReceivedPayload::Inline(ref b) if b == &max_buf));

        let (raw_a, raw_b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("raw socketpair");
        let (wtx, wrx) = (
            SeqpacketChannel::from_owned_fd(raw_a),
            SeqpacketChannel::from_owned_fd(raw_b),
        );
        wtx.send_inline(FrameKind::Request, 12, &max_buf)
            .expect("wrapped raw 256 KiB sends");
        let wf = wrx.recv_frame().expect("wrapped raw 256 KiB receives");
        assert!(matches!(wf.payload, ReceivedPayload::Inline(ref b) if b == &max_buf));

        let too_big = vec![0u8; MAX_INLINE_PAYLOAD_BYTES + 1];
        assert_eq!(
            tx.send_inline(FrameKind::Request, 1, &too_big),
            Err(IpcError::PayloadTooLarge {
                len: MAX_INLINE_PAYLOAD_BYTES + 1,
                max: MAX_INLINE_PAYLOAD_BYTES,
            })
        );
    }

    #[test]
    fn peercred_enforces_uid_token_and_fails_closed_on_unconnected_fd() {
        let (a, b) = SeqpacketChannel::pair().expect("pair succeeds");
        let my_uid = rustix::process::getuid().as_raw();
        let cred = a.peer_identity().expect("SO_PEERCRED succeeds");
        assert_eq!(cred.uid, my_uid);
        assert!(cred.pid.is_some());

        assert_eq!(
            b.authorize_peer(my_uid, b"wt-cap-secret", b"wt-cap-secret")
                .expect("valid auth")
                .uid,
            my_uid
        );
        let wrong_uid = my_uid.wrapping_add(1);
        assert_eq!(
            b.authorize_peer(wrong_uid, b"wt-cap-secret", b"wt-cap-secret"),
            Err(IpcError::PeerUidMismatch {
                expected: wrong_uid,
                actual: my_uid,
            })
        );
        assert_eq!(
            b.authorize_peer(my_uid, b"wt-cap-secret", b"wt-cap-other!"),
            Err(IpcError::PeerTokenMismatch)
        );
        assert_eq!(
            b.authorize_peer(my_uid, b"wt-cap-secret", b"short"),
            Err(IpcError::PeerTokenMismatch)
        );
        assert_eq!(
            b.authorize_peer(my_uid, b"", b""),
            Err(IpcError::PeerTokenMismatch)
        );

        let unconnected = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("unconnected socket");
        let ch = SeqpacketChannel::from_owned_fd(unconnected);
        assert_eq!(ch.peer_identity(), Err(IpcError::PeerClosed));
        assert_eq!(
            ch.authorize_peer(my_uid, b"tok", b"tok"),
            Err(IpcError::PeerClosed)
        );
    }

    #[test]
    fn sealed_scm_rights_roundtrip_and_send_auto_threshold() {
        let payload: Vec<u8> = (0..(SEALED_BLOB_THRESHOLD_BYTES + 4096))
            .map(|i| (i % 251) as u8)
            .collect();
        let blob = SealedBlob::create(&payload).expect("sealed blob");
        let (tx, rx) = SeqpacketChannel::pair().expect("pair");
        tx.send_sealed(FrameKind::Request, 7, &blob)
            .expect("send sealed");
        let rec = rx.recv_frame().expect("recv sealed");
        assert_eq!(rec.header.flags, FLAG_HAS_SEALED_FD);
        match rec.payload {
            ReceivedPayload::Sealed { fd, len } => {
                let got = SealedBlob::from_received_fd(fd, len as u64).expect("valid seal");
                assert_eq!(got.read_all().expect("read sealed"), payload);
            }
            ReceivedPayload::Inline(_) => panic!("expected sealed FD"),
        }

        assert!(
            tx.send_auto(FrameKind::Request, 8, &payload)
                .expect("send_auto large")
        );
        assert!(matches!(
            rx.recv_frame().expect("recv large").payload,
            ReceivedPayload::Sealed { .. }
        ));

        let exact = vec![0x77; SEALED_BLOB_THRESHOLD_BYTES];
        assert!(
            !tx.send_auto(FrameKind::VisibleTextDelta, 8, &exact)
                .expect("send_auto exact threshold")
        );
        assert!(matches!(
            rx.recv_frame().expect("recv exact").payload,
            ReceivedPayload::Inline(ref b) if b == &exact
        ));
    }

    #[test]
    fn recv_rejects_unsealed_fd_and_flag_fd_mismatches() {
        let (tx, rx) = SeqpacketChannel::pair().expect("pair");

        let unsealed =
            memfd_create("unsealed", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING).expect("fd");
        let mut f = std::fs::File::from(unsealed.try_clone().expect("clone"));
        f.write_all(b"mutable-bytes").expect("write");
        drop(f);
        let hdr = encode_header(&FrameHeader {
            kind: FrameKind::Request,
            flags: FLAG_HAS_SEALED_FD,
            payload_len: 13,
            epoch_id: 1,
        })
        .expect("hdr");
        let fds = [unsealed.as_fd()];
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut cmsg = SendAncillaryBuffer::new(&mut space);
        assert!(cmsg.push(SendAncillaryMessage::ScmRights(&fds)));
        sendmsg(
            tx.as_fd(),
            &[IoSlice::new(&hdr)],
            &mut cmsg,
            SendFlags::empty(),
        )
        .expect("send unsealed");
        assert!(matches!(rx.recv_frame(), Err(IpcError::UnsealedFd)));

        let hdr_missing = encode_header(&FrameHeader {
            kind: FrameKind::Request,
            flags: FLAG_HAS_SEALED_FD,
            payload_len: 16,
            epoch_id: 1,
        })
        .expect("hdr");
        let mut empty = [];
        let mut empty_cmsg = SendAncillaryBuffer::new(&mut empty);
        sendmsg(
            tx.as_fd(),
            &[IoSlice::new(&hdr_missing)],
            &mut empty_cmsg,
            SendFlags::empty(),
        )
        .expect("send missing fd");
        assert!(matches!(rx.recv_frame(), Err(IpcError::SealedFdMissing)));

        let blob = SealedBlob::create(b"0123456789abcdef").expect("blob");
        let hdr_extra = encode_header(&FrameHeader {
            kind: FrameKind::Request,
            flags: 0,
            payload_len: 0,
            epoch_id: 1,
        })
        .expect("hdr");
        let bfds = [blob.fd().as_fd()];
        let mut s2 = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut c2 = SendAncillaryBuffer::new(&mut s2);
        assert!(c2.push(SendAncillaryMessage::ScmRights(&bfds)));
        sendmsg(
            tx.as_fd(),
            &[IoSlice::new(&hdr_extra)],
            &mut c2,
            SendFlags::empty(),
        )
        .expect("send extra fd");
        assert!(matches!(rx.recv_frame(), Err(IpcError::UnexpectedSealedFd)));

        let hdr_len = encode_header(&FrameHeader {
            kind: FrameKind::Request,
            flags: FLAG_HAS_SEALED_FD,
            payload_len: 999,
            epoch_id: 1,
        })
        .expect("hdr");
        let mut s3 = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut c3 = SendAncillaryBuffer::new(&mut s3);
        assert!(c3.push(SendAncillaryMessage::ScmRights(&bfds)));
        sendmsg(
            tx.as_fd(),
            &[IoSlice::new(&hdr_len)],
            &mut c3,
            SendFlags::empty(),
        )
        .expect("send len mismatch");
        assert!(matches!(
            rx.recv_frame(),
            Err(IpcError::SealedFdLengthMismatch {
                expected: 999,
                actual: 16,
            })
        ));
    }

    #[test]
    fn clean_peer_close_returns_peer_closed_and_nonblock_returns_would_block() {
        let (tx, rx) = SeqpacketChannel::pair().expect("pair");
        drop(tx);
        assert_eq!(rx.recv_frame().unwrap_err(), IpcError::PeerClosed);

        let (nb_a, nb_b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .expect("nonblock pair");
        let _keep = SeqpacketChannel::from_owned_fd(nb_a);
        let nb_rx = SeqpacketChannel::from_owned_fd(nb_b);
        assert_eq!(nb_rx.recv_frame().unwrap_err(), IpcError::WouldBlock);
    }
}
