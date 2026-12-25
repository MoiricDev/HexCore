use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hexcore_ports::composite::{ProposalExpansionPort, RerankPort};
use llm_acumen::ragged_client::AcumenRaggedClient;

#[test]
fn ragged_client_roundtrips_embed_rerank_and_expand_on_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");

    let handle = thread::spawn(move || {
        for expected_path in ["/v1/embeddings", "/v1/rerank", "/v1/expand"] {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.contains(&format!("POST {expected_path} HTTP/1.1")),
                "expected {expected_path}, got: {req}"
            );
            let body = match expected_path {
                "/v1/embeddings" => r#"{"embeddings":[[0.6,0.8]],"mrl_f16":[[15360,16384]]}"#,
                "/v1/rerank" => r#"{"scores":[0.91,0.12]}"#,
                "/v1/expand" => r#"{"text":"prefix_anchor cache","tokens":2}"#,
                _ => unreachable!(),
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
        }
    });

    let mut client =
        AcumenRaggedClient::new(&format!("http://{addr}"), None, 2000).expect("client");
    let emb = client.embed(&[String::from("fn foo()")], 2).expect("embed");
    assert_eq!(emb.len(), 1);
    assert_eq!(emb[0].mrl_l2_f16, vec![15360, 16384]);

    let scores = client
        .rerank(
            "find fn",
            "foo",
            &[String::from("fn foo()"), String::from("fn bar()")],
            "l1",
        )
        .expect("rerank");
    assert_eq!(scores.len(), 2);
    assert!((scores[0] - 0.91).abs() < 1e-5);

    let prop = client.expand_proposal("cache anchor", 2).expect("expand");
    assert_eq!(prop.as_anchor_text(), "prefix_anchor cache");
    assert_eq!(prop.token_count(), 2);

    handle.join().expect("server");
}
