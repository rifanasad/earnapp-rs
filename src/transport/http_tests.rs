use tokio::io::AsyncWriteExt;

use super::http::read_response;
use super::BoxStream;

async fn response(parts: &[&[u8]]) -> super::http::Response {
    let (client, mut server) = tokio::io::duplex(1024);
    let parts = parts.iter().map(|part| part.to_vec()).collect::<Vec<_>>();
    let writer = tokio::spawn(async move {
        for part in parts {
            server.write_all(&part).await.expect("write");
            server.flush().await.expect("flush");
            tokio::task::yield_now().await;
        }
        drop(server);
    });
    let mut stream: BoxStream = Box::new(client);
    let response = read_response(&mut stream).await.expect("response");
    writer.await.expect("writer");
    response
}

#[tokio::test]
async fn content_length_membaca_body_yang_sudah_tersisa() {
    let response = response(&[b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"]).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"hello");
}

#[tokio::test]
async fn chunked_membaca_frame_yang_terfragmentasi() {
    let response = response(&[
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"4\r\nWiki\r\n5;foo=bar\r\npedia\r\n0\r\nX-Test: yes\r\n\r\n",
    ])
    .await;
    assert_eq!(response.body, b"Wikipedia");
}

#[tokio::test]
async fn close_delimited_membaca_sampai_eof() {
    let response = response(&[b"HTTP/1.1 200 OK\r\n\r\nabc", b"def"]).await;
    assert_eq!(response.body, b"abcdef");
}

#[tokio::test]
async fn body_yang_dinyatakan_terlalu_besar_ditolak() {
    let (client, mut server) = tokio::io::duplex(1024);
    server
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2097153\r\n\r\n")
        .await
        .expect("write");
    drop(server);
    let mut stream: BoxStream = Box::new(client);
    assert!(read_response(&mut stream).await.is_err());
}
