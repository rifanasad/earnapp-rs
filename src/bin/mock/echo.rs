use std::sync::Arc;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::state::Context;

pub async fn serve(listener: TcpListener, ctx: Arc<Context>) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        ctx.events
            .emit("accept_service", json!({"service": "echo"}));
        tokio::spawn(async move {
            if let Err(error) = echo_loop(stream).await {
                eprintln!("mock echo error: {error}");
            }
        });
    }
}

pub async fn serve_udp(socket: UdpSocket, ctx: Arc<Context>) -> std::io::Result<()> {
    let mut buffer = [0_u8; 65_536];
    let mut announced = false;
    loop {
        let (count, peer) = socket.recv_from(&mut buffer).await?;
        if !announced {
            announced = true;
            ctx.events
                .emit("accept_service", json!({"service": "echo_udp"}));
        }
        let _ = socket.send_to(&buffer[..count], peer).await;
    }
}

async fn echo_loop(mut stream: TcpStream) -> std::io::Result<()> {
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        stream.write_all(&buffer[..count]).await?;
        stream.flush().await?;
    }
}
