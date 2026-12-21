use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;

use super::proxy::negotiate;
use super::{BoxStream, Route, Target, TransportError};

pub async fn connect(
    route: &Route,
    target: &Target,
    limit: Duration,
) -> Result<BoxStream, TransportError> {
    timeout(limit, connect_inner(route, target))
        .await
        .map_err(|_| TransportError::Timeout("tcp/proxy"))?
}

async fn connect_inner(route: &Route, target: &Target) -> Result<BoxStream, TransportError> {
    match route {
        Route::Direct => {
            let stream = TcpStream::connect(target.socket_address()).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream))
        }
        Route::Proxy(exit) => {
            let stream = TcpStream::connect(exit.endpoint()).await?;
            stream.set_nodelay(true)?;
            negotiate(stream, exit, target).await
        }
    }
}
