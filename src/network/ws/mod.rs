pub mod forward;
pub mod msg;
pub mod notify;

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use futures::{Stream, StreamExt, stream_select};
use log::{error, info, warn};
use rand::{Rng, thread_rng};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::time::{interval, timeout};
use tokio_stream::wrappers::{IntervalStream, UnboundedReceiverStream};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::tungstenite::Error;
use tokio_tungstenite::tungstenite::Message::{self, *};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
use tokio_tungstenite::{WebSocketStream, accept_async};

const WS_PASSIVE_CLOSE: &str = "cli_passive_close";
const WS_ACTIVE_CLOSE: &str = "cli_active_close";
const PING_INTERVAL: Duration = Duration::from_secs(2 * 60);
const PING_FAILURE_THRESHOLD: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

type WsRes = Result<Message, Error>;

struct WsConnection {
    sender: WsSender,
    receiver: Pin<Box<dyn Stream<Item = WsRes> + Send>>,
    control_frame_handler: Arc<ControlFrameHandler>,
}

impl WsConnection {
    async fn connect(req: impl IntoClientRequest + Unpin) -> Result<Self> {
        info!("ws: start connection...");
        let (stream, _) = timeout(CONNECT_TIMEOUT, connect_async(req))
            .await
            .inspect_err(|_| error!("ws: connection timed out"))?
            .inspect_err(|e| error!("ws: connect failed, {e:#}"))?;
        info!("ws: connection established");
        Ok(Self::new(stream))
    }

    // only use for debug
    async fn accept(tcp: TcpStream) -> Result<Self> {
        let ws_stream = accept_async(tcp)
            .await
            .inspect_err(|e| error!("ws(server): connect failed, {e:#}"))?;
        info!("ws(server): connection established");
        Ok(Self::new(ws_stream))
    }

    fn new<S>(ws_stream: WebSocketStream<S>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        let (sink, stream) = ws_stream.split();
        let (tx, rx) = unbounded_channel::<WsRes>();

        let control_frame_handler = ControlFrameHandler::new(PING_INTERVAL, PING_FAILURE_THRESHOLD);

        let select = stream_select!(
            UnboundedReceiverStream::new(rx),
            control_frame_handler.clone().ping_stream(),
        );

        let send_task = tokio::spawn(async move {
            select
                .forward(sink)
                .await
                .inspect_err(|e| warn!("ws: connection ended with error, {e:#}"))
        });

        Self {
            sender: WsSender(tx),
            receiver: stream.take_until(send_task).boxed(),
            control_frame_handler,
        }
    }

    fn send(&self, msg: WsRes) {
        self.sender.send(msg)
    }

    async fn receive(&mut self) -> Option<WsRes> {
        loop {
            let ret = self.receiver.next().await;

            // only non-control frames are returned
            let msg = match ret {
                Some(Ok(msg)) if is_control_frame(&msg) => msg,
                _ => return ret,
            };

            // control frames are handled internally.
            if let Some(resp) = self.control_frame_handler.handle(msg) {
                self.send(Ok(resp));
            }
        }
    }
}

#[derive(Clone)]
struct WsSender(UnboundedSender<WsRes>);

impl WsSender {
    fn send(&self, msg: WsRes) {
        if let Err(e) = self.0.send(msg) {
            error!("ws: send msg error, {:#}", e)
        }
    }
}

struct ControlFrameHandler {
    ping_interval: Duration,
    ping_failure_threshold: usize,
    ping_failure_count: AtomicUsize,
    close_sent: AtomicBool,
}

impl ControlFrameHandler {
    fn new(ping_interval: Duration, ping_failure_threshold: usize) -> Arc<Self> {
        Arc::new(Self {
            ping_interval,
            ping_failure_threshold,
            ping_failure_count: Default::default(),
            close_sent: Default::default(),
        })
    }

    fn ping_stream(self: Arc<Self>) -> impl Stream<Item = WsRes> + 'static {
        let interval = {
            let delay = thread_rng().gen_range(Duration::default()..self.ping_interval);
            let mut i = interval(self.ping_interval);
            i.reset_after(delay);
            i
        };

        IntervalStream::new(interval).map(move |_| {
            if self.close_sent.load(Ordering::Relaxed) {
                return Err(Error::ConnectionClosed);
            }

            let cnt = self.ping_failure_count.fetch_add(1, Ordering::Relaxed);
            if cnt < self.ping_failure_threshold {
                return Ok(Ping(Bytes::new()));
            }

            error!("ws: ping_check error, max ping count reached since last pong");
            self.close_sent.store(true, Ordering::Relaxed);
            Ok(Close(Some(CloseFrame {
                reason: WS_ACTIVE_CLOSE.into(),
                code: CloseCode::Away,
            })))
        })
    }

    fn handle(&self, msg: Message) -> Option<Message> {
        // handle
        match &msg {
            Pong(_) => self.ping_failure_count.store(0, Ordering::Relaxed),
            Close(_) => self.close_sent.store(true, Ordering::Relaxed),
            _ => (),
        }

        // response
        match msg {
            Ping(v) => Some(Pong(v)),
            Close(frame) => {
                if let Some(f) = frame {
                    info!("ws: receive close frame, {}", f.reason)
                }
                Some(Close(Some(CloseFrame {
                    reason: WS_PASSIVE_CLOSE.into(),
                    code: CloseCode::Normal,
                })))
            }
            _ => None,
        }
    }
}

fn is_control_frame(msg: &Message) -> bool {
    matches!(msg, Ping(_) | Pong(_) | Close(_))
}

// only use for debug
pub async fn work_as_server() {
    info!("ws: work as server...");
    let listener = TcpListener::bind("0.0.0.0:3333")
        .await
        .expect("ws server: TcpListener::bind failed");

    while let Ok((tcp_stream, _)) = listener.accept().await {
        let ws = match WsConnection::accept(tcp_stream).await {
            Ok(ws) => ws,
            Err(e) => return error!("ws server: connect failed, {e:#}"),
        };
        let handler = forward::ForwardAdapter::init(ws).await;
        handler.process().await;
    }
}
