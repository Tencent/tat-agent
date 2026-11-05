use super::{WsConnection, WsSender, msg::*};
use crate::common::evbus;
use crate::network::{build_extra_headers, urls::get_forward_url};
use crate::tssh::{WS_BIN_MSG, WS_TXT_MSG};

use anyhow::Result;
use bson::RawDocument;
use log::{error, info, warn};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Message::*, Utf8Bytes};

// Must stay sorted for binary_search.
const SUPPORT_TEXT_MSG_TYPE: [&str; 6] = [
    PtyInput::MSG_TYPE,
    PtyMaxRate::MSG_TYPE,
    PtyPing::MSG_TYPE,
    PtyResize::MSG_TYPE,
    PtyStart::MSG_TYPE,
    PtyStop::MSG_TYPE,
];

// Must stay sorted for binary_search.
const SUPPORT_BINARY_MSG_TYPE: [&str; 12] = [
    CreateFileReq::MSG_TYPE,
    DeleteFileReq::MSG_TYPE,
    ExecCmdReq::MSG_TYPE,
    ExecCmdStreamReq::MSG_TYPE,
    FileExistReq::MSG_TYPE,
    FileInfoReq::MSG_TYPE,
    ListPathReq::MSG_TYPE,
    ProxyClose::MSG_TYPE,
    ProxyData::MSG_TYPE,
    ProxyNew::MSG_TYPE,
    ReadFileReq::MSG_TYPE,
    WriteFileReq::MSG_TYPE,
];

pub async fn register_connect_forward() {
    static FORWARD_SENDER: Mutex<Option<WsSender>> = Mutex::const_new(None);

    let handler = |data: Vec<u8>| async move {
        // Safety: data was originally a String, so conversion back is safe.
        let data = unsafe { Utf8Bytes::from_bytes_unchecked(data.into()) };
        let msg = Ok(Text(data));

        let mut guard = FORWARD_SENDER.lock().await;
        if let Some(tx) = &*guard {
            info!("ws(forward): reuse connection");
            return tx.send(msg);
        }

        let forward = match ForwardAdapter::new().await {
            Ok(forward) => forward,
            Err(e) => return error!("ws(forward): connect failed, {e:#}"),
        };
        guard.replace(forward.ws.sender.clone());
        drop(guard);

        forward.ws.send(msg);
        tokio::spawn(async move {
            forward.process().await;
            FORWARD_SENDER.lock().await.take();
        });
    };
    evbus::subscribe_future(EVENT_CONNECT_FORWARD, handler).await
}

pub(super) struct ForwardAdapter {
    ws: WsConnection,
}

impl ForwardAdapter {
    async fn new() -> Result<Self> {
        let mut req = get_forward_url(None).await.into_client_request()?;
        req.headers_mut().extend(build_extra_headers().await);
        let ws = WsConnection::connect(req).await?;
        Ok(Self::init(ws).await)
    }

    pub(super) async fn init(ws: WsConnection) -> Self {
        // pty message to server
        let text_handler = {
            let tx = ws.sender.clone();
            move |data: Vec<u8>| {
                // Safety: data was originally a String, so conversion back is safe.
                let data = unsafe { Utf8Bytes::from_bytes_unchecked(data.into()) };
                tx.send(Ok(Text(data)))
            }
        };
        let binary_handler = {
            let tx = ws.sender.clone();
            move |data: Vec<u8>| tx.send(Ok(Binary(data.into())))
        };
        evbus::subscribe(WS_TXT_MSG, text_handler).await;
        evbus::subscribe(WS_BIN_MSG, binary_handler).await;

        Self { ws }
    }

    pub(super) async fn process(mut self) {
        info!("ws(forward): process begin");
        while let Some(msg) = self.ws.receive().await {
            if let Err(e) = &msg {
                error!("ws(forward): receive error, {e:#}");
                continue;
            }
            match msg.unwrap() {
                Text(msg) => on_text(&msg).await,
                Binary(msg) => on_binary(msg.into()).await,
                _ => (),
            }
        }
        info!("ws(forward): process end");
    }
}

async fn on_text(msg: &str) {
    let Ok(mb) = serde_json::from_str::<MsgTypeParser>(msg) else {
        return warn!("ws(forward): receive invalid Text message: {msg}");
    };
    let msg_type = mb.r#type;
    if SUPPORT_TEXT_MSG_TYPE.binary_search(&msg_type).is_err() {
        return warn!("ws(forward): unsupport Text message type `{msg_type}`");
    }
    evbus::emit(msg_type, Vec::from(msg)).await;
}

async fn on_binary(msg: Vec<u8>) {
    let Ok(bson) = RawDocument::from_bytes(&msg) else {
        return warn!("ws(forward): receive invalid Binary message");
    };
    let Ok(msg_type) = bson.get_str("Type") else {
        return warn!("ws(forward): message type not found");
    };
    let Ok(i) = SUPPORT_BINARY_MSG_TYPE.binary_search(&msg_type) else {
        return warn!("ws(forward): unsupport Binary message type `{msg_type}`");
    };
    evbus::emit(SUPPORT_BINARY_MSG_TYPE[i], msg).await;
}

#[test]
fn support_msg_type_sorted() {
    assert!(SUPPORT_TEXT_MSG_TYPE.is_sorted());
    assert!(SUPPORT_BINARY_MSG_TYPE.is_sorted());
}
