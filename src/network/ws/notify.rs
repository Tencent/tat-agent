use super::WsConnection;
use super::msg::{ConnectForward, Kick, MsgBase};
use crate::common::evbus;
use crate::network::{build_extra_headers, urls::get_notify_url};

use std::{cmp::min, time::Duration};

use anyhow::Result;
use log::{error, info, warn};
use rand::{Rng, thread_rng};
use serde::Deserialize;
use serde_json::value::RawValue;
use tokio::time::sleep;
use tokio_tungstenite::tungstenite::Message::*;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use super::msg::{EVENT_CHECK_UPDATE, EVENT_CONNECT_FORWARD, EVENT_FORCE_RESTART, EVENT_KICK};
pub const SOURCE_WS: &str = "ws";
const SOURCE_START: &str = "start";
const BASE_DELAY: u64 = 8;
const MIN_DELAY: u64 = 3;
const MAX_DELAY: u64 = 512;

pub async fn run() {
    let mut retry_count = 0;
    loop {
        retry_count = match NotifyAdapter::new().await {
            Ok(notify) => {
                notify.process().await;
                0
            }
            Err(e) => {
                error!("ws(notify): connect failed, {e:#}");
                retry_count + 1
            }
        };
        exponential_backoff_with_jitter(retry_count).await;
    }
}

pub(super) struct NotifyAdapter {
    ws: WsConnection,
}

impl NotifyAdapter {
    async fn new() -> Result<Self> {
        let mut req = get_notify_url(None).await.into_client_request()?;
        req.headers_mut().extend(build_extra_headers().await);
        let ws = WsConnection::connect(req).await?;

        Ok(Self::init(ws).await)
    }

    pub(super) async fn init(ws: WsConnection) -> Self {
        tokio::spawn(async {
            sleep(Duration::from_secs(2)).await; // avoid record not found
            evbus::emit(EVENT_KICK, Vec::from(SOURCE_START)).await;
        });

        Self { ws }
    }

    pub(super) async fn process(mut self) {
        info!("ws(notify): process begin");
        while let Some(msg) = self.ws.receive().await {
            if let Err(e) = &msg {
                error!("ws(notify): receive error, {e:#}");
                continue;
            }
            // NotifyHandler only handles Text frames
            if let Text(msg) = msg.unwrap() {
                on_text(&msg).await;
            }
        }
        info!("ws(notify): process end");
    }
}

async fn on_text(msg: &str) {
    let Ok(mb) = serde_json::from_str::<MsgBase<&RawValue>>(msg) else {
        return warn!("ws(notify): receive invalid Text message: {msg}");
    };
    let msg_type = mb.r#type.as_str();
    let event_msg = match msg_type {
        EVENT_KICK if let Ok(kick) = Kick::deserialize(mb.data) => {
            let task_id = kick.invocation_task_id;
            info!("ws(notify): receive `{msg_type}`, task_id: `{task_id}`");
            Vec::from(format!("{SOURCE_WS} ({task_id})"))
        }
        EVENT_CONNECT_FORWARD if let Ok(cf) = ConnectForward::deserialize(mb.data) => {
            let session_id = cf.session_id;
            info!("ws(notify): receive `{msg_type}`, session_id: `{session_id}`");
            Vec::from(msg)
        }
        EVENT_CHECK_UPDATE | EVENT_FORCE_RESTART => {
            info!("ws(notify): receive `{msg_type}`");
            Vec::from(SOURCE_WS)
        }
        _ => return warn!("ws(notify): unsupport message type `{msg_type}`"),
    };
    evbus::emit(msg_type, event_msg).await;
}

async fn exponential_backoff_with_jitter(retry_count: u32) {
    let exponent = min(retry_count, MAX_DELAY.ilog2()); // avoid overflow
    let exponential_max = BASE_DELAY * 2u64.pow(exponent);
    let max_delay = min(exponential_max, MAX_DELAY);
    let jitter = thread_rng().gen_range(MIN_DELAY..max_delay);
    info!("ws(notify): Retrying in {} seconds...", jitter);
    sleep(Duration::from_secs(jitter)).await;
}
