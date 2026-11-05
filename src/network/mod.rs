pub mod http;
pub mod urls;
pub mod ws;

use crate::common::config::{RegisterInfo, clear_register_info};
use crate::common::config::{get_register_info, save_register_info};
use crate::common::sysinfo::{cpu_arch, hostname, kernel_name, kernel_version};
use crate::common::sysinfo::{local_ip, machine_id, os_version, uptime_secs};
use crate::common::{Opts, gen_rand_str_with, get_now_secs};
use crate::network::http::invoke::{Invoke, InvokeAdapter};
use crate::network::http::msg::Tag;

use std::{env, process};

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use log::{error, info};
use reqwest::header::{HeaderMap, HeaderValue};
use rsa::{RsaPrivateKey, pkcs1::DecodeRsaPrivateKey, pkcs1v15::Pkcs1v15Sign};
use sha1::{Digest, Sha1};
use tokio::sync::OnceCell;

const VPCID_HEADER: &str = "Tat-Vpcid";
const VIP_HEADER: &str = "Tat-Vip";
const PID_HEADER: &str = "Tat-Pid";
const WS_VERSION_HEADER: &str = "Tat-Version";
const WS_KERNEL_NAME_HEADER: &str = "Tat-KernelName";
const WS_KERNEL_VERSION_HEADER: &str = "Tat-KernelVersion";
const WS_OS_VERSION_HEADER: &str = "Tat-OSVersion";
const WS_CPU_ARCH_HEADER: &str = "Tat-CPUArch";
const WS_UPTIME_HEADER: &str = "Tat-UptimeSecs";
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub async fn run() {
    if Opts::get_opts().server_mode {
        return ws::work_as_server().await;
    }
    ws::forward::register_connect_forward().await;
    ws::notify::run().await;
}

fn mock_enabled() -> bool {
    env::var("MOCK_ENABLE").is_ok()
}

fn mock_vpcid() -> String {
    env::var("MOCK_VPCID").unwrap_or("123456".to_string())
}

fn mock_vip() -> String {
    env::var("MOCK_VIP").unwrap_or("192.168.0.1".to_string())
}

async fn build_extra_headers() -> HeaderMap {
    fn value(s: &str) -> HeaderValue {
        HeaderValue::from_str(s).expect("build head failed")
    }

    static FIXED: OnceCell<(HeaderMap, Option<(&RegisterInfo, RsaPrivateKey)>)> =
        OnceCell::const_new();

    let (fixed_headers, signer) = FIXED
        .get_or_init(|| async {
            let mut headers = HeaderMap::new();
            headers.insert(WS_VERSION_HEADER, HeaderValue::from_static(AGENT_VERSION));
            headers.insert(PID_HEADER, HeaderValue::from(process::id()));
            headers.insert(WS_KERNEL_NAME_HEADER, value(&kernel_name()));
            headers.insert(WS_KERNEL_VERSION_HEADER, value(&kernel_version()));
            headers.insert(WS_OS_VERSION_HEADER, value(&os_version()));
            headers.insert(WS_CPU_ARCH_HEADER, value(&cpu_arch()));
            if mock_enabled() {
                headers.insert(VPCID_HEADER, value(&mock_vpcid()));
                headers.insert(VIP_HEADER, value(&mock_vip()));
            }
            let Some(record) = get_register_info().await else {
                if let Ok(mid) = machine_id() {
                    headers.insert("MachineId", value(mid));
                }
                return (headers, None);
            };
            let Ok(private_key) = RsaPrivateKey::from_pkcs1_pem(&record.private_key) else {
                return (headers, None);
            };
            headers.insert("MachineId", value(&record.machine_id));
            headers.insert("InstanceId", value(&record.instance_id));
            (headers, Some((record, private_key)))
        })
        .await;

    let mut headers = fixed_headers.clone();
    headers.insert(WS_UPTIME_HEADER, HeaderValue::from(uptime_secs()));

    let Some((record, private_key)) = signer else {
        return headers;
    };

    let rand_key = gen_rand_str_with(32);
    headers.insert("RandomKey", value(&rand_key));

    let timestamp = get_now_secs().to_string();
    headers.insert("Timestamp", value(&timestamp));

    //signature
    let data = format!(
        "{}{}{}{}",
        record.machine_id, record.instance_id, rand_key, timestamp
    );
    let digest = Sha1::digest(data.as_bytes());
    let sigvec = private_key.sign(Pkcs1v15Sign::new::<Sha1>(), &digest);
    let signature = STANDARD.encode(sigvec.expect("rsa sign failed"));
    headers.insert("Signature", value(&signature));

    headers
}

#[tokio::main(flavor = "current_thread")]
pub async fn register(
    region: &str,
    register_id: &str,
    register_value: &str,
    tags: Vec<Tag>,
) -> Result<()> {
    let record =
        InvokeAdapter::register_instance(region, register_id, register_value, tags).await?;
    save_register_info(record)
        .await
        .context("save_register_info failed")
}

#[tokio::main(flavor = "current_thread")]
pub async fn unregister() -> Result<()> {
    InvokeAdapter::unregister_instance().await?;
    clear_register_info()
        .await
        .context("clear_register_info failed")
}

pub async fn check_register_info() {
    let Some(ri) = get_register_info().await else {
        return;
    };
    info!("find register info, try validate");
    let local_ip = local_ip(&ri.region).await.expect("get local_ip failed");
    let hostname = hostname().expect("get hostname failed");
    match InvokeAdapter::validate_instance(&hostname, &local_ip).await {
        Ok(_) => info!("validate_instance success, work as register instance"),
        Err(e) => error!("validate_instance failed: {e:#}, work as normal instance"),
    }
}
