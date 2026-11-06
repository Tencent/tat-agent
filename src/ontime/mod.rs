pub mod leak_check;
pub mod self_update;

use self::leak_check::LeakChecker;
use self::self_update::{check_update, remove_update_file, restart};
use crate::common::evbus;
use crate::network::http::invoke::InvokeAdapter;
use crate::network::ws::msg::{EVENT_CHECK_UPDATE, EVENT_FORCE_RESTART};

use std::ops::Range;
use std::sync::Arc;
use std::{thread, time::Duration};

use rand::{Rng, thread_rng};
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};

const LEAK_CHECK_INVL: Duration = Duration::from_secs(10);
const UPDATE_CHECK_INVL: Duration = Duration::from_hours(2);
const UPDATE_CHECK_FIRST_INVL_RANGE: Range<Duration> =
    Duration::from_hours(1)..Duration::from_hours(3);

pub async fn run() {
    let (update_notify, restart_notify) = <(Arc<Notify>, Arc<Notify>) as Default>::default();
    let (update_waiter, restart_waiter) = (update_notify.clone(), restart_notify.clone());

    evbus::subscribe(EVENT_CHECK_UPDATE, move |_| update_notify.notify_one()).await;
    evbus::subscribe(EVENT_FORCE_RESTART, move |_| restart_notify.notify_one()).await;
    thread::spawn(move || ontime_thread(update_waiter, restart_waiter));
    tokio::spawn(check_resource_leak_interval());
}

#[tokio::main(flavor = "current_thread")]
async fn ontime_thread(update: Arc<Notify>, restart: Arc<Notify>) {
    remove_update_file().await;
    sleep(Duration::from_secs(1)).await;
    tokio::spawn(force_restart(restart));
    check_update_interval(update).await;
}

async fn check_update_interval(notify: Arc<Notify>) {
    // at startup, then 1~3h (random) later, then 2h after each check
    let mut delay = thread_rng().gen_range(UPDATE_CHECK_FIRST_INVL_RANGE);
    loop {
        check_update().await;
        let _ = timeout(delay, notify.notified()).await; // notify: check early
        delay = UPDATE_CHECK_INVL;
    }
}

async fn check_resource_leak_interval() {
    let mut checker = LeakChecker::new();
    loop {
        checker.check_resource_leak().await;
        sleep(LEAK_CHECK_INVL).await;
    }
}

async fn force_restart(notify: Arc<Notify>) {
    notify.notified().await;
    if let Err(e) = restart().await {
        InvokeAdapter::log(&format!("force_restart failed: {e:#}")).await;
    }
    // should not comes here, because agent should has been killed when called `restart()`.
    std::process::exit(2);
}
