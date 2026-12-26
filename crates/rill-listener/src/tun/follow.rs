//! Default route notifications are hints. Always read a fresh snapshot and
//! keep a periodic check for missed events, sleep and listener failures.
use super::{route, OutboundBinding, TunDevice};
use ipnet::IpNet;
use rill_tunnel::Tunnel;
use route_manager::{AsyncRouteManager, RouteChange};
use std::sync::Weak;
use std::time::{Duration, SystemTime};
use tracing::{info, warn};

const POLL: Duration = Duration::from_secs(15);
const RETRY: Duration = Duration::from_secs(2);

async fn next_change(listener: &mut route_manager::AsyncRouteListener) -> std::io::Result<()> {
    loop {
        let (RouteChange::Add(r) | RouteChange::Change(r) | RouteChange::Delete(r)) =
            listener.listen().await?;
        if r.prefix() == 0 && r.destination().is_unspecified() {
            // Let the delete/add pair settle before selecting a new route.
            tokio::time::sleep(Duration::from_millis(100)).await;
            return Ok(());
        }
    }
}

pub(super) async fn follow_default_interface(
    tunnel: Tunnel,
    device: Weak<TunDevice>,
    tun_index: u32,
    exclude: Vec<IpNet>,
) {
    let mut listener = AsyncRouteManager::listener().ok();
    let mut last = None;
    let mut last_scan = SystemTime::now();
    let mut offline = false;
    let mut refresh_start = None;
    let mut dirty = !exclude.is_empty();
    let mut delay = Duration::ZERO;
    loop {
        if let Some(events) = &mut listener {
            if let Ok(Err(e)) = tokio::time::timeout(delay, next_change(events)).await {
                warn!("tun: route notifications unavailable ({e}), polling");
                listener = None;
            }
        } else {
            tokio::time::sleep(delay).await;
        }
        let scan_start = std::time::Instant::now();
        delay = RETRY;
        let Ok(Ok(snapshot)) =
            tokio::task::spawn_blocking(move || route::defaults(tun_index)).await
        else {
            continue;
        };
        let Some(detected) = snapshot else {
            offline = true;
            continue;
        };
        let Some(dev) = device.upgrade() else { return };
        let current = dev
            .iface_guard
            .lock()
            .as_ref()
            .map(|b| b.interface().to_owned());
        let moved = current.as_deref() != Some(&detected.name);
        // Wall time also advances across suspend on systems where Instant stops.
        let resumed = last_scan.elapsed().is_ok_and(|d| d > POLL * 2);
        last_scan = SystemTime::now();
        let changed = last.as_ref().is_some_and(|old| old != &detected);
        if moved || changed || offline || resumed {
            if moved
                || last
                    .as_ref()
                    .is_some_and(|old: &route::Defaults| old.index() != detected.index())
            {
                let binding = match OutboundBinding::install(Some(&detected.name)) {
                    Ok(binding) => binding,
                    Err(e) => {
                        warn!("tun: failed to bind new default interface: {e}");
                        continue;
                    }
                };
                binding.commit();
                drop(dev.iface_guard.lock().replace(binding));
                if moved {
                    *dev.rp_guard.lock() = route::RpFilterGuard::loosen(&detected.name);
                }
            }
            refresh_start = Some(scan_start);
            rill_common::diagnostics::Event::NetworkChange.count();
            tunnel.refresh_network_sessions();
            info!(
                "tun: default route moved from '{}' to '{}' — refreshed outbound sessions",
                current.as_deref().unwrap_or("none"),
                detected.name
            );
            dirty = !exclude.is_empty();
        }
        last = Some(detected);
        offline = false;
        if dirty {
            let nets = exclude.clone();
            let result = tokio::task::spawn_blocking(move || {
                let routes = route::exclusion_routes(&nets, tun_index)?;
                let mut guard = dev.exclude_guard.lock();
                guard.as_mut().map_or(Ok(false), |g| g.reconcile(&routes))
            })
            .await;
            match result {
                Ok(Ok(true)) => dirty = false,
                Ok(Ok(false)) => continue,
                Ok(Err(e)) => {
                    warn!("tun: could not refresh route exclusions: {e}");
                    continue;
                }
                Err(e) => {
                    warn!("tun: route task failed: {e}");
                    continue;
                }
            }
        }
        if let Some(start) = refresh_start.take() {
            rill_common::diagnostics::NETWORK_REFRESH.record(start.elapsed());
        }
        if listener.is_some() {
            delay = POLL;
        }
    }
}
