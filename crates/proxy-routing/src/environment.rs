//! Discard reachability and forwarding evidence after suspension or a local
//! interface change. Keep this entirely off the stream and packet paths.
use std::time::{Duration, Instant, SystemTime};

const GAP: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(crate) struct Environment {
    previous: Option<(Instant, SystemTime)>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    interfaces: desktop::Interfaces,
}

impl Environment {
    fn resumed(&mut self, now: Instant, wall: SystemTime, ticking: bool) -> bool {
        let Some((at, previous)) = self.previous.replace((now, wall)) else {
            return false;
        };
        // Continuous clocks include sleep on some platforms. Others stop
        // advancing, so also compare elapsed wall time. An idle listener is
        // allowed to sleep indefinitely without a periodic wake-up.
        let elapsed = now.duration_since(at);
        let real = wall.duration_since(previous).unwrap_or_default();
        (ticking && elapsed >= GAP) || real.saturating_sub(elapsed) >= GAP
    }

    pub(crate) fn changed(&mut self, ticking: bool) -> bool {
        let now = Instant::now();
        let resumed = self.resumed(now, SystemTime::now(), ticking);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if self.interfaces.changed(now, ticking) {
            return true;
        }
        resumed
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod desktop {
    use std::hash::{BuildHasher, RandomState};
    use std::time::Instant;

    use tokio::task::JoinSet;

    #[derive(Default)]
    pub(super) struct Interfaces {
        previous: Option<u64>,
        salt: RandomState,
        next: Option<Instant>,
        pending: JoinSet<Option<u64>>,
    }

    impl Interfaces {
        pub(super) fn changed(&mut self, now: Instant, ticking: bool) -> bool {
            let changed = match self.pending.try_join_next() {
                Some(Ok(Some(id))) => self.previous.replace(id).is_some_and(|old| old != id),
                _ => false,
            };
            if ticking && self.pending.is_empty() && self.next.is_none_or(|next| now >= next) {
                self.next = Some(now + super::GAP);
                let salt = self.salt.clone();
                self.pending.spawn_blocking(move || {
                    let interfaces = sysinfo::Networks::new_with_refreshed_list();
                    let mut addresses = Vec::new();
                    for (name, interface) in &interfaces {
                        for network in interface.ip_networks() {
                            if !network.addr.is_loopback() && !network.addr.is_unspecified() {
                                addresses.push((name, network));
                            }
                        }
                    }
                    addresses.sort_unstable();
                    // Never log or persist interface names or local addresses.
                    (!addresses.is_empty()).then(|| salt.hash_one(addresses))
                });
            }
            changed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspension_invalidates_both_continuous_and_paused_clocks_without_expiring_idle() {
        let mut environment = Environment::default();
        let now = Instant::now();
        let wall = SystemTime::now();
        assert!(!environment.resumed(now, wall, false));
        assert!(!environment.resumed(now + GAP, wall + GAP, false));
        assert!(environment.resumed(now + GAP * 2, wall + GAP * 2, true));
        assert!(environment.resumed(now + GAP * 2, wall + GAP * 3, true));
        assert!(!environment.resumed(now + GAP * 2, wall + GAP * 3, true));
    }
}
