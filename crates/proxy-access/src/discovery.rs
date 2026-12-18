use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use proxy_core::config::{DEFAULT_SECRET_KEY, runtime};
use proxy_core::control::access::{
    Feature, Query, RELAY_RECHECK_DELAYS, Reply, Role, Service, Stamp,
};
use proxy_core::control::{ControlClient, ControlError, ControlResult};
use proxy_core::secure_transport::{ConfiguredWire, WireProtocol};
use proxy_core::session::CheckedV3;
use proxy_core::upstream::{Carrier, CarrierStream, UpstreamAddress, UpstreamIo};
use tokio::time::{Instant, timeout, timeout_at};

use super::{
    AccessError, Candidate, Class, ForwardingCheck, Group, Plan, ProbeMode, Store, WireChoice,
};

#[derive(Clone, Copy)]
enum Cache {
    Use,
    IfResponsive,
    Refresh,
}

#[derive(Clone, Copy)]
pub(super) struct Check {
    mode: ProbeMode,
    cache: Cache,
    deadline: Instant,
}

impl Check {
    pub(super) fn new(mode: ProbeMode, force: bool) -> Self {
        Self {
            mode,
            cache: if force { Cache::Refresh } else { Cache::Use },
            deadline: Instant::now() + Duration::from_secs(3),
        }
    }

    pub(super) fn for_dial(mode: ProbeMode, share: Duration, has_alternative: bool) -> Self {
        // Keep time for the actual session, including UDP readiness. A stalled
        // v3 check must not consume the whole share of an approved old peer.
        Self {
            mode,
            cache: if has_alternative && mode == ProbeMode::Native {
                Cache::IfResponsive
            } else {
                Cache::Use
            },
            deadline: Instant::now() + (share - share / 5).min(Duration::from_secs(3)),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Proof {
    pub expires: u64,
    pub refresh: u64,
    pub control: Option<WireProtocol>,
    pub downlink: bool,
    pub revision: Option<Stamp>,
    pub mode: ProbeMode,
    pub advertised: Vec<UpstreamAddress>,
    pub management: Vec<UpstreamAddress>,
    pub(super) data: [Option<WireProtocol>; 3],
    v3: [Option<bool>; 3],
    checks: [Option<ForwardingCheck>; 3],
}

impl Proof {
    // A short-lived relay reply can expire before the handshake finishes.
    // Only a changed binding invalidates the whole selection. An expired
    // proof grants nothing and must not suppress the next configured pin.
    pub(super) fn validate(&self, store: &Store, plan: &Plan) -> Result<(), AccessError> {
        if !store.valid(plan) {
            return Err(AccessError::Stale);
        }
        if store.now() >= self.expires {
            return Err(AccessError::Unavailable);
        }
        Ok(())
    }

    pub fn v3_supported(&self, class: Class) -> Option<bool> {
        match class {
            Class::Control => (self.control == Some(WireProtocol::V3)).then_some(true),
            Class::Tcp | Class::Dns => self.v3[0],
            Class::Udp => self.v3[1],
            Class::Icmp => self.v3[2],
        }
    }

    fn slot(class: Class) -> Option<usize> {
        match class {
            Class::Control => None,
            Class::Tcp | Class::Dns => Some(0),
            Class::Udp => Some(1),
            Class::Icmp => Some(2),
        }
    }

    pub(super) fn forwarding_check(&self, class: Class) -> Option<ForwardingCheck> {
        self.checks[Self::slot(class)?]
    }

    pub(super) fn needs_check(&self, class: Class) -> bool {
        matches!(
            self.forwarding_check(class),
            Some(ForwardingCheck::Pending | ForwardingCheck::Confirmed)
        )
    }

    pub(super) fn record_check(&mut self, class: Class, confirmed: bool) {
        let Some(idx) = Self::slot(class) else { return };
        if confirmed {
            self.data[idx] = Some(WireProtocol::V3);
            self.v3[idx] = Some(true);
            self.checks[idx] = Some(ForwardingCheck::Confirmed);
        } else {
            self.checks[idx] = Some(ForwardingCheck::NoReply);
        }
    }

    pub fn unavailable(&self, class: Class) -> bool {
        self.refresh != 0 && self.wire(class).is_none() && !self.needs_check(class)
    }

    pub fn wire(&self, class: Class) -> Option<WireProtocol> {
        match class {
            Class::Control => self.control,
            Class::Tcp | Class::Dns => self.data[0],
            Class::Udp => self.data[1],
            Class::Icmp => self.data[2],
        }
    }

    /// A concurrent upgrade on another carrier may supersede only one part
    /// of a proof. TCP and protected DNS deliberately share a wire version.
    pub(super) fn restrict(&mut self, path: &Candidate, store: &Store) {
        if self.control == Some(WireProtocol::Legacy) && !path.legacy_allowed(store, Class::Control)
        {
            self.control = None;
            self.downlink = false;
            self.management.clear();
            self.advertised.clear();
        }
        for (wire, class) in self
            .data
            .iter_mut()
            .zip([Class::Tcp, Class::Udp, Class::Icmp])
        {
            if *wire == Some(WireProtocol::Legacy) && !path.legacy_allowed(store, class) {
                *wire = None;
            }
        }
    }

    pub(super) fn base(now: u64, mode: ProbeMode) -> Self {
        Self {
            expires: now + 60_000,
            refresh: now + 50_000,
            control: None,
            downlink: false,
            revision: None,
            mode,
            advertised: Vec::new(),
            management: Vec::new(),
            data: [None; 3],
            v3: [None; 3],
            checks: [None; 3],
        }
    }
}

pub(super) fn session_key() -> Result<String, AccessError> {
    runtime::with_secret_key(|k, _| {
        std::str::from_utf8(k)
            .map(str::to_owned)
            .map_err(|_| AccessError::Identity)
    })
}

async fn ping(
    endpoint: &UpstreamAddress,
    wire: WireProtocol,
    hints: bool,
    deadline: Instant,
    previous: Option<Stamp>,
    authorize: impl Fn() -> Result<(), AccessError>,
) -> Result<(Option<Reply>, Option<u16>), AccessError> {
    let connect = || async {
        authorize()?;
        ControlClient::discover_at(endpoint, wire, session_key()?)
            .await
            .map_err(|source| AccessError::Control { source })
    };
    let failed = |client: &ControlClient, source| AccessError::Control {
        source: if client.closed_without_response(wire, &source) {
            ControlError::AccessClosed
        } else {
            source
        },
    };
    let mut client = connect().await?;
    let mut reply = match client.access(Query::discover()).await {
        Ok(reply) => reply,
        Err(ControlError::AccessClosed) => {
            // Some historical parsers close on an unfamiliar field. Verify
            // one ordinary Ping on a fresh stream of exactly the same version.
            client = connect().await?;
            let response = client
                .ping(None)
                .await
                .map_err(|source| failed(&client, source))?;
            if !response.ok || !matches!(response.result, Some(ControlResult::Pong)) {
                return Err(AccessError::Identity);
            }
            None
        }
        Err(source) => return Err(failed(&client, source)),
    };
    // A burst of cold requests shares this authenticated stream through
    // the candidate lock. Recheck only on a new relay revision and leave
    // time for the actual setup. A timed-out stream is never reused.
    if wire == WireProtocol::V3
        && reply
            .as_ref()
            .is_some_and(|r| Some(r.revision) != previous && r.relay_pending(endpoint))
    {
        let left = deadline.saturating_duration_since(Instant::now());
        // Reserve the rest for an independent data check. Repeating a
        // management question cannot confirm a permanently older exit.
        let until = Instant::now() + (left / 2).min(Duration::from_millis(1000));
        for wait in RELAY_RECHECK_DELAYS {
            if until.saturating_duration_since(Instant::now()) <= wait {
                break;
            }
            tokio::time::sleep(wait).await;
            authorize()?;
            match timeout_at(until, client.access(Query::discover())).await {
                Ok(Ok(Some(updated))) => {
                    let pending = updated.relay_pending(endpoint);
                    reply = Some(updated);
                    if !pending {
                        break;
                    }
                }
                Ok(Err(source)) => {
                    let error = AccessError::Control { source };
                    if error.hard() {
                        return Err(error);
                    }
                    break;
                }
                Ok(Ok(None)) | Err(_) => break,
            }
        }
    }
    let hint = if hints && reply.is_none() {
        // This optional hint cannot consume the whole discovery deadline.
        let budget = deadline.saturating_duration_since(Instant::now()) / 2;
        timeout(
            budget.min(Duration::from_millis(750)),
            client.get_quic_endpoint(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
        .map(|ep| ep.port)
        .filter(|p| *p != 0)
    } else {
        None
    };
    Ok((reply, hint))
}

impl super::Info {
    fn cached(&self, mode: ProbeMode, now: u64) -> Option<Arc<Proof>> {
        let proof = self.proof.as_ref()?;
        (self.unavailable_until == 0
            && !self.hard_failure
            && proof.mode == mode
            && proof.refresh != 0
            && proof.expires > now)
            .then(|| Arc::clone(proof))
    }
}

impl Candidate {
    fn trust_ports(&self, group: &Group, wire: WireProtocol) -> bool {
        self.hop.endpoint.carrier == Carrier::Quic
            || (group.dedicated
                && wire == WireProtocol::V3
                && runtime::with_secret_key(|key, _| key != DEFAULT_SECRET_KEY.as_bytes()))
    }

    // Ordinary connections already had an encrypted data path before
    // discovery was enabled by default. Keep only that exact configured
    // socket. No graph, explicit profile or sibling inherits this permission.
    fn has_data_baseline(&self, plan: &Plan, group: &Group) -> bool {
        group.id.is_none()
            && plan.uses_default_upstream()
            && group.initial.first() == Some(&self.hop)
            && self.strategy.baseline
            && !self.info.lock().hard_failure
    }

    pub(super) fn legacy_allowed(&self, store: &Store, class: Class) -> bool {
        matches!(WireProtocol::configured(), Ok(WireProtocol::Legacy))
            && self.strategy.minimum != Some(WireProtocol::V3)
            && (self.strategy.choice != Some(WireChoice::Auto) || self.strategy.baseline)
            && !store.journal.requires_v3(self, class)
    }

    // A check can queue behind another carrier of the same identity.
    // Re-read the durable minimum after waiting for its permit.
    pub(super) fn authorize_probe(
        &self,
        store: &Store,
        plan: &Plan,
        class: Class,
        wire: WireProtocol,
    ) -> Result<(), AccessError> {
        if !store.valid(plan) || self.advertised_until.load(Ordering::Acquire) <= store.now() {
            return Err(AccessError::Stale);
        }
        if wire == WireProtocol::Legacy && !self.legacy_allowed(store, class) {
            return Err(AccessError::Minimum);
        }
        Ok(())
    }

    pub(super) async fn check_carrier(
        &self,
        store: &Store,
        plan: &Plan,
        class: Class,
    ) -> Result<CarrierStream, AccessError> {
        self.authorize_probe(store, plan, class, WireProtocol::V3)?;
        let carrier = self
            .hop
            .endpoint
            .connect()
            .await
            .map_err(|source| AccessError::Carrier { source })?;
        self.authorize_probe(store, plan, class, WireProtocol::V3)?;
        Ok(carrier)
    }

    async fn discover(
        &self,
        store: &Arc<Store>,
        plan: &Plan,
        group: &Group,
        check: Check,
    ) -> Result<Proof, AccessError> {
        let mode = check.mode;
        let now = store.now();
        let mut proof = Proof::base(now, mode);
        let fixed = self
            .strategy
            .fixed()
            .map_err(|source| AccessError::Carrier { source })?;
        let endpoint = &self.hop.endpoint;
        let legacy = self.legacy_allowed(store, Class::Control);
        if fixed == Some(WireProtocol::Legacy) && !legacy && mode != ProbeMode::Carrier {
            return Err(AccessError::Minimum);
        }
        if mode == ProbeMode::Carrier {
            let _permit = plan.checks.enter(&self.hop.node_id, check.deadline).await?;
            endpoint
                .probe()
                .await
                .map_err(|source| AccessError::Carrier { source })?;
            let configured =
                WireProtocol::configured().map_err(|source| AccessError::Carrier { source })?;
            for (idx, class) in [Class::Tcp, Class::Udp, Class::Icmp]
                .into_iter()
                .enumerate()
            {
                let wire = fixed.unwrap_or(configured);
                if wire == WireProtocol::V3 || self.legacy_allowed(store, class) {
                    proof.data[idx] = Some(wire);
                } else if fixed.is_none()
                    && class == Class::Tcp
                    && let Some(source) = &plan.source
                    && source.validate(self, WireProtocol::V3, store, plan).await
                {
                    proof.data[idx] = Some(WireProtocol::V3);
                    proof.v3[idx] = Some(true);
                }
            }
            return Ok(proof);
        }

        let left = check.deadline.saturating_duration_since(Instant::now());
        let probe_deadline = check.deadline - left / 8;
        let previous = self.info.lock().proof.as_ref().and_then(|p| p.revision);
        let request = |wire| async move {
            let limit = if legacy
                && fixed.is_none()
                && wire == WireProtocol::V3
                && plan.checks.limit == 1
            {
                probe_deadline - left / 3
            } else {
                probe_deadline
            };
            let _permit = plan.checks.enter(&self.hop.node_id, limit).await?;
            timeout_at(
                limit,
                ping(
                    endpoint,
                    wire,
                    group.advertise && self.trust_ports(group, wire),
                    limit,
                    previous,
                    || self.authorize_probe(store, plan, Class::Control, wire),
                ),
            )
            .await
            .map_err(|_| AccessError::Deadline)?
        };
        // Legacy compatibility is an independently authorized baseline. It
        // never receives application data or wins just by answering first.
        let (wire, reply, hint, old_verified) = match fixed {
            Some(wire) => {
                let (reply, hint) = request(wire).await?;
                (wire, reply, hint, wire == WireProtocol::Legacy)
            }
            None if legacy => {
                let new = request(WireProtocol::V3);
                let old = request(WireProtocol::Legacy);
                tokio::pin!(new, old);
                let (new, old) = tokio::select! {
                    biased;
                    new = &mut new => {
                        // A complete authenticated v3 offer makes the legacy
                        // check redundant. A plain Pong alone does not.
                        let complete = matches!(&new, Ok((Some(r), _)) if r.role != Role::Unknown
                            && r.offer(endpoint, WireProtocol::V3).is_some_and(|o|
                                o.services.contains(&Service::Control)
                                && o.services.contains(&Service::Tcp)
                                && r.offer(endpoint, WireProtocol::Legacy).is_none_or(|legacy|
                                    legacy.services.iter().all(|s| o.services.contains(s)))));
                        if complete || new.as_ref().is_err_and(AccessError::hard) {
                            (new, Err(AccessError::Unavailable))
                        } else {
                            (new, old.await)
                        }
                    },
                    old = &mut old => (new.await, old),
                };
                match (new, old) {
                    (Ok((r, _)), Err(error))
                        if error.hard()
                            && r.as_ref().is_none_or(|r| {
                                r.relay_pending(endpoint)
                                    || r.unmatched_port(endpoint, WireProtocol::V3)
                            }) =>
                    {
                        return Err(error);
                    }
                    (Ok((r, h)), old) => (WireProtocol::V3, r, h, old.is_ok()),
                    (Err(error), _) if error.hard() => return Err(error),
                    (Err(_), Ok((r, h))) => (WireProtocol::Legacy, r, h, true),
                    (Err(_), Err(e)) if e.hard() => return Err(e),
                    (
                        Err(AccessError::Control {
                            source: ControlError::AccessClosed,
                        }),
                        Err(AccessError::Control {
                            source: ControlError::AccessClosed,
                        }),
                    ) if self.has_data_baseline(plan, group) => {
                        // Neither probe produced a reply. Grant no control
                        // version, address or v3 capability. verify() applies
                        // all per-service floors before publishing this result.
                        proof.data = [Some(WireProtocol::Legacy); 3];
                        return Ok(proof);
                    }
                    (Err(e), Err(_)) => return Err(e),
                }
            }
            None => {
                let (reply, hint) = request(WireProtocol::V3).await?;
                (WireProtocol::V3, reply, hint, false)
            }
        };
        proof.control = Some(wire);
        if let Some(body) = &reply {
            proof.revision = Some(body.revision);
            let ttl = u64::from(body.ttl_s).min(300) * 1000;
            proof.expires = now + ttl;
            // Revisit a cold snapshot promptly even without a scheduler.
            // Stable unverified exits then resume the relay's normal TTL.
            if wire == WireProtocol::V3
                && previous != Some(body.revision)
                && body.relay_pending(endpoint)
            {
                proof.expires = proof.expires.min(store.now() + 2_000);
            }
            proof.refresh = now + (proof.expires - now) * rand::random_range(80..=90) / 100;
            if let Some(offer) = body.offer(endpoint, wire) {
                if !offer.services.contains(&Service::Control) {
                    proof.control = None;
                }
                proof.downlink = offer.features.contains(&Feature::DownlinkV1)
                    && endpoint.carrier == Carrier::Quic;
            }
            if self.trust_ports(group, wire) {
                for offer in body.offers.iter().flatten().filter(|o| o.wire == wire) {
                    let addr = UpstreamAddress {
                        host: endpoint.host.clone(),
                        port: offer.port.get(),
                        carrier: offer.carrier,
                    };
                    if offer.services.contains(&Service::Control) {
                        proof.management.push(addr.clone());
                        if group.advertise && offer.services.contains(&Service::Tcp) {
                            proof.advertised.push(addr);
                        }
                    }
                }
            }
        } else if let Some(port) = hint {
            proof.advertised.push(UpstreamAddress {
                host: endpoint.host.clone(),
                port,
                carrier: Carrier::Quic,
            });
        }

        // Only an authenticated reply from this pinned socket can initiate
        // an exit check. A public port may differ from the bound port. Do
        // not import any service or address from a different socket.
        let remapped = reply
            .as_ref()
            .is_some_and(|r| r.unmatched_port(endpoint, wire));
        let relay_pending = reply.as_ref().is_some_and(|r| r.relay_pending(endpoint));
        let no_exit = reply.as_ref().is_some_and(|r| r.no_healthy_exit);
        let pending = wire == WireProtocol::V3
            && fixed.is_none()
            && !no_exit
            && (reply.is_none() || relay_pending || remapped);
        if pending {
            proof.expires = proof.expires.min(store.now() + 10_000);
            proof.refresh = proof.refresh.min(now + (proof.expires - now) * 8 / 10);
        }
        if no_exit {
            // Silence is compatible with old exits. An authenticated report
            // that every configured target is down is an actual failure.
            proof.expires = proof.expires.min(store.now() + 2_000);
            proof.refresh = proof.refresh.min(proof.expires);
        }
        let baseline = old_verified || store.journal.requires_v3(self, Class::Control);
        // The authenticated relay may already require v3 for management.
        // The configured legacy data permission is independent of a second
        // management Ping. A missing legacy offer is still a refusal.
        let compatible = match &reply {
            None => baseline,
            Some(r) if remapped => baseline && r.unmatched_port(endpoint, WireProtocol::Legacy),
            Some(r) => {
                r.role == Role::Relay
                    && r.offer(endpoint, WireProtocol::Legacy)
                        .is_some_and(|o| o.services == [Service::Control])
                    && (baseline || (pending && self.strategy.baseline))
            }
        };

        for (idx, class) in [Class::Tcp, Class::Udp, Class::Icmp]
            .into_iter()
            .enumerate()
        {
            if no_exit {
                proof.checks[idx] = Some(ForwardingCheck::NoExit);
                continue;
            }
            let supports = |v| {
                reply.as_ref().is_some_and(|r| {
                    r.role != Role::Unknown
                        && r.offer(endpoint, v)
                            .is_some_and(|o| o.services.contains(&class.service()))
                })
            };
            // A relay initially advertises control only while its own worker
            // verifies the exit. That is not evidence against either wire.
            let v3 = supports(WireProtocol::V3);
            let old = supports(WireProtocol::Legacy);
            proof.v3[idx] = (v3 || old).then_some(v3);
            let selected = if fixed.is_some() && reply.is_none() || supports(wire) {
                Some(wire)
            } else if wire == WireProtocol::V3
                && class == Class::Tcp
                && pending
                && let Some(source) = &plan.source
                && let Ok(_permit) = plan.checks.enter(&self.hop.node_id, probe_deadline).await
                && timeout_at(probe_deadline, source.validate(self, wire, store, plan))
                    .await
                    .unwrap_or(false)
            {
                Some(wire)
            } else if fixed != Some(WireProtocol::V3)
                && self.legacy_allowed(store, class)
                && ((old && baseline) || compatible)
            {
                Some(WireProtocol::Legacy)
            } else {
                None
            };
            proof.data[idx] = selected;
            if pending && selected != Some(WireProtocol::V3) {
                proof.checks[idx] = Some(ForwardingCheck::Pending);
            }
            if selected == Some(WireProtocol::V3) && fixed.is_none() {
                proof.v3[idx] = Some(true);
            }
        }
        if matches!(check.cache, Cache::Refresh) && proof.needs_check(Class::Tcp) {
            // Manual and scheduled checks must not open a destination or
            // consume the stream reserved for a later application request.
            let probe = async {
                let _permit = plan.checks.enter(&self.hop.node_id, probe_deadline).await?;
                let carrier = self.check_carrier(store, plan, Class::Tcp).await?;
                CheckedV3::probe(carrier, probe_deadline)
                    .await
                    .map_err(|source| AccessError::Carrier { source })
            };
            match timeout_at(probe_deadline, probe).await {
                Ok(Ok(confirmed)) => proof.record_check(Class::Tcp, confirmed),
                Ok(Err(error)) if error.hard() || matches!(error, AccessError::Stale) => {
                    return Err(error);
                }
                // Queue pressure, a timeout or a soft network error leaves a
                // fresh attempt available for the user's next connection.
                _ => {}
            }
        }
        if wire == WireProtocol::V3 && fixed.is_none() {
            store
                .promote(plan, self, Class::Control)
                .await
                .map_err(|source| AccessError::Policy { source })?;
        }
        Ok(proof)
    }

    pub(super) async fn verify(
        &self,
        store: &Arc<Store>,
        plan: &Plan,
        group: &Group,
        check: Check,
    ) -> Result<Arc<Proof>, AccessError> {
        let Check {
            mode,
            cache,
            deadline,
        } = check;
        let force = matches!(cache, Cache::Refresh);
        if !store.valid(plan) {
            return Err(AccessError::Stale);
        }
        let (before, refresh) = {
            let info = self.info.lock();
            // QUIC can open a stream locally while packets are being lost.
            // Revalidate that link within its share of the setup deadline.
            // Healthy cached dials need not wait behind background checks.
            let refresh = force
                || (matches!(cache, Cache::IfResponsive)
                    && info.link.as_ref().is_some_and(|link| link.ack_delayed()));
            if !refresh && let Some(proof) = info.cached(mode, store.now()) {
                return Ok(proof);
            }
            (info.checked_ms, refresh)
        };
        // Waiting on another caller is not a failed network check.
        let _permit = timeout_at(deadline, self.checking.lock())
            .await
            .map_err(|_| AccessError::Unavailable)?;
        if !store.valid(plan) {
            return Err(AccessError::Stale);
        }
        if Instant::now() >= deadline {
            return Err(AccessError::Unavailable);
        }
        let now = store.now();
        let rejection = {
            let info = self.info.lock();
            if info.hard_failure && mode == ProbeMode::Carrier {
                return Err(AccessError::Identity);
            }
            if !force && info.unavailable_until > now {
                return Err(if info.hard_failure {
                    AccessError::Identity
                } else {
                    AccessError::Unavailable
                });
            }
            if (!refresh || before != info.checked_ms)
                && let Some(proof) = info.cached(mode, now)
            {
                return Ok(proof);
            }
            info.rejection
        };
        // The cold future owns up to two encrypted negotiations and an
        // optional TLS exchange. Keep its buffers off every forwarding task's
        // stack. A cache hit above allocates no discovery future.
        let discover = Box::pin(self.discover(store, plan, group, check));
        let mut proof = timeout_at(deadline, discover)
            .await
            .map_err(|_| AccessError::Deadline)??;
        let mut info = self.info.lock();
        if info.rejection != rejection {
            return Err(AccessError::Stale);
        }
        proof.validate(store, plan)?;
        if info
            .proof
            .as_ref()
            .is_some_and(|old| old.revision != proof.revision || old.mode != proof.mode)
        {
            info.invalidate();
        }
        proof.restrict(self, store);
        let proof = Arc::new(proof);
        info.proof = Some(proof.clone());
        info.checked_ms = store.now();
        info.hard_failure = false;
        info.unavailable_until = 0;
        drop(info);
        group.announce(self, &proof.advertised, proof.expires, now);
        store.seq.fetch_add(1, Ordering::Release);
        Ok(proof)
    }
}
