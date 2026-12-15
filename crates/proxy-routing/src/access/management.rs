//! Only control capabilities can authorize a management connection. A data
//! graph, similar host name or latency advantage never changes the addressee.
use std::sync::Arc;

use proxy_core::control::ControlClient;
use proxy_core::secure_transport::WireProtocol;
use proxy_core::upstream::UpstreamAddress;

use super::discovery::Check;
use super::{AccessError, Class, ProbeMode, SiteRules};

impl SiteRules {
    /// Open a session, never replay an operation. The caller owns the total
    /// timeout including this read-only discovery and the subsequent request.
    pub async fn management_client(
        &self,
        endpoint: &UpstreamAddress,
        key: &str,
    ) -> Option<Result<ControlClient, AccessError>> {
        let plan = self.access.current();
        let group = plan.ordinary.as_ref()?;
        let first = group.candidates.read().first()?.clone();
        if &first.hop.endpoint != endpoint {
            return None;
        }
        Some(
            async {
                let mode = self.snapshot().scheduler().mode;
                let same_key =
                    proxy_core::config::runtime::with_secret_key(|k, _| k == key.as_bytes());
                let client = |address, wire, handoff| {
                    ControlClient::management_at(address, wire, key.to_owned(), handoff)
                };
                if mode == ProbeMode::Carrier || !same_key {
                    // An independent management credential may only be used at
                    // its exact original address. Do not probe using another key.
                    let fixed = first
                        .strategy
                        .fixed()
                        .map_err(|source| AccessError::Carrier { source })?;
                    let wire =
                        fixed.unwrap_or(if first.legacy_allowed(&self.access, Class::Control) {
                            WireProtocol::Legacy
                        } else {
                            WireProtocol::V3
                        });
                    if wire == WireProtocol::Legacy
                        && !first.legacy_allowed(&self.access, Class::Control)
                    {
                        return Err(AccessError::Minimum);
                    }
                    let client = client(endpoint, wire, None)
                        .await
                        .map_err(|source| AccessError::Control { source })?;
                    if !self.access.valid(&plan)
                        || wire == WireProtocol::Legacy
                            && !first.legacy_allowed(&self.access, Class::Control)
                    {
                        return Err(AccessError::Stale);
                    }
                    return Ok(client);
                }
                if let Err(error) = first
                    .verify(&self.access, &plan, group, Check::new(mode, false))
                    .await
                {
                    first.failed(&error, self.access.now());
                    if error.hard()
                        || matches!(error, AccessError::Policy { .. } | AccessError::Stale)
                    {
                        return Err(error);
                    }
                }
                let (target, wire, revision, handoff) = {
                    let paths = group.candidates.read();
                    let now = self.access.now();
                    let index = group
                        .management(&paths, now)
                        .ok_or(AccessError::Unavailable)?;
                    let target = paths[index].clone();
                    let proof = target
                        .info
                        .lock()
                        .proof
                        .clone()
                        .ok_or(AccessError::Unavailable)?;
                    let wire = proof.control.ok_or(AccessError::Unavailable)?;
                    let handoff = if index == 0 {
                        None
                    } else {
                        Some((proof.revision.ok_or(AccessError::Identity)?, endpoint))
                    };
                    (target, wire, proof.revision, handoff)
                };
                if !self.access.valid(&plan)
                    || wire == WireProtocol::Legacy
                        && !target.legacy_allowed(&self.access, Class::Control)
                {
                    return Err(AccessError::Stale);
                }
                let client = client(&target.hop.endpoint, wire, handoff)
                    .await
                    .map_err(|source| AccessError::Control { source })
                    .inspect_err(|error| target.failed(error, self.access.now()))?;
                // Discovery is read-only. Recheck both bindings after awaiting
                // the handshake, before the caller can issue an operation.
                let paths = group.candidates.read();
                let now = self.access.now();
                let current = group
                    .management(&paths, now)
                    .and_then(|i| paths.get(i))
                    .is_some_and(|p| Arc::ptr_eq(p, &target));
                if !current
                    || !self.access.valid(&plan)
                    || wire == WireProtocol::Legacy
                        && !target.legacy_allowed(&self.access, Class::Control)
                    || !target.info.lock().proof.as_ref().is_some_and(|p| {
                        p.expires > now && p.control == Some(wire) && p.revision == revision
                    })
                {
                    return Err(AccessError::Stale);
                }
                Ok(client)
            }
            .await,
        )
    }
}
