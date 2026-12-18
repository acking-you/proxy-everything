//! Negotiated, read-only extension to the existing encrypted control Ping.
//! Keep public ControlRequest/ControlResponse literals and old codecs intact.
use std::borrow::Cow;
use std::num::NonZeroU16;
use std::time::Duration;

pub use proxy_path_quality::Downlink;
pub use proxy_wire::Service;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use snafu::ResultExt;

use super::{
    CONTROL_HOST, CONTROL_PORT, ControlClient, ControlCodec, ControlError, ControlOp,
    ControlRequest, ControlResponse, ControlResult, ProtocolSnafu, Result, SerdeJsonSnafu,
    TransportSnafu,
};
use crate::secure_transport::WireProtocol;
use crate::upstream::{Carrier, UpstreamAddress, UpstreamIo};
use crate::{MyAsyncReadExt, MyAsyncWriteExt};

const DISCOVERY_FRAME: usize = 8192;
const REQUEST_LIMIT: usize = 512;
const REPLY_LIMIT: usize = 4096;
const VERSION: u16 = 1;

/// Space discovery retries across a cold downstream check. Each caller
/// bounds the entire exchange, including these waits, by its own deadline.
pub const RELAY_RECHECK_DELAYS: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(450),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Stamp(u128);

impl Stamp {
    pub fn random() -> Self {
        Self(rand::random())
    }
}

impl From<Stamp> for String {
    fn from(value: Stamp) -> Self {
        format!("{:032x}", value.0)
    }
}

impl TryFrom<String> for Stamp {
    type Error = &'static str;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid access id");
        }
        u128::from_str_radix(&value, 16)
            .map(Self)
            .map_err(|_| "invalid access id")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Exit,
    Relay,
    External,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    DownlinkV1,
    GetQuicEndpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Offer {
    pub carrier: Carrier,
    pub port: NonZeroU16,
    pub wire: WireProtocol,
    pub services: Vec<Service>,
    pub features: Vec<Feature>,
}

impl Offer {
    pub fn matches(&self, endpoint: &UpstreamAddress, wire: WireProtocol) -> bool {
        self.carrier == endpoint.carrier && self.port.get() == endpoint.port && self.wire == wire
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Query {
    id: Stamp,
    pub offers: bool,
    pub downlink: bool,
}

impl Query {
    pub fn discover() -> Self {
        Self {
            id: Stamp::random(),
            offers: true,
            downlink: true,
        }
    }

    pub fn sample() -> Self {
        Self {
            id: Stamp::random(),
            offers: false,
            downlink: true,
        }
    }

    pub fn answer(
        self,
        revision: Stamp,
        role: Role,
        offers: Vec<Offer>,
        downlink: Option<Downlink>,
    ) -> Reply {
        Reply {
            version: VERSION,
            id: self.id,
            revision,
            role,
            ttl_s: 300,
            path_depth: 0,
            no_healthy_exit: false,
            offers: self.offers.then_some(offers),
            downlink: downlink.filter(|d| self.downlink && d.valid()),
        }
    }

    fn body(self) -> QueryBody {
        let mut want = Vec::with_capacity(2);
        if self.offers {
            want.push("offers".to_owned());
        }
        if self.downlink {
            want.push("downlink".to_owned());
        }
        QueryBody {
            id: self.id,
            versions: vec![VERSION],
            want,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct QueryBody {
    id: Stamp,
    versions: Vec<u16>,
    want: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reply {
    version: u16,
    id: Stamp,
    pub revision: Stamp,
    pub ttl_s: u16,
    pub role: Role,
    /// Longest native relay chain behind this listener. Saturation withdraws
    /// the data guarantee instead of recursively querying remote listeners.
    pub path_depth: u8,
    /// The relay currently has no eligible downstream for either wire.
    /// Missing on older peers and distinct from an incomplete offer.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_healthy_exit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offers: Option<Vec<Offer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downlink: Option<Downlink>,
}

impl Reply {
    /// A cold relay publishes its own control plane before its worker has
    /// verified the exits. Offers on another socket do not cover this one.
    pub fn relay_pending(&self, endpoint: &UpstreamAddress) -> bool {
        self.role == Role::Relay
            && self
                .offer(endpoint, WireProtocol::V3)
                .is_some_and(|offer| offer.services == [Service::Control])
            && self
                .offer(endpoint, WireProtocol::Legacy)
                .is_none_or(|offer| offer.services == [Service::Control])
    }

    /// A listener behind port translation may list only its bound port.
    /// This is grounds to check an already authorized pin, never to trust
    /// another socket's services or invent an alternate address.
    pub fn unmatched_port(&self, endpoint: &UpstreamAddress, wire: WireProtocol) -> bool {
        let Some(offers) = self.offers.as_ref() else {
            return false;
        };
        matches!(self.role, Role::Relay | Role::Exit)
            && !offers
                .iter()
                .any(|o| o.carrier == endpoint.carrier && o.port.get() == endpoint.port)
            && offers.iter().any(|o| {
                o.carrier == endpoint.carrier
                    && o.wire == wire
                    && o.services.contains(&Service::Control)
            })
    }

    pub fn offer(&self, endpoint: &UpstreamAddress, wire: WireProtocol) -> Option<&Offer> {
        self.offers
            .as_ref()?
            .iter()
            .find(|offer| offer.matches(endpoint, wire))
    }
}

#[derive(Deserialize)]
struct RawReply {
    version: u16,
    id: Stamp,
    revision: Stamp,
    ttl_s: u16,
    role: String,
    #[serde(default)]
    path_depth: u8,
    #[serde(default)]
    no_healthy_exit: bool,
    #[serde(default, deserialize_with = "present")]
    offers: Option<Vec<RawOffer>>,
    #[serde(default, deserialize_with = "present")]
    downlink: Option<Downlink>,
}

#[derive(Deserialize)]
struct RawOffer {
    carrier: String,
    port: NonZeroU16,
    wire: String,
    services: Vec<String>,
    features: Vec<String>,
}

fn unique<T: Eq>(values: &[T], limit: usize) -> bool {
    values.len() <= limit
        && values
            .iter()
            .enumerate()
            .all(|(i, v)| !values[..i].contains(v))
}

fn name(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn names(values: &[String], limit: usize) -> bool {
    unique(values, limit) && values.iter().all(|v| name(v))
}

impl RawOffer {
    fn known(self) -> Option<Offer> {
        let carrier = match self.carrier.as_str() {
            "tcp" => Carrier::Tcp,
            "quic" => Carrier::Quic,
            _ => return None,
        };
        let wire = match self.wire.as_str() {
            "legacy" => WireProtocol::Legacy,
            "v3" => WireProtocol::V3,
            _ => return None,
        };
        let services = self
            .services
            .iter()
            .filter_map(|s| match s.as_str() {
                "tcp" => Some(Service::Tcp),
                "udp_associate" => Some(Service::UdpAssociate),
                "icmp_echo" => Some(Service::IcmpEcho),
                "control" => Some(Service::Control),
                _ => None,
            })
            .collect();
        let features = self
            .features
            .iter()
            .filter_map(|s| match s.as_str() {
                "downlink_v1" if carrier == Carrier::Quic => Some(Feature::DownlinkV1),
                "get_quic_endpoint" => Some(Feature::GetQuicEndpoint),
                _ => None,
            })
            .collect();
        Some(Offer {
            carrier,
            port: self.port,
            wire,
            services,
            features,
        })
    }
}

#[derive(Serialize)]
struct Envelope<'a, T, A> {
    #[serde(flatten)]
    message: &'a T,
    access: &'a A,
}

// Missing is legacy. A present JSON null is not a typed extension.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct Incoming<'a> {
    token: Option<String>,
    #[serde(borrow, default, deserialize_with = "present")]
    access: Option<&'a RawValue>,
    #[serde(flatten)]
    op: ControlOp,
}

#[derive(Deserialize)]
struct Extension<'a> {
    #[serde(borrow, default, deserialize_with = "present")]
    access: Option<&'a RawValue>,
}

// Check even unknown objects before deserializing the small, typed extension.
// RawValue keeps the outer management frame and unrequested fields borrowed.
fn bounded(value: &RawValue, depth: usize) -> bool {
    use serde::de::{Error, MapAccess, SeqAccess, Visitor};
    struct Container(usize);
    impl<'de> Visitor<'de> for Container {
        type Value = ();

        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            fmt.write_str("bounded access object")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<(), M::Error> {
            let mut keys = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                if keys.len() == 32
                    || !name(&key)
                    || keys.contains(&key)
                    || !bounded(map.next_value()?, self.0 + 1)
                {
                    return Err(M::Error::custom("duplicate or oversized access field"));
                }
                keys.push(key);
            }
            Ok(())
        }

        fn visit_seq<S: SeqAccess<'de>>(self, mut items: S) -> std::result::Result<(), S::Error> {
            let mut count = 0;
            while let Some(item) = items.next_element()? {
                count += 1;
                if count > 16 || !bounded(item, self.0 + 1) {
                    return Err(S::Error::custom("oversized access array"));
                }
            }
            Ok(())
        }
    }
    if !value.get().starts_with(['{', '[']) {
        return true;
    }
    depth <= 6
        && serde::Deserializer::deserialize_any(
            &mut serde_json::Deserializer::from_str(value.get()),
            Container(depth),
        )
        .is_ok()
}

fn extension(payload: &[u8], limit: usize) -> Result<Option<&RawValue>> {
    let raw: Extension<'_> = serde_json::from_slice(payload).context(SerdeJsonSnafu)?;
    if raw
        .access
        .is_some_and(|v| v.get().len() > limit || !v.get().starts_with('{') || !bounded(v, 1))
    {
        return Err(ControlError::InvalidAccess);
    }
    Ok(raw.access)
}

fn query(raw: &RawValue) -> Option<Query> {
    if raw.get().len() > REQUEST_LIMIT || !raw.get().starts_with('{') || !bounded(raw, 1) {
        return None;
    }
    let body: QueryBody = serde_json::from_str(raw.get()).ok()?;
    if !unique(&body.versions, 4)
        || body.versions.contains(&0)
        || !body.versions.contains(&VERSION)
        || !names(&body.want, 4)
    {
        return None;
    }
    let offers = body.want.iter().any(|w| w == "offers");
    let downlink = body.want.iter().any(|w| w == "downlink");
    (offers || downlink).then_some(Query {
        id: body.id,
        offers,
        downlink,
    })
}

fn reply(payload: &[u8], query: Query) -> Result<Option<Reply>> {
    let response: ControlResponse = serde_json::from_slice(payload).context(SerdeJsonSnafu)?;
    if !response.ok
        || response.error.is_some()
        || !matches!(response.result, Some(ControlResult::Pong))
    {
        return Err(ControlError::AccessRejected);
    }
    let Some(raw) = extension(payload, REPLY_LIMIT)? else {
        return Ok(None);
    };
    let body: RawReply = serde_json::from_str(raw.get()).context(SerdeJsonSnafu)?;
    if body.version != VERSION
        || body.id != query.id
        || body.path_depth > 8
        || !(1..=600).contains(&body.ttl_s)
        || !name(&body.role)
        || (query.offers && body.offers.is_none())
        || body.downlink.is_some_and(|s| !s.valid())
    {
        return Err(ControlError::InvalidAccess);
    }
    if let Some(offers) = &body.offers {
        if offers.len() > 8 {
            return Err(ControlError::InvalidAccess);
        }
        for (i, offer) in offers.iter().enumerate() {
            if !name(&offer.carrier)
                || !name(&offer.wire)
                || !names(&offer.services, 4)
                || !names(&offer.features, 16)
                || offers[..i].iter().any(|prev| {
                    prev.carrier == offer.carrier
                        && prev.port == offer.port
                        && prev.wire == offer.wire
                })
            {
                return Err(ControlError::InvalidAccess);
            }
        }
    }
    let role = match body.role.as_str() {
        "exit" => Role::Exit,
        "relay" => Role::Relay,
        "external" => Role::External,
        _ => Role::Unknown,
    };
    Ok(Some(Reply {
        version: body.version,
        id: body.id,
        role,
        path_depth: body.path_depth,
        no_healthy_exit: body.no_healthy_exit && matches!(role, Role::Relay | Role::External),
        revision: body.revision,
        ttl_s: body.ttl_s.min(300),
        offers: body
            .offers
            .filter(|_| query.offers)
            .map(|v| v.into_iter().filter_map(RawOffer::known).collect()),
        downlink: body.downlink.filter(|_| query.downlink),
    }))
}

impl<R, W> ControlCodec<R, W>
where
    R: MyAsyncReadExt + Send + Unpin,
    W: MyAsyncWriteExt + Send + Unpin,
{
    /// Only authenticated control sessions may act on the returned query.
    pub async fn read_access_request(&mut self) -> Result<Option<(ControlRequest, Option<Query>)>> {
        let Some(payload) = self.reader.read().await.context(ProtocolSnafu)? else {
            return Ok(None);
        };
        // Extract access as a borrowed RawValue *before* flattening ControlOp.
        // A large management frame must not allocate a tree for an extension.
        let Incoming { token, op, access } =
            serde_json::from_slice(payload).context(SerdeJsonSnafu)?;
        let access = if let Some(raw) = access {
            if !matches!(op, ControlOp::Ping) || token.is_some() {
                return Err(ControlError::InvalidAccess);
            }
            (payload.len() <= DISCOVERY_FRAME)
                .then(|| query(raw))
                .flatten()
        } else {
            None
        };
        Ok(Some((ControlRequest { token, op }, access)))
    }

    pub async fn write_pong(&mut self, access: &Reply) -> Result<()> {
        let message = ControlResponse {
            ok: true,
            error: None,
            result: Some(ControlResult::Pong),
        };
        self.write_message(&Envelope {
            message: &message,
            access,
        })
        .await
    }
}

impl ControlClient {
    /// Open a bounded read-only discovery stream on exactly one wire version.
    pub async fn discover_at(
        endpoint: &UpstreamAddress,
        wire: WireProtocol,
        key: String,
    ) -> Result<Self> {
        Self::connect_at(endpoint, wire, key, DISCOVERY_FRAME).await
    }

    /// A management connection remains on its authorized endpoint. A
    /// cross-carrier handoff must re-prove the same revision on this stream
    /// before sending any management operation or enlarging its frame limit.
    pub async fn management_at(
        endpoint: &UpstreamAddress,
        wire: WireProtocol,
        key: String,
        handoff: Option<(Stamp, &UpstreamAddress)>,
    ) -> Result<Self> {
        let Some((revision, original)) = handoff else {
            return Self::connect_at(endpoint, wire, key, super::MAX_DATA_SIZE as usize).await;
        };
        if original.host != endpoint.host {
            return Err(ControlError::AccessRejected);
        }
        let mut client = Self::discover_at(endpoint, wire, key).await?;
        let reply = client
            .access(Query::discover())
            .await?
            .ok_or(ControlError::AccessRejected)?;
        if reply.revision != revision
            || ![original, endpoint].into_iter().all(|ep| {
                reply
                    .offer(ep, wire)
                    .is_some_and(|o| o.services.contains(&Service::Control))
            })
        {
            return Err(ControlError::AccessRejected);
        }
        client.codec.reader.allow_management_frames();
        client.codec.writer.allow_management_frames();
        Ok(client)
    }

    async fn connect_at(
        endpoint: &UpstreamAddress,
        wire: WireProtocol,
        key: String,
        limit: usize,
    ) -> Result<Self> {
        let stream = endpoint
            .connect()
            .await
            .map_err(|source| ControlError::Io {
                detail: "open access control stream",
                source,
            })?;
        Self::on_carrier(stream, wire, key, limit).await
    }

    /// Open a control stream on this connection only. A stale handle never
    /// redials, checks out a different connection or affects pool admission.
    pub async fn observe_quic(
        link: &crate::quic::ConnectionRef,
        wire: WireProtocol,
        key: String,
    ) -> Result<Self> {
        let stream = link
            .open_control()
            .await
            .map_err(|source| ControlError::Io {
                detail: "open QUIC sampling stream",
                source,
            })?;
        Self::on_carrier(stream, wire, key, DISCOVERY_FRAME).await
    }

    async fn on_carrier(
        stream: crate::upstream::CarrierStream,
        wire: WireProtocol,
        key: String,
        limit: usize,
    ) -> Result<Self> {
        let header = crate::ProxyHeader {
            host: CONTROL_HOST.into(),
            port: CONTROL_PORT,
            key: Some(Cow::Owned(key)),
            transport: crate::ProxyTransport::Tcp,
        };
        let stream = crate::transport::setup_proxy_stream(&header, stream, CONTROL_HOST, wire)
            .await
            .context(TransportSnafu)?;
        Self::from_stream(stream, header.key.as_deref(), limit)
    }

    /// Distinguish a listener closing an unread discovery request from a
    /// partial or invalid reply. V3 may have received salt or ciphertext
    /// without delivering any plaintext to the frame reader yet.
    pub fn closed_without_response(&self, wire: WireProtocol, error: &ControlError) -> bool {
        use std::io::ErrorKind;

        let ControlError::Protocol {
            source: crate::ProxyError::ProtocolIo { source, .. },
        } = error
        else {
            return matches!(error, ControlError::AccessClosed);
        };
        match wire {
            WireProtocol::V3 => source
                .get_ref()
                .is_some_and(|e| e.is::<proxy_crypto::v3::NoResponse>()),
            WireProtocol::Legacy => {
                !self.codec.reader.frame_started()
                    && matches!(
                        source.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::BrokenPipe
                    )
            }
        }
    }

    /// A plain Pong from an old peer returns None, never a negative offer.
    pub async fn access(&mut self, query: Query) -> Result<Option<Reply>> {
        let message = ControlRequest {
            token: None,
            op: ControlOp::Ping,
        };
        self.codec
            .write_message(&Envelope {
                message: &message,
                access: &query.body(),
            })
            .await?;
        let payload = self
            .codec
            .reader
            .read()
            .await
            .context(ProtocolSnafu)?
            .ok_or(ControlError::AccessClosed)?;
        reply(payload, query)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn old_and_extended_readers_share_the_same_ping_and_pong() {
        let q = Query::discover();
        let req = ControlRequest {
            token: None,
            op: ControlOp::Ping,
        };
        let bytes = serde_json::to_vec(&Envelope {
            message: &req,
            access: &q.body(),
        })
        .unwrap();
        let legacy: ControlRequest = serde_json::from_slice(&bytes).unwrap();
        assert!(matches!(legacy.op, ControlOp::Ping));
        let extended: Incoming<'_> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(query(extended.access.unwrap()).unwrap().id, q.id);
        let pong = ControlResponse {
            ok: true,
            error: None,
            result: Some(ControlResult::Pong),
        };
        let bytes = serde_json::to_vec(&pong).unwrap();
        assert!(reply(&bytes, q).unwrap().is_none());
        let access = q.answer(Stamp::random(), Role::Exit, Vec::new(), None);
        let bytes = serde_json::to_vec(&Envelope {
            message: &pong,
            access: &access,
        })
        .unwrap();
        let legacy: ControlResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(matches!(legacy.result, Some(ControlResult::Pong)));
        let original = reply(&bytes, q).unwrap().unwrap();
        assert_eq!(original.revision, access.revision);
        assert!(!original.no_healthy_exit);
        let mut offline = q.answer(Stamp::random(), Role::Relay, Vec::new(), None);
        offline.no_healthy_exit = true;
        let bytes = serde_json::to_vec(&Envelope {
            message: &pong,
            access: &offline,
        })
        .unwrap();
        let legacy: ControlResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(matches!(legacy.result, Some(ControlResult::Pong)));
        assert!(reply(&bytes, q).unwrap().unwrap().no_healthy_exit);
        assert!(matches!(
            reply(&bytes, Query::discover()),
            Err(ControlError::InvalidAccess)
        ));
    }

    #[test]
    fn malformed_extensions_never_publish_partial_offers() {
        let q = Query::discover();
        let mut msg = json!({"ok":true,"error":null,"result":{"type":"pong"},
            "access":q.answer(Stamp::random(), Role::Exit, Vec::new(), None)});
        let offer = json!({"carrier":"quic","port":123,"wire":"v3","services":["tcp","next"],
            "features":["downlink_v1","other"],"extra":true});
        let mut unknown = offer.clone();
        unknown["wire"] = json!("v4");
        msg["access"]["offers"] = json!([offer, unknown]);
        let parse = |v: &serde_json::Value| reply(&serde_json::to_vec(v).unwrap(), q);
        let body = parse(&msg).unwrap().unwrap().offers.unwrap();
        assert_eq!(body.len(), 1);
        assert_eq!(body[0].services, [Service::Tcp]);
        assert_eq!(body[0].features, [Feature::DownlinkV1]);
        let mut different = offer.clone();
        different["features"] = json!([]);
        for bad in [
            json!([offer, different]),
            json!([{"port":0}]),
            json!(vec![offer; 9]),
        ] {
            msg["access"]["offers"] = bad;
            assert!(parse(&msg).is_err());
        }
        msg["access"]["offers"] = json!([]);
        for bad in [
            json!([[[[[[{}]]]]]]),
            json!("x".repeat(REPLY_LIMIT)),
            json!(vec![0; 17]),
        ] {
            msg["access"]["future"] = bad;
            assert!(parse(&msg).is_err());
        }
        let mut null = json!({"ok":true,"error":null,"result":{"type":"pong"}, "access":null});
        assert!(parse(&null).is_err());
        null["access"] = json!(q.answer(Stamp::random(), Role::Exit, Vec::new(), None));
        null["access"]["downlink"] = json!(null);
        assert!(parse(&null).is_err());
        let duplicate = br#"{"access":{"x":1,"x":2}}"#;
        assert!(extension(duplicate, REQUEST_LIMIT).is_err());
        for version in [0, 2] {
            let data = json!({"access":{"id":q.id,"versions":[version],"want":["offers"]}});
            let bytes = serde_json::to_vec(&data).unwrap();
            assert!(query(extension(&bytes, REQUEST_LIMIT).unwrap().unwrap()).is_none());
        }
    }
}
