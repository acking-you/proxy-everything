use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use hickory_proto::op::{Message, ResponseCode};

use super::memory::{BENCH_BASE, CLEAN_FOR, INJECTED_FOR, NOTICE_EVERY, lock};
use super::network::WITNESSES;
use super::*;
use crate::dns::policy::{ENCRYPTED_PRESET, Resolver};
use crate::dns::wire::tests::{addresses_reply_to, name};
use crate::dns::{doh, udp};

/// The node, which is outside the mainland like most are.
const NODE: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
const NODE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));
/// Another address of the same node, as a geographic DNS would give.
const ELSEWHERE: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
const FORGED: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66));
const FORGED_AGAIN: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 67));
/// A node inside the mainland.
const DOMESTIC: IpAddr = IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29));
const PRIVATE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
/// What a fake-IP DNS hands out in place of an address.
const STAND_IN: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 7));
/// What DNS64 makes of [`NODE`].
const SYNTHESIZED: IpAddr = IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0xcb00, 0x7107));
const TTL: Duration = Duration::from_secs(120);
const BUDGET: Duration = Duration::from_millis(4750);

fn ms(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

/// What a scripted resolver does with one question. Delays are in
/// milliseconds.
#[derive(Clone, Debug)]
pub(crate) enum Reply {
    Addresses(u64, Vec<IpAddr>),
    Missing(u64),
    /// A failure that is the resolver's own.
    Broken(u64),
    /// A failure that is about the name.
    Refused(u64),
    Silent,
}

/// A network that answers from a script and records what it was asked.
pub(crate) struct Script {
    resolvers: Vec<Authenticated>,
    /// Per resolver, the reply to each successive question; the last one
    /// repeats.
    replies: Vec<Vec<Reply>>,
    /// The platform resolver's delay and addresses; none is a failure.
    /// `None` never answers.
    system: Option<(u64, Vec<IpAddr>)>,
    survey: Vec<Sighting>,
    evasion: Vec<Sighting>,
    witness_after: u64,
    captured: bool,
    epoch: Instant,
    /// How many questions each resolver has had.
    turns: Mutex<Vec<usize>>,
    asked: Mutex<Vec<(usize, u64)>>,
    system_asked: Mutex<Vec<u64>>,
    surveys: AtomicUsize,
    evasions: AtomicUsize,
}

impl Script {
    /// Authenticated resolvers in launch order. The platform resolver
    /// fails, and no witness answers, until the script says otherwise.
    pub(crate) fn new(resolvers: impl IntoIterator<Item = (Scope, Vec<Reply>)>) -> Self {
        let (scopes, replies): (Vec<_>, Vec<_>) = resolvers.into_iter().unzip();
        Self {
            resolvers: scopes
                .into_iter()
                .enumerate()
                .map(|(index, scope)| Authenticated {
                    label: Arc::from(format!("resolver-{index}")),
                    scope,
                })
                .collect(),
            turns: Mutex::new(vec![0; replies.len()]),
            replies,
            system: Some((10, Vec::new())),
            survey: vec![Sighting::Silent, Sighting::Silent],
            evasion: vec![Sighting::Silent, Sighting::Silent],
            witness_after: 300,
            captured: false,
            epoch: Instant::now(),
            asked: Mutex::new(Vec::new()),
            system_asked: Mutex::new(Vec::new()),
            surveys: AtomicUsize::new(0),
            evasions: AtomicUsize::new(0),
        }
    }

    pub(crate) fn system(mut self, after: u64, addresses: &[IpAddr]) -> Self {
        self.system = Some((after, addresses.to_vec()));
        self
    }

    fn system_never_answers(mut self) -> Self {
        self.system = None;
        self
    }

    fn survey(mut self, sightings: Vec<Sighting>) -> Self {
        self.survey = sightings;
        self
    }

    fn evasion(mut self, sightings: Vec<Sighting>) -> Self {
        self.evasion = sightings;
        self
    }

    fn captured(mut self) -> Self {
        self.captured = true;
        self
    }

    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Which resolvers were asked, and when, since the last call.
    pub(crate) fn asked(&self) -> Vec<(usize, u64)> {
        std::mem::take(&mut *lock(&self.asked))
    }

    /// When the platform resolver was asked, since the last call.
    pub(crate) fn system_asked(&self) -> Vec<u64> {
        std::mem::take(&mut *lock(&self.system_asked))
    }

    fn surveys(&self) -> usize {
        self.surveys.load(Ordering::SeqCst)
    }

    fn evasions(&self) -> usize {
        self.evasions.load(Ordering::SeqCst)
    }
}

impl Backend for Script {
    fn resolvers(&self) -> &[Authenticated] {
        &self.resolvers
    }

    async fn ask(
        &self,
        index: usize,
        _name: &QueryName,
        _deadline: Instant,
    ) -> Result<Resolution, ExchangeError> {
        lock(&self.asked).push((index, self.now()));
        let reply = {
            let mut turns = lock(&self.turns);
            let turn = turns
                .get_mut(index)
                .expect("each scripted resolver has a turn counter");
            let replies = self
                .replies
                .get(index)
                .expect("each scripted resolver has a reply sequence");
            let last = replies
                .len()
                .checked_sub(1)
                .expect("every scripted resolver has at least one reply");
            let reply = replies
                .get((*turn).min(last))
                .expect("last is in range")
                .clone();
            *turn += 1;
            reply
        };
        match reply {
            Reply::Addresses(after, addresses) => {
                tokio::time::sleep(ms(after)).await;
                Ok(Resolution::Addresses {
                    addresses,
                    ttl: TTL,
                })
            }
            Reply::Missing(after) => {
                tokio::time::sleep(ms(after)).await;
                Ok(Resolution::Missing { ttl: None })
            }
            Reply::Broken(after) => {
                tokio::time::sleep(ms(after)).await;
                Err(ExchangeError::Malformed)
            }
            Reply::Refused(after) => {
                tokio::time::sleep(ms(after)).await;
                Err(ExchangeError::Rcode {
                    code: ResponseCode::ServFail,
                })
            }
            Reply::Silent => std::future::pending().await,
        }
    }

    async fn system(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
        lock(&self.system_asked).push(self.now());
        let Some((after, addresses)) = self.system.clone() else {
            return std::future::pending().await;
        };
        tokio::time::sleep(ms(after)).await;
        if addresses.is_empty() {
            Err(std::io::ErrorKind::NotFound.into())
        } else {
            Ok(addresses)
        }
    }

    fn can_witness(&self) -> bool {
        !self.captured
    }

    async fn witness(&self, _name: &QueryName, shape: QueryShape) -> Vec<Sighting> {
        let (count, sightings) = match shape {
            QueryShape::Standard => (&self.surveys, &self.survey),
            QueryShape::DualQuestion => (&self.evasions, &self.evasion),
        };
        count.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(ms(self.witness_after)).await;
        sightings.clone()
    }
}

/// A global and a mainland resolver, in the order the built-in ones
/// alternate.
fn pair(global: Reply, mainland: Reply) -> Script {
    Script::new([
        (Scope::Global, vec![global]),
        (Scope::Mainland, vec![mainland]),
    ])
}

fn contested(last: &[IpAddr]) -> Sighting {
    Sighting::Contested {
        last: last.to_vec(),
    }
}

fn consistent(answer: &[IpAddr]) -> Sighting {
    Sighting::Consistent(answer.to_vec())
}

async fn lookup_as(
    script: &Script,
    memory: &Memory,
    refresh: bool,
) -> (Result<Accepted, Failure>, Duration) {
    let started = Instant::now();
    let name = name("node.example.com");
    let outcome = resolve(script, memory, &name, refresh, started + BUDGET).await;
    (outcome, started.elapsed())
}

async fn lookup(script: &Script, memory: &Memory) -> (Result<Accepted, Failure>, Duration) {
    lookup_as(script, memory, false).await
}

fn accepted(addresses: &[IpAddr], ttl: Option<Duration>, source: Source) -> Accepted {
    Accepted {
        addresses: addresses.to_vec(),
        ttl,
        source,
    }
}

#[test]
fn the_fixture_addresses_lie_where_the_tests_assume() {
    for outside in [NODE, NODE_V6, ELSEWHERE, FORGED, FORGED_AGAIN, SYNTHESIZED] {
        assert!(!beyond_forgery(outside), "{outside}");
    }
    for inside in [DOMESTIC, PRIVATE, STAND_IN] {
        assert!(beyond_forgery(inside), "{inside}");
    }
    assert!(is_placeholder(STAND_IN));
}

#[test]
fn only_the_mainland_and_unrouted_networks_are_beyond_forgery() {
    for address in [
        "223.5.5.5",
        "2400:3200::1",
        "::ffff:223.5.5.5",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "198.18.0.1",
        "198.19.255.254",
        "fd00::1",
    ] {
        assert!(beyond_forgery(address.parse().unwrap()), "{address}");
    }
    for address in [
        "8.8.8.8",
        "172.32.0.1",
        "100.128.0.1",
        "198.17.255.255",
        "198.20.0.1",
        "2606:4700::1",
        "fe80::1",
    ] {
        assert!(!beyond_forgery(address.parse().unwrap()), "{address}");
    }
}

#[test]
fn only_the_benchmarking_range_holds_stand_in_addresses() {
    for address in ["198.18.0.0", "198.19.255.255", "::ffff:198.18.0.1"] {
        assert!(is_placeholder(address.parse().unwrap()), "{address}");
    }
    for address in ["198.17.255.255", "198.20.0.0", "10.0.0.1", "2001:db8::1"] {
        assert!(!is_placeholder(address.parse().unwrap()), "{address}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_global_answer_is_taken_at_once_and_nothing_unauthenticated_is_asked() {
    let script = pair(
        Reply::Addresses(80, vec![NODE, NODE_V6]),
        Reply::Addresses(10, vec![DOMESTIC]),
    );
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE, NODE_V6], Some(TTL), Source::Global)
    );
    assert_eq!(took, ms(80));
    assert_eq!(script.asked(), [(0, 0)]);
    assert!(script.system_asked().is_empty());
    assert_eq!(script.surveys(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_stalled_resolver_is_hedged_and_then_benched_for_longer_each_time() {
    let script = pair(Reply::Silent, Reply::Addresses(50, vec![DOMESTIC]));
    let memory = Memory::new();
    let domestic = accepted(&[DOMESTIC], Some(TTL), Source::Mainland);

    let (outcome, took) = lookup(&script, &memory).await;
    assert_eq!(outcome.unwrap(), domestic);
    assert_eq!(took, HEDGE_DELAY + ms(50));
    assert_eq!(script.asked(), [(0, 0), (1, 200)]);
    // An address inside the mainland is not the border filter's, so it
    // needs neither a verdict nor a second opinion.
    assert_eq!(script.surveys(), 0);
    assert!(script.system_asked().is_empty());

    // The resolver that stalled is left out, so the next lookup is fast.
    let (outcome, took) = lookup(&script, &memory).await;
    assert_eq!(outcome.unwrap(), domestic);
    assert_eq!(took, ms(50));
    assert_eq!(script.asked(), [(1, 250)]);

    // Its bench ends, it stalls again, and the next bench is twice as
    // long.
    tokio::time::sleep(BENCH_BASE).await;
    let (_, took) = lookup(&script, &memory).await;
    assert_eq!(took, HEDGE_DELAY + ms(50));
    assert_eq!(script.asked().first(), Some(&(0, 30_300)));
    tokio::time::sleep(BENCH_BASE).await;
    lookup(&script, &memory).await.0.unwrap();
    assert_eq!(script.asked().first().map(|(index, _)| *index), Some(1));
    tokio::time::sleep(BENCH_BASE).await;
    lookup(&script, &memory).await.0.unwrap();
    assert_eq!(script.asked().first().map(|(index, _)| *index), Some(0));
}

#[tokio::test(start_paused = true)]
async fn a_failed_resolver_is_followed_at_once_and_benched() {
    let script = pair(Reply::Broken(10), Reply::Addresses(30, vec![DOMESTIC]));
    let memory = Memory::new();
    let (outcome, took) = lookup(&script, &memory).await;
    assert_eq!(outcome.unwrap().source, Source::Mainland);
    assert_eq!(took, ms(40));
    assert_eq!(script.asked(), [(0, 0), (1, 10)]);

    lookup(&script, &memory).await.0.unwrap();
    assert_eq!(script.asked(), [(1, 40)]);
}

#[tokio::test(start_paused = true)]
async fn a_resolver_that_only_rejects_the_name_keeps_its_place() {
    let script = pair(Reply::Refused(10), Reply::Addresses(30, vec![DOMESTIC]));
    let memory = Memory::new();
    lookup(&script, &memory).await.0.unwrap();
    lookup(&script, &memory).await.0.unwrap();
    assert_eq!(script.asked(), [(0, 0), (1, 10), (0, 40), (1, 50)]);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_benched_by_a_lookup_that_nothing_answered() {
    // As when the network is down: every resolver fails, and so does the
    // platform's.
    let script = pair(Reply::Broken(10), Reply::Broken(10));
    let memory = Memory::new();
    let (outcome, took) = lookup(&script, &memory).await;
    let failure = outcome.unwrap_err();
    assert!(matches!(failure, Failure::Unanswered { .. }), "{failure}");
    assert_eq!(failure.kind(), std::io::ErrorKind::Other);
    let report = failure.to_string();
    for part in [
        "resolver-0: malformed DNS response",
        "resolver-1: malformed DNS response",
        "system: the platform resolver failed",
    ] {
        assert!(report.contains(part), "{report}");
    }
    // The platform resolver is asked as soon as the others are spent.
    assert_eq!(took, ms(30));
    assert_eq!(script.system_asked(), [20]);
    assert_eq!(script.asked(), [(0, 0), (1, 10)]);

    lookup(&script, &memory).await.0.unwrap_err();
    assert_eq!(script.asked(), [(0, 30), (1, 40)]);
}

#[tokio::test(start_paused = true)]
async fn at_most_four_resolvers_run_and_the_deadline_ends_the_lookup() {
    let script = Script::new((0..6).map(|index| {
        let scope = if index % 2 == 0 {
            Scope::Global
        } else {
            Scope::Mainland
        };
        (scope, vec![Reply::Silent])
    }))
    .system_never_answers();
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    let failure = outcome.unwrap_err();
    assert!(matches!(failure, Failure::Unanswered { .. }), "{failure}");
    assert_eq!(failure.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(took, BUDGET);
    assert_eq!(script.asked(), [(0, 0), (1, 200), (2, 400), (3, 600)]);
    assert_eq!(script.system_asked(), [600]);
}

#[tokio::test(start_paused = true)]
async fn a_mainland_answer_outside_the_mainland_waits_for_a_witness_to_second_it() {
    let script = pair(Reply::Silent, Reply::Addresses(50, vec![NODE, NODE_V6]))
        .survey(vec![consistent(&[NODE]), Sighting::Silent])
        .system_never_answers();
    let memory = Memory::new();
    let node = accepted(&[NODE, NODE_V6], Some(TTL), Source::Mainland);

    let (outcome, took) = lookup(&script, &memory).await;
    assert_eq!(outcome.unwrap(), node);
    // The answer arrives at 250 ms, and the witnesses report 300 ms on.
    assert_eq!(took, ms(550));
    assert_eq!(script.surveys(), 1);
    assert_eq!(script.evasions(), 0);
    // The platform resolver is asked alongside, for a second opinion.
    assert_eq!(script.system_asked(), [250]);

    // What the witnesses saw is remembered, so the next lookup neither
    // waits for them nor repeats the plaintext query.
    let (outcome, took) = lookup(&script, &memory).await;
    assert_eq!(outcome.unwrap(), node);
    assert_eq!(took, ms(50));
    assert_eq!(script.surveys(), 1);

    tokio::time::sleep(CLEAN_FOR).await;
    let (outcome, _) = lookup(&script, &memory).await;
    assert_eq!(outcome.unwrap(), node);
    assert_eq!(script.surveys(), 2);
}

#[tokio::test(start_paused = true)]
async fn the_platform_resolver_seconds_a_mainland_answer_when_no_witness_answers() {
    let script =
        pair(Reply::Silent, Reply::Addresses(50, vec![NODE])).system(20, &[ELSEWHERE, NODE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], Some(TTL), Source::Mainland)
    );
    // Not before the witnesses had their chance to show forged answers.
    assert_eq!(took, ms(550));
}

#[tokio::test(start_paused = true)]
async fn a_mainland_answer_is_used_alone_only_when_no_other_source_has_an_address() {
    // The platform resolver fails, and the witnesses are silent or know
    // no address for the name.
    for survey in [Sighting::Silent, consistent(&[])] {
        let alone = pair(Reply::Broken(10), Reply::Addresses(50, vec![NODE]))
            .survey(vec![survey, Sighting::Silent]);
        let (outcome, took) = lookup(&alone, &Memory::new()).await;
        assert_eq!(
            outcome.unwrap(),
            accepted(&[NODE], Some(TTL), Source::Mainland)
        );
        assert_eq!(took, ms(360));
    }

    // A witness with other addresses makes it one opinion of two, and
    // the one from inside the filter.
    let script = pair(Reply::Broken(10), Reply::Addresses(50, vec![NODE]))
        .survey(vec![consistent(&[ELSEWHERE]), Sighting::Silent]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    let failure = outcome.unwrap_err();
    assert!(matches!(failure, Failure::Unanswered { .. }), "{failure}");
    assert!(
        failure
            .to_string()
            .contains("resolver-1: answered with addresses outside the mainland"),
        "{failure}"
    );
    assert_eq!(took, ms(360));
}

#[tokio::test(start_paused = true)]
async fn a_platform_resolver_that_hangs_does_not_hold_back_a_mainland_answer() {
    // As behind a tunnel that is down: the platform resolver's query
    // enters the tunnel and nothing comes back. With the tunnel's own
    // DNS relay on the plaintext path, and without.
    for captured in [true, false] {
        let script = pair(Reply::Silent, Reply::Addresses(50, vec![NODE])).system_never_answers();
        let script = if captured { script.captured() } else { script };
        let (outcome, took) = lookup(&script, &Memory::new()).await;
        assert_eq!(
            outcome.unwrap(),
            accepted(&[NODE], Some(TTL), Source::Mainland)
        );
        // The answer arrives at 250 ms and waits for a second opinion.
        assert_eq!(took, ms(250) + PLATFORM_WAIT);
        assert_eq!(script.system_asked(), [250]);
        assert_eq!(script.surveys(), usize::from(!captured));
    }

    // Even then a witness that knows other addresses keeps it unused.
    let script = pair(Reply::Silent, Reply::Addresses(50, vec![NODE]))
        .survey(vec![consistent(&[ELSEWHERE]), Sighting::Silent])
        .system_never_answers();
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert!(matches!(outcome, Err(Failure::Unanswered { .. })));
    assert_eq!(took, BUDGET);
}

#[tokio::test(start_paused = true)]
async fn a_mainland_answer_that_arrives_late_is_used_at_the_deadline() {
    let script = Script::new([
        (Scope::Global, vec![Reply::Silent]),
        (Scope::Mainland, vec![Reply::Addresses(4000, vec![NODE])]),
    ])
    .captured()
    .system_never_answers();
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], Some(TTL), Source::Mainland)
    );
    assert_eq!(took, BUDGET);
}

#[tokio::test(start_paused = true)]
async fn a_stand_in_address_from_a_tunnel_does_not_outvote_a_mainland_answer() {
    // A TUN on this machine in fake-IP mode: the platform resolver gets
    // a stand-in for any name, and plaintext queries get the TUN's relay.
    let script = pair(Reply::Silent, Reply::Addresses(50, vec![NODE]))
        .captured()
        .system(20, &[STAND_IN]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], Some(TTL), Source::Mainland)
    );
    assert_eq!(took, ms(270));

    // With a real address beside it the platform resolver has an
    // opinion, and it is not the mainland resolver's.
    let script = pair(Reply::Silent, Reply::Addresses(50, vec![FORGED]))
        .captured()
        .system(20, &[STAND_IN, NODE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[STAND_IN, NODE], None, Source::System)
    );
    assert_eq!(took, SYSTEM_AFTER);
}

#[tokio::test(start_paused = true)]
async fn a_stand_in_address_is_the_answer_when_no_authenticated_resolver_has_one() {
    // No worse than the platform resolver alone would be, and without a
    // verdict: nothing on the path forges an address no network routes.
    let script = pair(Reply::Broken(10), Reply::Broken(10)).system(20, &[STAND_IN]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[STAND_IN], None, Source::System)
    );
    assert_eq!(took, ms(40));
    assert_eq!(script.surveys(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_mainland_answer_the_platform_resolver_contradicts_gives_way_to_it() {
    // A client outside the mainland whose network blocks the global
    // resolvers: the mainland resolver's cache holds the border filter's
    // forgery, which nothing on this client's own path shows.
    let script = pair(Reply::Silent, Reply::Addresses(50, vec![FORGED]))
        .survey(vec![consistent(&[NODE]), Sighting::Silent])
        .system(20, &[NODE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(outcome.unwrap(), accepted(&[NODE], None, Source::System));
    // The platform resolver's answer stands once the authenticated
    // resolvers have had their head start.
    assert_eq!(took, SYSTEM_AFTER);
}

#[tokio::test(start_paused = true)]
async fn forged_answers_on_the_path_fail_the_lookup_rather_than_being_used() {
    let script = pair(Reply::Broken(10), Reply::Addresses(50, vec![FORGED]))
        .survey(vec![contested(&[NODE]), Sighting::Silent])
        .system(20, &[FORGED_AGAIN]);
    let memory = Memory::new();
    let (outcome, took) = lookup(&script, &memory).await;
    let failure = outcome.unwrap_err();
    assert!(matches!(failure, Failure::Forged { .. }), "{failure}");
    assert_eq!(failure.kind(), std::io::ErrorKind::Other);
    assert!(
        failure.to_string().starts_with("forged DNS answers"),
        "{failure}"
    );
    // 60 ms for the answer, 300 ms for the witnesses, and 300 ms more for
    // the two-question query that the forgeries call for.
    assert_eq!(took, ms(660));
    assert_eq!((script.surveys(), script.evasions()), (1, 1));

    // The verdict is remembered, briefly: the next lookup goes straight
    // to the two-question query.
    let (outcome, took) = lookup(&script, &memory).await;
    assert!(matches!(outcome, Err(Failure::Forged { .. })));
    assert_eq!(took, ms(360));
    assert_eq!((script.surveys(), script.evasions()), (1, 2));

    tokio::time::sleep(INJECTED_FOR).await;
    lookup(&script, &memory).await.0.unwrap_err();
    assert_eq!(script.surveys(), 2);
}

#[tokio::test(start_paused = true)]
async fn the_two_question_answer_is_used_when_the_trailing_response_agrees() {
    let script = pair(Reply::Broken(10), Reply::Addresses(50, vec![FORGED]))
        .survey(vec![contested(&[NODE, ELSEWHERE]), Sighting::Silent])
        .evasion(vec![consistent(&[NODE, NODE_V6]), Sighting::Silent])
        .system(20, &[FORGED_AGAIN]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], None, Source::Corroborated)
    );
    assert_eq!(took, ms(660));
}

#[tokio::test(start_paused = true)]
async fn a_two_question_answer_that_nothing_confirms_is_not_used() {
    // The injectors could answer this shape too, and alone.
    let script = pair(Reply::Broken(10), Reply::Addresses(50, vec![FORGED]))
        .survey(vec![contested(&[NODE]), Sighting::Silent])
        .evasion(vec![consistent(&[FORGED_AGAIN]), Sighting::Silent]);
    let (outcome, _) = lookup(&script, &Memory::new()).await;
    assert!(matches!(outcome, Err(Failure::Forged { .. })));
}

#[tokio::test(start_paused = true)]
async fn a_contested_two_question_exchange_discredits_that_query_shape() {
    let script = pair(Reply::Broken(10), Reply::Addresses(50, vec![FORGED]))
        .survey(vec![contested(&[NODE]), Sighting::Silent])
        .evasion(vec![consistent(&[NODE]), contested(&[NODE])]);
    let (outcome, _) = lookup(&script, &Memory::new()).await;
    assert!(matches!(outcome, Err(Failure::Forged { .. })));
}

#[tokio::test(start_paused = true)]
async fn an_answer_the_trailing_response_confirms_needs_no_two_question_query() {
    // From a mainland resolver.
    let script = pair(Reply::Broken(10), Reply::Addresses(50, vec![NODE, NODE_V6]))
        .survey(vec![contested(&[NODE]), contested(&[ELSEWHERE])]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    // Only the address both carry: the query was for IPv4 alone.
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], None, Source::Corroborated)
    );
    assert_eq!(took, ms(360));
    assert_eq!(script.evasions(), 0);

    // From the platform resolver.
    let script = pair(Reply::Broken(10), Reply::Broken(10))
        .survey(vec![contested(&[NODE]), Sighting::Silent])
        .system(20, &[FORGED, NODE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], None, Source::Corroborated)
    );
    assert_eq!(took, ms(340));
    assert_eq!(script.evasions(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_global_answer_stands_whatever_the_path_shows() {
    let script = pair(
        Reply::Addresses(900, vec![NODE]),
        Reply::Addresses(50, vec![FORGED]),
    )
    .survey(vec![contested(&[ELSEWHERE]), Sighting::Silent]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], Some(TTL), Source::Global)
    );
    assert_eq!(took, ms(900));
}

#[tokio::test(start_paused = true)]
async fn an_address_inside_the_mainland_stands_whatever_the_path_shows() {
    let script = Script::new([
        (Scope::Mainland, vec![Reply::Addresses(50, vec![FORGED])]),
        (Scope::Mainland, vec![Reply::Addresses(400, vec![DOMESTIC])]),
    ])
    .survey(vec![contested(&[ELSEWHERE]), Sighting::Silent]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[DOMESTIC], Some(TTL), Source::Mainland)
    );
    // The second resolver is asked as soon as the first has answered.
    assert_eq!(took, ms(450));
    assert_eq!(script.asked(), [(0, 0), (1, 50)]);
}

#[tokio::test(start_paused = true)]
async fn forged_answers_recall_benched_resolvers_and_lift_the_cap() {
    let script = Script::new([
        (
            Scope::Global,
            vec![Reply::Silent, Reply::Addresses(40, vec![NODE])],
        ),
        (
            Scope::Mainland,
            vec![
                Reply::Addresses(50, vec![DOMESTIC]),
                Reply::Addresses(50, vec![FORGED]),
            ],
        ),
        (Scope::Mainland, vec![Reply::Silent]),
        (Scope::Mainland, vec![Reply::Silent]),
        (Scope::Mainland, vec![Reply::Silent]),
        (Scope::Mainland, vec![Reply::Silent]),
        (Scope::Mainland, vec![Reply::Silent]),
    ])
    .survey(vec![contested(&[ELSEWHERE]), Sighting::Silent]);
    let memory = Memory::new();
    lookup(&script, &memory).await.0.unwrap();
    assert_eq!(script.asked(), [(0, 0), (1, 200)]);

    let (outcome, took) = lookup(&script, &memory).await;
    assert_eq!(outcome.unwrap().source, Source::Global);
    // The forged answer at 50 ms, the verdict 300 ms later, and the
    // recalled resolver's answer 40 ms after that. Until the verdict
    // resolvers start one hedge apart; with it, all that are left start
    // together.
    assert_eq!(took, ms(390));
    assert_eq!(
        script.asked(),
        [
            (1, 250),
            (2, 300),
            (3, 500),
            (4, 600),
            (5, 600),
            (6, 600),
            (0, 600)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn the_platform_resolver_answers_when_no_authenticated_one_does() {
    // Outside the mainland the answer needs the path judged first.
    let script = pair(Reply::Broken(10), Reply::Broken(10))
        .survey(vec![consistent(&[ELSEWHERE]), Sighting::Silent])
        .system(30, &[NODE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(outcome.unwrap(), accepted(&[NODE], None, Source::System));
    assert_eq!(took, ms(350));
    assert_eq!(script.system_asked(), [20]);

    // A path nothing can be seen on judges nothing.
    let script = pair(Reply::Broken(10), Reply::Broken(10)).system(30, &[NODE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(outcome.unwrap(), accepted(&[NODE], None, Source::System));
    assert_eq!(took, ms(350));

    // Addresses the border filter never forges need no judgement.
    for address in [DOMESTIC, PRIVATE] {
        let script = pair(Reply::Broken(10), Reply::Broken(10)).system(30, &[address]);
        let (outcome, took) = lookup(&script, &Memory::new()).await;
        assert_eq!(outcome.unwrap(), accepted(&[address], None, Source::System));
        assert_eq!(took, ms(50));
        assert_eq!(script.surveys(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn the_platform_resolver_waits_for_the_authenticated_head_start() {
    let script = pair(Reply::Silent, Reply::Silent).system(50, &[DOMESTIC]);
    let memory = Memory::new();
    let (outcome, took) = lookup(&script, &memory).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[DOMESTIC], None, Source::System)
    );
    assert_eq!(took, SYSTEM_AFTER + ms(50));
    assert_eq!(script.system_asked(), [600]);

    // Both resolvers stalled while something else answered, so both sit
    // out and the platform resolver is asked without the wait.
    let (outcome, took) = lookup(&script, &memory).await;
    assert_eq!(outcome.unwrap().source, Source::System);
    assert_eq!(took, ms(50));
    assert_eq!(script.asked(), [(0, 0), (1, 200)]);
}

#[tokio::test(start_paused = true)]
async fn a_captured_plaintext_path_is_not_asked_for_a_verdict() {
    let script = pair(Reply::Broken(10), Reply::Addresses(50, vec![NODE]))
        .captured()
        .system(20, &[NODE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], Some(TTL), Source::Mainland)
    );
    assert_eq!(took, ms(80));

    let script = pair(Reply::Broken(10), Reply::Broken(10))
        .captured()
        .system(30, &[NODE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(outcome.unwrap(), accepted(&[NODE], None, Source::System));
    assert_eq!(took, ms(50));
    assert_eq!((script.surveys(), script.evasions()), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_name_the_public_dns_lacks_fails_early_and_discredits_mainland_answers() {
    let script = pair(Reply::Missing(50), Reply::Addresses(10, vec![FORGED]));
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    let failure = outcome.unwrap_err();
    assert!(matches!(failure, Failure::Missing), "{failure}");
    assert_eq!(failure.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(took, ms(60));
    assert_eq!(script.system_asked(), [50]);
    assert_eq!(script.surveys(), 0);

    // A name only this network's resolver knows is still found.
    let script = pair(Reply::Missing(50), Reply::Silent).system(10, &[PRIVATE]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(outcome.unwrap(), accepted(&[PRIVATE], None, Source::System));
    assert_eq!(took, ms(60));
}

#[tokio::test(start_paused = true)]
async fn a_mainland_resolver_that_lacks_the_name_does_not_end_the_lookup() {
    let script = Script::new([
        (Scope::Mainland, vec![Reply::Missing(30)]),
        (Scope::Global, vec![Reply::Addresses(100, vec![NODE])]),
    ]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert_eq!(outcome.unwrap().source, Source::Global);
    assert_eq!(took, ms(130));
    assert_eq!(script.asked(), [(0, 0), (1, 30)]);

    let script = Script::new([
        (Scope::Mainland, vec![Reply::Missing(30)]),
        (Scope::Global, vec![Reply::Broken(10)]),
    ]);
    let (outcome, took) = lookup(&script, &Memory::new()).await;
    assert!(matches!(outcome, Err(Failure::Missing)));
    assert_eq!(took, ms(40));
}

#[tokio::test(start_paused = true)]
async fn a_failed_connection_asks_everyone_again_and_adds_the_platform_addresses() {
    let script = Script::new([
        (
            Scope::Global,
            vec![Reply::Silent, Reply::Addresses(50, vec![NODE])],
        ),
        (Scope::Mainland, vec![Reply::Addresses(50, vec![DOMESTIC])]),
    ])
    .survey(vec![consistent(&[NODE]), Sighting::Silent])
    .system(20, &[NODE, SYNTHESIZED]);
    let memory = Memory::new();
    lookup(&script, &memory).await.0.unwrap();
    assert_eq!(script.asked(), [(0, 0), (1, 200)]);

    let (outcome, took) = lookup_as(&script, &memory, true).await;
    // No record TTL covers the platform resolver's part.
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE, SYNTHESIZED], None, Source::Global)
    );
    // The benched resolver is asked first, and the platform resolver
    // with it. Its extra address waits 300 ms for the witnesses.
    assert_eq!(script.asked(), [(0, 250)]);
    assert_eq!(script.system_asked(), [250]);
    assert_eq!(took, ms(320));
}

#[tokio::test(start_paused = true)]
async fn platform_addresses_join_a_refreshed_answer_only_as_far_as_they_are_confirmed() {
    let script = pair(Reply::Addresses(50, vec![NODE]), Reply::Silent)
        .survey(vec![contested(&[ELSEWHERE]), Sighting::Silent])
        .system(20, &[FORGED, ELSEWHERE, DOMESTIC]);
    let (outcome, took) = lookup_as(&script, &Memory::new(), true).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE, ELSEWHERE, DOMESTIC], None, Source::Global)
    );
    assert_eq!(took, ms(320));
}

#[tokio::test(start_paused = true)]
async fn a_refreshed_answer_does_not_wait_long_for_the_platform_resolver() {
    let slow = pair(Reply::Addresses(50, vec![NODE]), Reply::Silent).system_never_answers();
    let (outcome, took) = lookup_as(&slow, &Memory::new(), true).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], Some(TTL), Source::Global)
    );
    assert_eq!(took, ms(50) + PLATFORM_WAIT);

    let failing = pair(Reply::Addresses(50, vec![NODE]), Reply::Silent);
    let (outcome, took) = lookup_as(&failing, &Memory::new(), true).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], Some(TTL), Source::Global)
    );
    assert_eq!(took, ms(50));

    // Nor for a verdict on addresses it already has.
    let same = pair(Reply::Addresses(50, vec![NODE]), Reply::Silent).system(20, &[NODE]);
    let (outcome, took) = lookup_as(&same, &Memory::new(), true).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], Some(TTL), Source::Global)
    );
    assert_eq!(took, ms(50));
}

#[tokio::test(start_paused = true)]
async fn a_refresh_judges_the_path_again() {
    let script = pair(Reply::Broken(10), Reply::Addresses(50, vec![NODE]))
        .survey(vec![consistent(&[NODE]), Sighting::Silent]);
    let memory = Memory::new();
    lookup(&script, &memory).await.0.unwrap();
    lookup(&script, &memory).await.0.unwrap();
    assert_eq!(script.surveys(), 1);
    lookup_as(&script, &memory, true).await.0.unwrap();
    assert_eq!(script.surveys(), 2);
}

#[test]
fn one_contested_exchange_outweighs_any_number_of_quiet_ones() {
    assert_eq!(judge(Vec::new()), Verdict::Unobserved);
    assert_eq!(
        judge(vec![Sighting::Silent, Sighting::Silent]),
        Verdict::Unobserved
    );
    assert_eq!(
        judge(vec![consistent(&[NODE]), consistent(&[ELSEWHERE, NODE])]),
        Verdict::Clean {
            seen: vec![NODE, ELSEWHERE]
        }
    );
    assert_eq!(
        judge(vec![consistent(&[]), Sighting::Silent]),
        Verdict::Clean { seen: Vec::new() }
    );
    assert_eq!(
        judge(vec![consistent(&[STAND_IN]), consistent(&[STAND_IN, NODE])]),
        Verdict::Clean { seen: vec![NODE] }
    );
    let unroutable = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    assert_eq!(
        judge(vec![
            consistent(&[FORGED]),
            contested(&[NODE, unroutable]),
            contested(&[ELSEWHERE, NODE]),
        ]),
        Verdict::Injected {
            held: vec![NODE, ELSEWHERE]
        }
    );
}

#[test]
fn two_question_answers_count_only_if_no_exchange_was_contested() {
    assert_eq!(
        uncontested(vec![
            consistent(&[NODE]),
            Sighting::Silent,
            consistent(&[NODE, ELSEWHERE])
        ]),
        [NODE, ELSEWHERE]
    );
    assert!(uncontested(vec![consistent(&[NODE]), contested(&[NODE])]).is_empty());
    assert!(uncontested(vec![Sighting::Silent]).is_empty());
}

#[tokio::test(start_paused = true)]
async fn benches_double_up_to_a_cap_and_an_answer_clears_them() {
    let memory = Memory::new();
    let benched = |now| memory.launch_order(2, now, false).1;
    let start = Instant::now();
    assert!(benched(start).is_empty());

    let mut now = start;
    for expected in [30, 60, 120, 240, 480, 600, 600] {
        memory.penalize(1, now);
        let bench = Duration::from_secs(expected);
        assert_eq!(benched(now + bench - ms(1)), [1]);
        assert!(benched(now + bench).is_empty());
        now += bench;
    }
    assert_eq!(
        memory.launch_order(2, now - ms(1), true),
        (VecDeque::from([0, 1]), Vec::new())
    );

    memory.penalize(1, now);
    memory.reward(1);
    assert!(benched(now).is_empty());
    memory.penalize(1, now);
    assert!(benched(now + BENCH_BASE).is_empty());
}

#[tokio::test(start_paused = true)]
async fn warnings_of_one_kind_are_spaced_out() {
    let memory = Memory::new();
    let start = Instant::now();
    assert!(memory.due(Notice::Injected, start));
    assert!(!memory.due(Notice::Injected, start + NOTICE_EVERY - ms(1)));
    assert!(memory.due(Notice::SystemFallback, start));
    assert!(memory.due(Notice::Injected, start + NOTICE_EVERY));
}

fn no_system(_host: String) -> BoxFuture<'static, std::io::Result<Vec<IpAddr>>> {
    Box::pin(async { Err(std::io::ErrorKind::NotFound.into()) })
}

#[test]
fn the_built_in_resolvers_alternate_and_never_show_a_path() {
    let network = Network::builtin(no_system);
    let scopes: Vec<_> = network
        .resolvers()
        .iter()
        .map(|resolver| resolver.scope)
        .collect();
    assert_eq!(
        scopes,
        [Scope::Global, Scope::Mainland].repeat(ENCRYPTED_PRESET.len())
    );
    let labels: Vec<_> = network
        .resolvers()
        .iter()
        .map(|resolver| resolver.label.as_ref())
        .collect();
    assert_eq!(
        labels,
        [
            "https://1.1.1.1",
            "https://223.5.5.5",
            "https://8.8.8.8",
            "https://1.12.12.12",
            "https://[2606:4700:4700::1111]",
            "https://223.6.6.6",
            "https://[2001:4860:4860::8888]",
            "https://120.53.53.53",
        ]
    );
    // Every built-in resolver is named by address, so that reaching it
    // needs no lookup of its own, and every mainland one is in the
    // mainland.
    for (resolver, described) in network.resolvers.iter().zip(network.resolvers()) {
        let Resolver::Https(url) = resolver else {
            panic!("{resolver} is not a DNS-over-HTTPS resolver");
        };
        let address: IpAddr = match url.host().unwrap() {
            url::Host::Ipv4(address) => address.into(),
            url::Host::Ipv6(address) => address.into(),
            url::Host::Domain(domain) => panic!("{domain} needs a lookup"),
        };
        assert_eq!(
            is_china_ip(address),
            described.scope == Scope::Mainland,
            "{address}"
        );
    }
    assert!(WITNESSES.iter().all(|witness| !is_china_ip(witness.ip())));
}

/// A witness on loopback: a standard query draws a forged response and
/// then the real one, and a two-question query the real one alone.
async fn injected_witness() -> SocketAddr {
    udp::tests::fake_server(|_, request| {
        let real = addresses_reply_to(request, &[NODE]);
        if Message::from_vec(request).unwrap().queries.len() == 2 {
            vec![real]
        } else {
            vec![addresses_reply_to(request, &[FORGED]), real]
        }
    })
    .await
}

#[tokio::test]
async fn the_network_backend_asks_over_https_and_watches_both_query_shapes() {
    let resolver = doh::tests::fake_server(Arc::new(|request: &[u8]| {
        doh::tests::dns_response(addresses_reply_to(request, &[NODE]))
    }))
    .await;
    let network = Network::new(
        vec![(Resolver::Https(doh::tests::url(resolver)), Scope::Mainland)],
        vec![injected_witness().await],
        udp::tests::brief(),
        || Ok(doh::tests::trusting_client()),
        no_system,
        || false,
    );
    let name = name("node.example.com");
    assert_eq!(
        network.resolvers()[0].label.as_ref(),
        format!("https://{resolver}")
    );
    assert!(network.can_witness());
    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        network.ask(0, &name, deadline).await.unwrap(),
        Resolution::Addresses { addresses, .. } if addresses == [NODE]
    ));
    assert_eq!(
        network.witness(&name, QueryShape::Standard).await,
        [contested(&[NODE])]
    );
    assert_eq!(
        network.witness(&name, QueryShape::DualQuestion).await,
        [consistent(&[NODE])]
    );
}

#[tokio::test]
async fn a_forged_cache_entry_is_replaced_by_what_the_evading_query_and_the_race_agree_on() {
    // The whole cascade over loopback sockets: the only reachable
    // resolver is a mainland one whose cache holds a forgery, and the
    // path to the witnesses races forged responses against real ones.
    let poisoned = doh::tests::fake_server(Arc::new(|request: &[u8]| {
        doh::tests::dns_response(addresses_reply_to(request, &[FORGED]))
    }))
    .await;
    let network = Network::new(
        vec![(Resolver::Https(doh::tests::url(poisoned)), Scope::Mainland)],
        vec![injected_witness().await],
        udp::tests::brief(),
        || Ok(doh::tests::trusting_client()),
        no_system,
        || false,
    );
    let name = name("node.example.com");
    let deadline = Instant::now() + Duration::from_secs(5);
    let outcome = resolve(&network, &Memory::new(), &name, false, deadline).await;
    assert_eq!(
        outcome.unwrap(),
        accepted(&[NODE], None, Source::Corroborated)
    );
}
