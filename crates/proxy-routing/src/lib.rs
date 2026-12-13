//! Per-website routes the user chose, independent of the default upstream.
//!
//! Each new TCP stream matches one immutable snapshot before it opens its
//! outbound connection, so an edit affects later connections only.
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod check;
mod flow;
mod runtime;
mod scheduler;

use arc_swap::ArcSwap;
pub use check::CheckError;
pub use flow::HopFlow;
use parking_lot::Mutex;
use proxy_core::upstream::UpstreamAddress;
pub use proxy_route_policy::*;
pub use runtime::{
    Decision, GraphActivity, GraphSession, Health, Outcome, ProbeError, ProbeEvent, ProbeReceipt,
    ProbeRequest, Reachability, RoutePreview, SchedulerStatus, Source,
};
use runtime::{Profile, Runtime};
use serde::{Deserialize, Serialize};
use snafu::{ResultExt, Snafu};

/// Most rules one profile holds.
pub const MAX_RULES: usize = 256;
/// A rules file is refused before decoding when it is larger than this.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

const _: () = assert!(
    MAX_FILE_BYTES as usize >= MAX_RULES * 1024,
    "a full rule set, at under 1 KiB per rule, must fit in the file limit",
);

/// What a matching connection does instead of following the default route.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Target {
    Direct,
    Graph {
        graph_id: GraphId,
    },
    /// The endpoint is pinned when the rule is saved, so a later catalogue
    /// change does not silently move the website to another address.
    Node {
        node_id: NodeId,
        #[serde(flatten)]
        endpoint: UpstreamAddress,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub site: Site,
    pub target: Target,
}

/// Pinned during editing. A later catalogue refresh cannot reroute traffic.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Hop {
    pub node_id: NodeId,
    #[serde(flatten)]
    pub endpoint: UpstreamAddress,
}

impl Hop {
    fn same_endpoint(&self, other: &Self) -> bool {
        let a = &self.endpoint;
        let b = &other.endpoint;
        a.port == b.port
            && a.carrier == b.carrier
            && a.host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(b.host.trim_end_matches('.'))
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Graph {
    pub id: GraphId,
    pub name: String,
    pub chain: Vec<Hop>,
    pub connect_timeout_ms: u64,
}

pub const MAX_GRAPHS: usize = 64;
pub const MAX_HOPS: usize = 8;

/// Website matches and referenced graphs are published as one immutable version.
/// Profiles containing only the original rules retain their JSON shape.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRuleSet")]
pub struct RuleSet {
    rules: Vec<Rule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    graphs: Vec<Graph>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_graph: Option<GraphId>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    graphs_paused: bool,
    #[serde(skip_serializing_if = "ProbePolicy::is_default")]
    scheduler: ProbePolicy,
    #[serde(skip)]
    priority: Vec<usize>,
    // Persist forward-compatible file metadata without exposing it through APIs.
    #[serde(skip)]
    extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawRuleSet {
    rules: Vec<Rule>,
    graphs: Vec<Graph>,
    default_graph: Option<GraphId>,
    graphs_paused: bool,
    scheduler: ProbePolicy,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Snafu)]
pub enum InvalidRuleSet {
    #[snafu(display("A profile holds at most {MAX_RULES} website rules"))]
    TooMany,
    #[snafu(display("{site} has more than one rule"))]
    Duplicate { site: Site },
    #[snafu(display("Invalid graph, duplicate endpoint, or route limit exceeded"))]
    InvalidGraph,
    #[snafu(display("The route graph does not exist"))]
    UnknownGraph,
    #[snafu(display("Change the default and detach website rules before deleting this graph"))]
    RouteInUse,
    #[snafu(display("Invalid background probe schedule"))]
    InvalidPolicy,
}

impl TryFrom<RawRuleSet> for RuleSet {
    type Error = InvalidRuleSet;

    fn try_from(
        RawRuleSet {
            mut rules,
            graphs,
            default_graph,
            graphs_paused,
            scheduler,
            extra,
        }: RawRuleSet,
    ) -> Result<Self, InvalidRuleSet> {
        if rules.len() > MAX_RULES {
            return TooManySnafu.fail();
        }
        rules.sort_by(|a, b| a.site.cmp(&b.site));
        if let Some(pair) = rules.windows(2).find(|pair| pair[0].site == pair[1].site) {
            return DuplicateSnafu {
                site: pair[0].site.clone(),
            }
            .fail();
        }
        let mut profile = Self {
            rules,
            graphs,
            default_graph,
            graphs_paused,
            scheduler,
            extra,
            priority: vec![],
        };
        profile.validate()?;
        profile.compile();
        Ok(profile)
    }
}

impl RuleSet {
    pub fn graphs(&self) -> &[Graph] {
        &self.graphs
    }

    pub fn default_graph(&self) -> Option<&GraphId> {
        self.default_graph.as_ref()
    }

    /// Pausing graphs restores the reserved DNS policy. Other graph
    /// destinations still need the explicit single-node override.
    fn default_for_port(&self, port: u16) -> Option<&GraphId> {
        if port == 53 && self.graphs_paused() {
            None
        } else {
            self.default_graph()
        }
    }

    /// Use the selected upstream for graph destinations, retaining all bindings.
    pub fn graphs_paused(&self) -> bool {
        self.graphs_paused
    }

    pub fn scheduler(&self) -> ProbePolicy {
        self.scheduler
    }

    fn validate(&self) -> Result<(), InvalidRuleSet> {
        if !self.scheduler.is_valid() {
            return InvalidPolicySnafu.fail();
        }
        if self.graphs.len() > MAX_GRAPHS {
            return InvalidGraphSnafu.fail();
        }
        let mut ids = HashSet::new();
        for graph in &self.graphs {
            if !ids.insert(&graph.id)
                || graph.name.trim().is_empty()
                || graph.name.len() > 256
                || graph.name.contains(char::is_control)
                || !(1..=MAX_HOPS).contains(&graph.chain.len())
                || !(100..=10_000).contains(&graph.connect_timeout_ms)
            {
                return InvalidGraphSnafu.fail();
            }
            // At most eight entries. Comparing the short prefix avoids
            // allocating normalized host strings and a set for every graph.
            for (index, hop) in graph.chain.iter().enumerate() {
                let endpoint = &hop.endpoint;
                let host = endpoint.host.trim_end_matches('.');
                if host.len() > 253
                    || host.is_empty()
                    || endpoint.port == 0
                    || graph
                        .chain
                        .iter()
                        .take(index)
                        .any(|other| hop.same_endpoint(other))
                {
                    return InvalidGraphSnafu.fail();
                }
            }
        }
        if self
            .default_graph
            .as_ref()
            .is_some_and(|id| !ids.contains(id))
            || self
                .rules
                .iter()
                .any(|r| matches!(&r.target, Target::Graph { graph_id } if !ids.contains(graph_id)))
        {
            return UnknownGraphSnafu.fail();
        }
        Ok(())
    }

    fn compile(&mut self) {
        self.priority = (0..self.rules.len()).collect();
        self.priority
            .sort_unstable_by_key(|&i| std::cmp::Reverse(self.rules[i].site.specificity()));
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// The most specific website rule, excluding protected DNS.
    pub fn resolve(&self, host: &str, port: u16) -> Option<&Target> {
        self.matching_rule(host, port).map(|r| &r.target)
    }

    fn matching_rule(&self, host: &str, port: u16) -> Option<&Rule> {
        // A shared resolver can serve both captured and excluded processes.
        // Never let a website rule redirect its queries or make them direct.
        if port == 53 || self.rules.is_empty() {
            return None;
        }
        let host = normalize_host(host)?;
        self.priority
            .iter()
            .map(|&i| &self.rules[i])
            .find(|rule| rule.site.matches(&host, port))
    }

    fn set(&mut self, rule: Rule) -> Result<(), InvalidRuleSet> {
        match self.rules.binary_search_by(|r| r.site.cmp(&rule.site)) {
            Ok(index) => self.rules[index] = rule,
            Err(_) if self.rules.len() >= MAX_RULES => return TooManySnafu.fail(),
            Err(index) => self.rules.insert(index, rule),
        }
        self.compile();
        Ok(())
    }

    fn remove(&mut self, site: &Site) {
        self.rules.retain(|rule| rule.site != *site);
        self.compile();
    }
}

#[derive(Debug, Snafu)]
pub enum RulesError {
    #[snafu(display("Could not read website rules from {}", path.display()))]
    Read { path: PathBuf, source: io::Error },
    #[snafu(display("{} exceeds the website rules size limit", path.display()))]
    TooLarge { path: PathBuf },
    #[snafu(display("Website rules in {} are malformed", path.display()))]
    Decode {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[snafu(display("Could not save website rules to {}", path.display()))]
    Write { path: PathBuf, source: io::Error },
    #[snafu(transparent)]
    Invalid { source: InvalidRuleSet },
}

/// A profile's rules file and the snapshot that new connections match.
///
/// This process owns the file while the store is open: edits start from the
/// published snapshot and replace the file atomically before publishing.
#[derive(Debug)]
pub struct SiteRules {
    path: PathBuf,
    current: ArcSwap<Profile>,
    runtime: Arc<Runtime>,
    /// Serializes edits so each one starts from the previous result.
    edits: Mutex<()>,
}

impl SiteRules {
    /// Load the rules at `path`; a missing file is an empty rule set.
    pub fn open(path: PathBuf) -> Result<Self, RulesError> {
        let rules = read(&path)?;
        Ok(Self {
            path,
            current: ArcSwap::from_pointee(Profile::new(Arc::new(rules), None, &[])),
            runtime: Arc::default(),
            edits: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn snapshot(&self) -> Arc<RuleSet> {
        self.current.load().config.clone()
    }

    pub fn resolve(&self, host: &str, port: u16) -> Option<Target> {
        self.current.load().config.resolve(host, port).cloned()
    }

    /// Add or replace the rule for its site. Blocks on file I/O.
    pub fn set(&self, rule: Rule) -> Result<Arc<RuleSet>, RulesError> {
        self.replace(None, rule)
    }

    /// Replace `previous` (when different from `rule.site`) and save `rule` in
    /// one atomic update. Blocks on file I/O.
    pub fn replace(&self, previous: Option<&Site>, rule: Rule) -> Result<Arc<RuleSet>, RulesError> {
        self.edit(|rules| {
            if let Some(previous) = previous
                && previous != &rule.site
            {
                rules.remove(previous);
            }
            rules.set(rule)
        })
    }

    /// Remove the rule for `site`, if there is one. Blocks on file I/O.
    pub fn remove(&self, site: &Site) -> Result<Arc<RuleSet>, RulesError> {
        self.edit(|rules| {
            rules.remove(site);
            Ok(())
        })
    }

    pub fn set_graph(&self, graph: Graph, make_default: bool) -> Result<Arc<RuleSet>, RulesError> {
        self.edit(|config| {
            if make_default {
                config.default_graph = Some(graph.id.clone());
            }
            if let Some(previous) = config.graphs.iter_mut().find(|g| g.id == graph.id) {
                *previous = graph;
            } else {
                config.graphs.push(graph);
            }
            Ok(())
        })
    }

    pub fn set_default(&self, id: Option<GraphId>) -> Result<Arc<RuleSet>, RulesError> {
        self.edit(|config| {
            config.default_graph = id;
            Ok(())
        })
    }

    /// Temporarily replace both default and site-specific graphs for new streams.
    pub fn set_graphs_paused(&self, paused: bool) -> Result<Arc<RuleSet>, RulesError> {
        self.edit(|config| {
            config.graphs_paused = paused;
            Ok(())
        })
    }

    /// Edit the latest chain under the writer lock. An existing endpoint can
    /// move even in a full graph, but a new one must never evict a fallback.
    pub fn promote_graph_node(
        &self,
        id: &GraphId,
        node: Hop,
        resume: bool,
    ) -> Result<Arc<RuleSet>, RulesError> {
        self.edit(|config| {
            let graph = config
                .graphs
                .iter_mut()
                .find(|g| &g.id == id)
                .ok_or(InvalidRuleSet::UnknownGraph)?;
            graph.chain.retain(|hop| !node.same_endpoint(hop));
            graph.chain.insert(0, node);
            if resume {
                config.graphs_paused = false;
            }
            Ok(())
        })
    }

    pub fn delete_graph(&self, id: &GraphId) -> Result<Arc<RuleSet>, RulesError> {
        self.edit(|config| {
            if config.default_graph.as_ref() == Some(id)
                || config
                    .rules
                    .iter()
                    .any(|r| matches!(&r.target, Target::Graph { graph_id } if graph_id == id))
            {
                return RouteInUseSnafu.fail();
            }
            let index = config
                .graphs
                .iter()
                .position(|g| &g.id == id)
                .ok_or(InvalidRuleSet::UnknownGraph)?;
            config.graphs.remove(index);
            Ok(())
        })
    }

    /// Patches must read the current policy under the same lock as the write.
    pub fn update_scheduler(
        &self,
        edit: impl FnOnce(&mut ProbePolicy),
    ) -> Result<Arc<RuleSet>, RulesError> {
        self.edit(|config| {
            edit(&mut config.scheduler);
            Ok(())
        })
    }

    fn edit(
        &self,
        change: impl FnOnce(&mut RuleSet) -> Result<(), InvalidRuleSet>,
    ) -> Result<Arc<RuleSet>, RulesError> {
        let _edit = self.edits.lock();
        let previous = self.current.load_full();
        let mut rules = (*previous.config).clone();
        change(&mut rules)?;
        // A new binding made later must not inherit an invisible pause.
        if rules.graphs_paused
            && rules.default_graph.is_none()
            && !rules
                .rules
                .iter()
                .any(|r| matches!(r.target, Target::Graph { .. }))
        {
            rules.graphs_paused = false;
        }
        if rules == *previous.config {
            return Ok(previous.config.clone());
        }
        rules.validate()?;
        write(&self.path, &rules)?;
        let rules = Arc::new(rules);
        self.publish(rules.clone(), &previous);
        Ok(rules)
    }
}

fn read(path: &Path) -> Result<RuleSet, RulesError> {
    let file = match fs::File::open(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(RuleSet::default()),
        opened => opened.context(ReadSnafu { path })?,
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context(ReadSnafu { path })?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return TooLargeSnafu { path }.fail();
    }
    serde_json::from_slice(&bytes).context(DecodeSnafu { path })
}

fn write(path: &Path, rules: &RuleSet) -> Result<(), RulesError> {
    #[derive(Serialize)]
    struct Stored<'a> {
        #[serde(flatten)]
        config: &'a RuleSet,
        #[serde(flatten)]
        extra: &'a serde_json::Map<String, serde_json::Value>,
    }
    let mut bytes = serde_json::to_vec_pretty(&Stored {
        config: rules,
        extra: &rules.extra,
    })
    .map_err(io::Error::from)
    .context(WriteSnafu { path })?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return TooLargeSnafu { path }.fail();
    }
    proxy_state::replace(path, &bytes).context(WriteSnafu { path })
}

#[cfg(test)]
mod tests {
    use proxy_core::upstream::Carrier;

    use super::*;

    fn site(input: &str) -> Site {
        input.parse().unwrap()
    }

    fn node(id: &str, address: &str) -> Target {
        Target::Node {
            node_id: id.to_owned().try_into().unwrap(),
            endpoint: UpstreamAddress::parse(address).unwrap(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn flows_follow_exact_pins_across_reordering_and_window_rollover() {
        let dir = tempfile::tempdir().unwrap();
        let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
        let mut graph = Graph {
            id: "work".to_owned().try_into().unwrap(),
            name: "Work".into(),
            chain: [1081, 1082]
                .map(|port| Hop {
                    node_id: format!("node-{port}").try_into().unwrap(),
                    endpoint: UpstreamAddress::parse(&format!("127.0.0.1:{port}")).unwrap(),
                })
                .into(),
            connect_timeout_ms: 500,
        };
        rules.set_graph(graph.clone(), true).unwrap();
        let open = || {
            let Decision::Graph(stream) = rules.decide("example.org", 443) else {
                panic!("missing default graph")
            };
            stream
                .candidates()
                .next()
                .unwrap()
                .finish(Outcome::Reachable);
            stream
        };
        let held = open();
        assert!(rules.activity()[0].flows[0].recent_selection);
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        assert!(!rules.activity()[0].flows[0].recent_selection);
        tokio::time::advance(std::time::Duration::from_secs(56)).await;
        drop(open());
        assert!(rules.activity()[0].flows[0].recent_selection);
        assert_eq!(rules.activity()[0].flows[0].routes_60s, 2);
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        drop(open());
        graph.chain.reverse();
        rules
            .promote_graph_node(&graph.id, graph.chain[0].clone(), false)
            .unwrap();
        let snapshot = rules.activity();
        let flow = &snapshot[0].flows[0];
        assert_eq!(flow.hop, graph.chain[1]);
        assert_eq!((flow.routes_60s, flow.active_connections), (2, 1));
        graph.chain[1].endpoint.port += 10;
        rules.set_graph(graph, false).unwrap();
        assert!(rules.activity()[0].flows.is_empty());
        drop(held);
    }

    #[test]
    fn single_node_mode_keeps_bindings_and_promotes_without_evicting_pins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let rules = SiteRules::open(path.clone()).unwrap();
        let pin = |i| Hop {
            node_id: format!("node-{i}").try_into().unwrap(),
            endpoint: UpstreamAddress::parse(&format!("127.0.0.1:108{i}")).unwrap(),
        };
        let graph = Graph {
            id: "work".to_owned().try_into().unwrap(),
            name: "Work".into(),
            chain: (0..MAX_HOPS).map(pin).collect(),
            connect_timeout_ms: 825,
        };
        rules.set_graph(graph.clone(), true).unwrap();
        for (name, target) in [
            (
                "*.example.org",
                Target::Graph {
                    graph_id: graph.id.clone(),
                },
            ),
            ("direct.example.org", Target::Direct),
            ("fixed.example.org", node("fixed", "127.0.0.1:1180")),
        ] {
            rules
                .set(Rule {
                    site: site(name),
                    target,
                })
                .unwrap();
        }
        let paused = rules.set_graphs_paused(true).unwrap();
        let rules = SiteRules::open(path).unwrap();
        for name in ["otherwise.test", "www.example.org"] {
            assert!(matches!(rules.decide(name, 443), Decision::Upstream));
            let preview = rules.preview(&site(name)).unwrap();
            assert!(preview.use_upstream && preview.target.is_none() && preview.chosen.is_none());
        }
        assert!(matches!(
            rules.decide("direct.example.org", 443),
            Decision::Direct
        ));
        assert!(matches!(
            rules.decide("fixed.example.org", 443),
            Decision::Node(_)
        ));
        assert!(
            !rules
                .preview(&site("dns.example.org:53"))
                .unwrap()
                .use_upstream
        );
        assert!(!rules.activity()[0].active);
        assert!(
            rules
                .promote_graph_node(&graph.id, pin(MAX_HOPS), true)
                .is_err()
        );
        assert_eq!(rules.snapshot(), paused);
        let next = rules.promote_graph_node(&graph.id, pin(3), true).unwrap();
        let mut expected = graph.clone();
        expected.chain[..=3].rotate_right(1);
        assert_eq!(next.graphs(), &[expected]);
        assert_eq!(next.rules(), paused.rules());
        assert_eq!(next.default_graph(), paused.default_graph());
        assert_eq!(
            rules.preview(&site("www.example.org")).unwrap().chosen,
            Some(pin(3))
        );
        // Website exceptions must not send shared DNS outside the graph.
        let Decision::Graph(dns) = rules.decide("fixed.example.org", 53) else {
            panic!("protected DNS did not use the default graph");
        };
        for attempt in dns.candidates() {
            attempt.finish(Outcome::ConnectionFailed);
        }
        let preview = rules.preview(&site("direct.example.org:53")).unwrap();
        assert!(preview.protected && preview.exhausted);
        assert!(preview.matched_rule.is_none() && preview.chosen.is_none());
        let Decision::Graph(blocked) = rules.decide("direct.example.org", 53) else {
            panic!("exhaustion allowed DNS to leave the graph");
        };
        assert!(blocked.candidates().next().is_none());
        assert!(matches!(
            rules.decide("otherwise.test", 443),
            Decision::Graph(_)
        ));
        rules.set_graphs_paused(true).unwrap();
        assert!(matches!(
            rules.decide("direct.example.org", 53),
            Decision::Default
        ));
        rules.set_default(None).unwrap();
        assert!(matches!(
            rules.decide("fixed.example.org", 53),
            Decision::Default
        ));
        assert!(matches!(
            rules.decide("otherwise.test", 443),
            Decision::Default
        ));
        assert!(matches!(
            rules.decide("www.example.org", 443),
            Decision::Upstream
        ));
        assert!(
            !rules
                .remove(&site("*.example.org"))
                .unwrap()
                .graphs_paused()
        );
    }

    #[test]
    fn the_most_specific_rule_wins() {
        let mut rules = RuleSet::default();
        rules
            .set(Rule {
                site: site("*.example.com"),
                target: Target::Direct,
            })
            .unwrap();
        rules
            .set(Rule {
                site: site("*.api.example.com"),
                target: node("west", "tcp://west.example:1081"),
            })
            .unwrap();
        rules
            .set(Rule {
                site: site("v1.api.example.com:443"),
                target: node("east", "quic://east.example:10811"),
            })
            .unwrap();
        let resolve = |host, port| match rules.resolve(host, port) {
            Some(Target::Node { node_id, .. }) => Some(node_id.as_str()),
            Some(Target::Direct) => Some("direct"),
            Some(Target::Graph { .. }) => Some("graph"),
            None => None,
        };
        assert_eq!(resolve("V1.Api.Example.com.", 443), Some("east"));
        assert_eq!(resolve("v1.api.example.com", 80), Some("west"));
        assert_eq!(resolve("cdn.example.com", 80), Some("direct"));
        assert_eq!(resolve("example.com", 443), None);
        assert_eq!(resolve("notexample.com", 443), None);
    }

    #[test]
    fn edits_replace_the_file_and_survive_reopening() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile").join("rules.json");
        let store = SiteRules::open(path.clone()).unwrap();
        store
            .set(Rule {
                site: site("https://api.example.com/private?token=secret"),
                target: node("west", "quic://west.example:10811"),
            })
            .unwrap();
        store
            .set(Rule {
                site: site("*.example.com"),
                target: Target::Direct,
            })
            .unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("secret"));

        let reopened = SiteRules::open(path.clone()).unwrap();
        assert_eq!(reopened.snapshot(), store.snapshot());
        assert!(matches!(
            reopened.resolve("api.example.com", 443),
            Some(Target::Node { endpoint, .. }) if endpoint.carrier == Carrier::Quic && endpoint.port == 10811
        ));

        store.remove(&site("api.example.com:443")).unwrap();
        assert_eq!(store.resolve("api.example.com", 443), Some(Target::Direct));
        assert_eq!(SiteRules::open(path).unwrap().snapshot().rules().len(), 1);
    }

    #[test]
    fn replacing_a_rule_renames_its_site_atomically_at_the_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rules.json");
        let rules = (0..MAX_RULES)
            .map(|index| Rule {
                site: site(&format!("host-{index}.example.com")),
                target: Target::Direct,
            })
            .collect::<Vec<_>>();
        fs::write(&path, serde_json::json!({"rules": rules}).to_string()).unwrap();
        let store = SiteRules::open(path).unwrap();
        assert!(matches!(
            store.set(Rule {
                site: site("overflow.example.com"),
                target: Target::Direct,
            }),
            Err(RulesError::Invalid {
                source: InvalidRuleSet::TooMany
            })
        ));
        let previous = site("host-0.example.com");
        store
            .replace(
                Some(&previous),
                Rule {
                    site: site("*.host-0.example.com"),
                    target: Target::Direct,
                },
            )
            .unwrap();
        assert_eq!(store.snapshot().rules().len(), MAX_RULES);
        assert!(store.resolve("host-0.example.com", 443).is_none());
        assert_eq!(
            store.resolve("sub.host-0.example.com", 443),
            Some(Target::Direct)
        );
    }

    #[test]
    fn a_failed_save_keeps_the_published_rules() {
        let directory = tempfile::tempdir().unwrap();
        // A directory where the file belongs makes the final rename fail.
        let path = directory.path().join("rules.json");
        let store = SiteRules::open(path.clone()).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("occupied"), b"").unwrap();
        assert!(matches!(
            store.set(Rule {
                site: site("example.com"),
                target: Target::Direct,
            }),
            Err(RulesError::Write { .. })
        ));
        assert!(store.snapshot().rules().is_empty());
        assert!(store.resolve("example.com", 80).is_none());
    }

    #[test]
    fn malformed_or_duplicate_files_are_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rules.json");
        fs::write(&path, "{").unwrap();
        assert!(matches!(
            SiteRules::open(path.clone()),
            Err(RulesError::Decode { .. })
        ));
        let rule = r#"{"site":"example.com","target":{"action":"direct"}}"#;
        for invalid in [
            format!(r#"{{"rules":[{rule},{rule}]}}"#),
            r#"{"rules":[],"default_graph":"missing"}"#.into(),
            r#"{"rules":[{"site":"example.com","target":{"action":"graph","graph_id":"gone"}}]}"#
                .into(),
            r#"{"graphs":[{"id":"work","name":"Work","connect_timeout_ms":500,
                "chain":[{"node_id":"a","host":"Node.example","port":8080},
                         {"node_id":"b","host":"node.EXAMPLE.","port":8080}]}]}"#
                .into(),
        ] {
            fs::write(&path, invalid).unwrap();
            assert!(matches!(
                SiteRules::open(path.clone()),
                Err(RulesError::Decode { .. })
            ));
        }
    }
}
