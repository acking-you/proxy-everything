//! Website rules of the app's profile. One store per profile directory is
//! shared by the running proxy, the rules page and the local controller, so an
//! edit from any of them reaches new connections at once. The page can edit
//! rules while no proxy handle exists.
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use proxy_client::controller::ApiError;
use proxy_client::site_rules::{
    Graph, GraphEdit, GraphId, Hop, ProbePolicy, ProbeRequest, Rule, RulesError, Site, SiteRules,
    Target,
};
use proxy_core::util::error_report;
use serde::Deserialize;
use serde_json::{Value, json};

const FILE_NAME: &str = "website-rules.json";

pub(crate) fn open(directory: &Path) -> Result<Arc<SiteRules>, RulesError> {
    static PROFILES: LazyLock<Mutex<HashMap<PathBuf, Weak<SiteRules>>>> =
        LazyLock::new(Mutex::default);
    let path = directory.join(FILE_NAME);
    let mut profiles = PROFILES.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(rules) = profiles.get(&path).and_then(Weak::upgrade) {
        return Ok(rules);
    }
    profiles.retain(|_, rules| rules.strong_count() != 0);
    let rules = Arc::new(SiteRules::open(path.clone())?);
    profiles.insert(path, Arc::downgrade(&rules));
    Ok(rules)
}

/// A request from the rules page. A node target carries the endpoint the page
/// resolved from its catalogue.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum Change {
    List,
    Traffic,
    Set {
        #[serde(default)]
        previous: Option<String>,
        site: String,
        target: Target,
    },
    Remove {
        site: String,
    },
    SetRuleLimit {
        rule_limit: NonZeroU32,
    },
    SetGraph {
        graph: Graph,
        #[serde(default)]
        make_default: bool,
    },
    SaveGraphV2 {
        graph: Graph,
        edit: Box<GraphEdit>,
    },
    DeleteGraphV2 {
        previous: Graph,
        expected_generation: u64,
    },
    DeleteGraph {
        id: GraphId,
    },
    SetDefault {
        #[serde(deserialize_with = "Deserialize::deserialize")]
        graph_id: Option<GraphId>,
    },
    SetGraphsPaused {
        paused: bool,
    },
    PromoteGraphNode {
        id: GraphId,
        node: Hop,
        #[serde(default)]
        resume: bool,
    },
    SetEnabled {
        enabled: bool,
    },
    SetScheduler {
        policy: ProbePolicy,
    },
    Resolve {
        site: String,
    },
    Probe {
        graph_id: Option<GraphId>,
        node: Option<Hop>,
    },
}

fn storage(error: RulesError) -> ApiError {
    tracing::warn!(error = %error_report(&error), "website route operation failed");
    ApiError::from(error)
}

/// The native operation worker owns all file and serialization work. One
/// snapshot contains the pinned configuration and its live activity.
pub(crate) fn apply(directory: &Path, change: Change) -> Result<Value, ApiError> {
    let rules = open(directory).map_err(storage)?;
    let site = |input: String| input.parse::<Site>().map_err(|_| ApiError::InvalidRule);
    match change {
        Change::List => {}
        Change::Traffic => {
            let mut graphs = rules.activity();
            graphs.retain(|graph| !graph.flows.is_empty());
            return Ok(json!({ "graphs": graphs }));
        }
        Change::Set {
            previous,
            site: input,
            target,
        } => {
            let previous = previous.map(site).transpose()?;
            rules
                .replace(
                    previous.as_ref(),
                    Rule {
                        site: site(input)?,
                        target,
                    },
                )
                .map_err(storage)?;
        }
        Change::Remove { site: input } => {
            rules.remove(&site(input)?).map_err(storage)?;
        }
        Change::SetRuleLimit { rule_limit } => {
            rules.set_rule_limit(rule_limit).map_err(storage)?;
        }
        Change::SetGraph {
            graph,
            make_default,
        } => {
            rules.set_graph(graph, make_default).map_err(storage)?;
        }
        Change::SaveGraphV2 { graph, edit } => {
            rules.save_graph(graph, *edit).map_err(storage)?;
        }
        Change::DeleteGraphV2 {
            previous,
            expected_generation,
        } => {
            rules
                .delete_reviewed_graph(previous, expected_generation)
                .map_err(storage)?;
        }
        Change::DeleteGraph { id } => {
            rules.delete_graph(&id).map_err(storage)?;
        }
        Change::SetDefault { graph_id } => {
            rules.set_default(graph_id).map_err(storage)?;
        }
        Change::SetGraphsPaused { paused } => {
            rules.set_graphs_paused(paused).map_err(storage)?;
        }
        Change::PromoteGraphNode { id, node, resume } => {
            rules
                .promote_graph_node(&id, node, resume)
                .map_err(storage)?;
        }
        Change::SetEnabled { enabled } => {
            rules
                .update_scheduler(|p| p.enabled = enabled)
                .map_err(storage)?;
        }
        Change::SetScheduler { policy } => {
            rules.update_scheduler(|p| *p = policy).map_err(storage)?;
        }
        Change::Resolve { site: input } => {
            let result = rules
                .preview(&site(input)?)
                .map_err(|_| ApiError::InvalidRule)?;
            return Ok(json!({"preview": result}));
        }
        Change::Probe { graph_id, node } => {
            let request = match (graph_id, node) {
                (Some(id), None) => ProbeRequest::Graph(id),
                (None, Some(hop)) => ProbeRequest::Pinned(hop),
                (None, None) => ProbeRequest::Active,
                _ => return Err(ApiError::InvalidRequest),
            };
            rules.request_probe(request)?;
        }
    }
    let (config, status) = rules.inspect();
    Ok(json!({
        "graph_editor_version": 2,
        "rules": config.rules(), "rule_limit": config.rule_limit(), "graphs": config.graphs(),
        "default_graph": config.default_graph(), "scheduler": config.scheduler(),
        "graphs_paused": config.graphs_paused(),
        "status": status, "events": rules.events(20),
    }))
}

pub(crate) async fn control_client(
    rules: Option<&SiteRules>,
    host: &str,
    port: u16,
    key: Option<String>,
) -> Result<proxy_core::control::ControlClient, proxy_client::site_rules::access::AccessError> {
    use proxy_client::site_rules::access::AccessError;
    if let (Some(rules), Some(key)) = (rules, key.as_deref())
        && rules.has_access_upstream()
    {
        let endpoint =
            proxy_core::upstream::UpstreamAddress::from_host(host, port).map_err(|source| {
                AccessError::Carrier {
                    source: proxy_core::upstream::address_error(source),
                }
            })?;
        if let Some(result) = rules.management_client(&endpoint, key).await {
            return result;
        }
    }
    proxy_core::control::ControlClient::connect(host, port, key)
        .await
        .map_err(|source| AccessError::Control { source })
}
