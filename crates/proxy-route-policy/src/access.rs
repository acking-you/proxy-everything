//! Pure admission rules shared by graphs and ordinary upstream profiles.
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireChoice {
    Auto,
    Legacy,
    V3,
}

/// An empty partition means one tier per pin. Grouping can never reorder
/// pins across priority boundaries or reference a different chain.
pub fn valid_tiers(tiers: &[Vec<usize>], count: usize) -> bool {
    tiers.is_empty()
        || (tiers.iter().all(|t| !t.is_empty()) && tiers.iter().flatten().copied().eq(0..count))
}

pub fn valid_baseline(
    indices: &[usize],
    count: usize,
    choice: Option<WireChoice>,
    require_v3: bool,
) -> bool {
    if choice == Some(WireChoice::Legacy) && require_v3 {
        return false;
    }
    indices.is_empty()
        || (choice == Some(WireChoice::Auto)
            && !require_v3
            && indices.len() <= count
            && indices
                .iter()
                .enumerate()
                .all(|(i, &p)| p < count && !indices[..i].contains(&p)))
}
