use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq)]
struct OrdSecret(Zeroizing<String>);

impl Ord for OrdSecret {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.as_str().cmp(other.0.as_str())
    }
}

impl PartialOrd for OrdSecret {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

use crate::password_utils::{calculate_password_strength, get_strength_label};

#[derive(Debug, Clone)]
pub struct HealthVaultItem {
    pub site: String,
    pub password: Zeroizing<String>,
    pub is_stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WeakPasswordIssue {
    pub site: String,
    pub percent: u8,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthBreakdown {
    pub weak: usize,
    pub fair: usize,
    pub strong: usize,
    pub missing: usize,
    pub stale: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultHealthReport {
    pub score: u8,
    pub total: usize,
    pub weak: Vec<WeakPasswordIssue>,
    /// Groups of >= 2 sites sharing the same password (`sites` only, never exposes plaintext in serialized JSON).
    pub reused_groups: Vec<Vec<String>>,
    pub missing: Vec<String>,
    pub stale: Vec<String>,
    pub breakdown: HealthBreakdown,
}

/// Variant of `analyze_vault_health` that excludes standalone Site TOTP entries
/// (`empty password` + `has_totp == true`) from the `missing` penalty (`M0b`).
pub fn analyze_vault_health_with_totp(
    items: &[HealthVaultItem],
    standalone_totp_sites: &[String],
) -> VaultHealthReport {
    let filtered: Vec<HealthVaultItem> = items
        .iter()
        .filter(|item| !(item.password.is_empty() && standalone_totp_sites.contains(&item.site)))
        .cloned()
        .collect();
    analyze_vault_health(&filtered)
}

/// Pure, offline vault health analysis matching V1 `analyze_vault_health` scoring rules.
pub fn analyze_vault_health(items: &[HealthVaultItem]) -> VaultHealthReport {
    if items.is_empty() {
        return VaultHealthReport {
            score: 0,
            total: 0,
            weak: Vec::new(),
            reused_groups: Vec::new(),
            missing: Vec::new(),
            stale: Vec::new(),
            breakdown: HealthBreakdown {
                weak: 0,
                fair: 0,
                strong: 0,
                missing: 0,
                stale: 0,
            },
        };
    }

    let mut weak = Vec::new();
    let mut missing = Vec::new();
    let mut stale = Vec::new();
    let mut percents: Vec<u8> = Vec::new();
    let mut by_password: BTreeMap<OrdSecret, Vec<String>> = BTreeMap::new();

    for item in items {
        if item.is_stale {
            stale.push(item.site.clone());
        }
        if item.password.is_empty() {
            missing.push(item.site.clone());
            continue;
        }
        let pct = calculate_password_strength(&item.password);
        let label = get_strength_label(pct).label;
        percents.push(pct);
        if pct < 40 {
            weak.push(WeakPasswordIssue {
                site: item.site.clone(),
                percent: pct,
                label,
            });
        }
        by_password
            .entry(OrdSecret(item.password.clone()))
            .or_default()
            .push(item.site.clone());
    }

    let reused_groups: Vec<Vec<String>> = by_password
        .into_values()
        .filter(|sites| sites.len() >= 2)
        .collect();

    let average = if percents.is_empty() {
        0.0
    } else {
        percents.iter().map(|&p| p as f64).sum::<f64>() / (percents.len() as f64)
    };
    let reused_penalty = if reused_groups.is_empty() { 0.0 } else { 10.0 };
    let missing_penalty = (missing.len() * 5).min(30) as f64;
    let raw_score = (average - reused_penalty - missing_penalty).round() as i32;
    let score = raw_score.clamp(0, 100) as u8;

    let fair_count = percents.iter().filter(|&&p| (40..70).contains(&p)).count();
    let strong_count = percents.iter().filter(|&&p| p >= 70).count();

    VaultHealthReport {
        score,
        total: items.len(),
        weak: weak.clone(),
        reused_groups,
        missing: missing.clone(),
        stale: stale.clone(),
        breakdown: HealthBreakdown {
            weak: weak.len(),
            fair: fair_count,
            strong: strong_count,
            missing: missing.len(),
            stale: stale.len(),
        },
    }
}
