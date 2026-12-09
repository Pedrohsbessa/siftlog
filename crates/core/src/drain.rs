use std::borrow::Cow;
use std::collections::HashMap;

use thiserror::Error;

use crate::model::TemplateId;
use crate::tokenizer::{WILDCARD, is_dynamic_token, tokenize};

const EMPTY_TOKEN: &str = "<EMPTY>";

/// Erros de validação da configuração do motor Drain.
#[derive(Debug, Error, PartialEq)]
pub enum DrainError {
    #[error("profundidade do Drain deve ser >= 3, recebido {0}")]
    InvalidDepth(usize),
    #[error("limiar de similaridade deve estar em (0.0, 1.0], recebido {0}")]
    InvalidSimilarityThreshold(f64),
    #[error("max_children deve ser >= 1")]
    InvalidMaxChildren,
    #[error("max_clusters deve ser >= 1")]
    InvalidMaxClusters,
}

/// Parâmetros determinísticos e limites de memória do motor Drain.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DrainConfig {
    /// Profundidade da árvore (raiz + comprimento + prefixos + folha). Mínimo: 3.
    pub depth: usize,
    /// Similaridade mínima `(0.0..=1.0]` para mesclar um log a um cluster existente.
    pub sim_threshold: f64,
    /// Máximo de filhos específicos em um nó interno antes de rotear para `<*>`.
    pub max_children: usize,
    /// Limite rígido de clusters distintos mantidos em memória (proteção anti-OOM).
    pub max_clusters: usize,
}

impl Default for DrainConfig {
    fn default() -> Self {
        Self {
            depth: 4,
            sim_threshold: 0.5,
            max_children: 100,
            max_clusters: 10_000,
        }
    }
}

impl DrainConfig {
    pub fn validate(&self) -> Result<(), DrainError> {
        if self.depth < 3 {
            return Err(DrainError::InvalidDepth(self.depth));
        }
        if !self.sim_threshold.is_finite() || self.sim_threshold <= 0.0 || self.sim_threshold > 1.0
        {
            return Err(DrainError::InvalidSimilarityThreshold(self.sim_threshold));
        }
        if self.max_children == 0 {
            return Err(DrainError::InvalidMaxChildren);
        }
        if self.max_clusters == 0 {
            return Err(DrainError::InvalidMaxClusters);
        }
        Ok(())
    }

    const fn prefix_depth(&self) -> usize {
        self.depth.saturating_sub(2)
    }
}

/// Cluster de template descoberto pelo Drain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateCluster {
    pub id: TemplateId,
    pub tokens: Vec<String>,
    pub count: u64,
}

impl TemplateCluster {
    /// Renderiza o template juntando tokens com espaço.
    pub fn render(&self) -> String {
        self.tokens.join(" ")
    }
}

/// Resultado da classificação de uma mensagem no Drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainMatch {
    pub template_id: TemplateId,
    pub is_new: bool,
    pub is_overflow: bool,
}

#[derive(Debug, Default)]
struct PrefixNode {
    children: HashMap<String, PrefixNode>,
    cluster_indices: Vec<usize>,
}

/// Motor de mineração de templates Drain com arena de clusters e memória limitada.
#[derive(Debug)]
pub struct DrainEngine {
    config: DrainConfig,
    roots_by_len: HashMap<usize, PrefixNode>,
    clusters: Vec<TemplateCluster>,
    overflow_count: u64,
}

impl DrainEngine {
    pub fn new(config: DrainConfig) -> Result<Self, DrainError> {
        config.validate()?;
        Ok(Self {
            config,
            roots_by_len: HashMap::new(),
            clusters: Vec::new(),
            overflow_count: 0,
        })
    }

    pub fn ingest_message(&mut self, message: &str) -> DrainMatch {
        let mut tokens = tokenize(message);
        if tokens.is_empty() {
            tokens.push(Cow::Borrowed(EMPTY_TOKEN));
        }

        if let Some(cluster_idx) = self.find_best_cluster(&tokens) {
            let cluster = &mut self.clusters[cluster_idx];
            merge_tokens(&mut cluster.tokens, &tokens);
            cluster.count += 1;
            return DrainMatch {
                template_id: cluster.id,
                is_new: false,
                is_overflow: false,
            };
        }

        if self.clusters.len() >= self.config.max_clusters {
            self.overflow_count += 1;
            return DrainMatch {
                template_id: TemplateId::OVERFLOW,
                is_new: false,
                is_overflow: true,
            };
        }

        let cluster_idx = self.clusters.len();
        let id = TemplateId(cluster_idx + 1);
        let owned_tokens: Vec<String> = tokens.iter().map(|t| t.as_ref().to_owned()).collect();
        self.clusters.push(TemplateCluster {
            id,
            tokens: owned_tokens,
            count: 1,
        });
        self.insert_into_tree(&tokens, cluster_idx);

        DrainMatch {
            template_id: id,
            is_new: true,
            is_overflow: false,
        }
    }

    pub fn cluster(&self, id: TemplateId) -> Option<&TemplateCluster> {
        if id == TemplateId::OVERFLOW {
            return None;
        }
        self.clusters.get(id.0 - 1)
    }

    pub fn clusters(&self) -> impl Iterator<Item = &TemplateCluster> {
        self.clusters.iter()
    }

    pub fn cluster_count(&self) -> usize {
        self.clusters.len()
    }

    pub const fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    fn find_best_cluster(&self, tokens: &[Cow<'_, str>]) -> Option<usize> {
        let mut node = self.roots_by_len.get(&tokens.len())?;
        let depth = self.config.prefix_depth().min(tokens.len());

        for tok in tokens.iter().take(depth) {
            node = node
                .children
                .get(tok.as_ref())
                .or_else(|| node.children.get(WILDCARD))?;
        }

        let mut best: Option<(usize, f64, usize)> = None;
        for &cluster_idx in &node.cluster_indices {
            let cluster = &self.clusters[cluster_idx];
            let (sim, exact_matches) = sequence_similarity(&cluster.tokens, tokens);
            if sim < self.config.sim_threshold {
                continue;
            }
            let is_better = match best {
                None => true,
                Some((_, best_sim, best_exact)) => {
                    sim > best_sim
                        || ((sim - best_sim).abs() < f64::EPSILON && exact_matches > best_exact)
                }
            };
            if is_better {
                best = Some((cluster_idx, sim, exact_matches));
            }
        }

        best.map(|(idx, _, _)| idx)
    }

    fn insert_into_tree(&mut self, tokens: &[Cow<'_, str>], cluster_idx: usize) {
        let mut node = self.roots_by_len.entry(tokens.len()).or_default();
        let depth = self.config.prefix_depth().min(tokens.len());

        for tok in tokens.iter().take(depth) {
            let key = choose_branch_key(node, tok.as_ref(), self.config.max_children);
            node = node.children.entry(key).or_default();
        }

        node.cluster_indices.push(cluster_idx);
    }
}

fn choose_branch_key(node: &PrefixNode, token: &str, max_children: usize) -> String {
    if is_dynamic_token(token) {
        return WILDCARD.to_owned();
    }
    if node.children.contains_key(token) {
        return token.to_owned();
    }
    let has_wildcard = node.children.contains_key(WILDCARD);
    let specific_children = node
        .children
        .len()
        .saturating_sub(usize::from(has_wildcard));
    if specific_children < max_children {
        token.to_owned()
    } else {
        WILDCARD.to_owned()
    }
}

fn sequence_similarity(template: &[String], incoming: &[Cow<'_, str>]) -> (f64, usize) {
    debug_assert_eq!(template.len(), incoming.len());
    if template.is_empty() {
        return (1.0, 0);
    }

    let exact_matches = template
        .iter()
        .zip(incoming.iter())
        .filter(|(tpl, inc)| tpl.as_str() != WILDCARD && tpl.as_str() == inc.as_ref())
        .count();

    let sim = (exact_matches as f64) / (template.len() as f64);
    (sim, exact_matches)
}

fn merge_tokens(template: &mut [String], incoming: &[Cow<'_, str>]) {
    for (tpl, inc) in template.iter_mut().zip(incoming.iter()) {
        let inc_str = inc.as_ref();
        if tpl == inc_str || tpl == WILDCARD {
            continue;
        }
        if let Some((tpl_key, tpl_val)) = tpl.split_once('=')
            && let Some((inc_key, _)) = inc_str.split_once('=')
            && !tpl_key.is_empty()
            && tpl_key == inc_key
        {
            if tpl_val != WILDCARD {
                tpl.truncate(tpl_key.len() + 1);
                tpl.push_str(WILDCARD);
            }
            continue;
        }
        tpl.clear();
        tpl.push_str(WILDCARD);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_drain_configs() {
        assert_eq!(
            DrainEngine::new(DrainConfig {
                depth: 2,
                ..Default::default()
            })
            .unwrap_err(),
            DrainError::InvalidDepth(2)
        );
        assert_eq!(
            DrainEngine::new(DrainConfig {
                sim_threshold: 0.0,
                ..Default::default()
            })
            .unwrap_err(),
            DrainError::InvalidSimilarityThreshold(0.0)
        );
        assert_eq!(
            DrainEngine::new(DrainConfig {
                sim_threshold: 1.2,
                ..Default::default()
            })
            .unwrap_err(),
            DrainError::InvalidSimilarityThreshold(1.2)
        );
        assert_eq!(
            DrainEngine::new(DrainConfig {
                max_children: 0,
                ..Default::default()
            })
            .unwrap_err(),
            DrainError::InvalidMaxChildren
        );
        assert_eq!(
            DrainEngine::new(DrainConfig {
                max_clusters: 0,
                ..Default::default()
            })
            .unwrap_err(),
            DrainError::InvalidMaxClusters
        );
    }

    #[test]
    fn groups_messages_differing_only_by_masked_tokens() {
        let mut drain = DrainEngine::new(DrainConfig::default()).unwrap();

        let first = drain.ingest_message(
            "Order 550e8400-e29b-41d4-a716-446655440000 paid in 120ms from 10.0.1.5",
        );
        let second = drain.ingest_message(
            "Order 11111111-2222-3333-4444-555555555555 paid in 480ms from 10.0.2.9",
        );

        assert!(first.is_new);
        assert!(!first.is_overflow);
        assert!(!second.is_new);
        assert_eq!(first.template_id, second.template_id);
        assert_eq!(drain.cluster_count(), 1);

        let cluster = drain.cluster(first.template_id).unwrap();
        assert_eq!(cluster.count, 2);
        assert_eq!(cluster.render(), "Order <UUID> paid in <NUM> from <IP>");
    }

    #[test]
    fn merges_varying_static_tokens_into_wildcard_above_similarity_threshold() {
        let mut drain = DrainEngine::new(DrainConfig::default()).unwrap();

        let a = drain.ingest_message("Payment approved for tenant acme_corp via pix");
        let b = drain.ingest_message("Payment approved for tenant beta_inc via pix");
        let c = drain.ingest_message("Payment approved for tenant gamma_ltd via pix");

        assert_eq!(a.template_id, b.template_id);
        assert_eq!(b.template_id, c.template_id);

        let cluster = drain.cluster(a.template_id).unwrap();
        assert_eq!(cluster.count, 3);
        assert_eq!(cluster.render(), "Payment approved for tenant <*> via pix");
    }

    #[test]
    fn separates_distinct_messages_and_different_lengths() {
        let mut drain = DrainEngine::new(DrainConfig::default()).unwrap();

        let a = drain.ingest_message("GET /healthz status=200");
        let b = drain.ingest_message("POST /v1/orders created status=201");
        let c = drain.ingest_message("Database connection pool exhausted");

        assert_ne!(a.template_id, b.template_id);
        assert_ne!(a.template_id, c.template_id);
        assert_ne!(b.template_id, c.template_id);
        assert_eq!(drain.cluster_count(), 3);
    }

    #[test]
    fn handles_empty_and_whitespace_messages_safely() {
        let mut drain = DrainEngine::new(DrainConfig::default()).unwrap();

        let a = drain.ingest_message("");
        let b = drain.ingest_message("   \t ");

        assert_eq!(a.template_id, b.template_id);
        assert_eq!(drain.cluster(a.template_id).unwrap().render(), "<EMPTY>");
        assert_eq!(drain.cluster(a.template_id).unwrap().count, 2);
    }

    #[test]
    fn enforces_max_clusters_hard_limit_using_overflow_bucket() {
        let mut drain = DrainEngine::new(DrainConfig {
            max_clusters: 2,
            ..Default::default()
        })
        .unwrap();

        let first = drain.ingest_message("alpha service started");
        let second = drain.ingest_message("beta worker stopped gracefully");
        let third = drain.ingest_message("gamma cache flushed completely now");
        let fourth = drain.ingest_message("delta queue rebalanced across four shards ok");

        assert!(!first.is_overflow);
        assert!(!second.is_overflow);
        assert!(third.is_overflow);
        assert!(fourth.is_overflow);
        assert_eq!(third.template_id, TemplateId::OVERFLOW);
        assert_eq!(drain.cluster_count(), 2);
        assert_eq!(drain.overflow_count(), 2);

        let repeat_first = drain.ingest_message("alpha service started");
        assert!(!repeat_first.is_overflow);
        assert_eq!(repeat_first.template_id, first.template_id);
        assert_eq!(drain.cluster(first.template_id).unwrap().count, 2);
    }

    #[test]
    fn routes_excess_prefix_fanout_to_wildcard_branch_without_panic() {
        let mut drain = DrainEngine::new(DrainConfig {
            max_children: 2,
            max_clusters: 20,
            sim_threshold: 0.9,
            ..Default::default()
        })
        .unwrap();

        let m1 = drain.ingest_message("svcA action one");
        let m2 = drain.ingest_message("svcB action two");
        let m3 = drain.ingest_message("svcC action three");
        let m4 = drain.ingest_message("svcD action four");

        assert!(!m1.is_overflow);
        assert!(!m2.is_overflow);
        assert!(!m3.is_overflow);
        assert!(!m4.is_overflow);
        assert_eq!(drain.cluster_count(), 4);
    }

    #[test]
    fn preserves_key_prefix_when_merging_varying_kv_values() {
        let mut drain = DrainEngine::new(DrainConfig::default()).unwrap();

        let a = drain.ingest_message("Script pm.test passed suite=auth-flow assertions=4");
        let b = drain.ingest_message("Script pm.test passed suite=items-crud assertions=9");
        let c = drain.ingest_message("Script pm.test passed suite=grpc-echo assertions=2");

        assert_eq!(a.template_id, b.template_id);
        assert_eq!(b.template_id, c.template_id);
        assert_eq!(
            drain.cluster(a.template_id).unwrap().render(),
            "Script pm.test passed suite=<*> assertions=<NUM>"
        );

        // Se outro campo diferente ocupar a mesma posição, generaliza para wildcard puro
        let d = drain.ingest_message("Script pm.test passed group=smoke assertions=3");
        assert_eq!(d.template_id, a.template_id);
        assert_eq!(
            drain.cluster(a.template_id).unwrap().render(),
            "Script pm.test passed <*> assertions=<NUM>"
        );
    }

    #[test]
    fn clusters_http_paths_preserving_static_route_segments() {
        let mut drain = DrainEngine::new(DrainConfig::default()).unwrap();

        let a = drain.ingest_message(
            "Proxy captured POST /api/items/550e8400-e29b-41d4-a716-446655440000 status=201",
        );
        let b = drain.ingest_message(
            "Proxy captured POST /api/items/11111111-2222-3333-4444-555555555555 status=201",
        );

        assert_eq!(a.template_id, b.template_id);
        assert_eq!(
            drain.cluster(a.template_id).unwrap().render(),
            "Proxy captured POST /api/items/<UUID> status=<NUM>"
        );
    }
}
