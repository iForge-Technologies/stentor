//! Local-only inverted full-text search index.
//!
//! Search indexing, tokenization, ranking, and query execution occur strictly
//! on the client device inside memory or an encrypted local snapshot. The
//! Stentor server never receives search queries or message plaintext.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard cap on maximum search hits returned by a single query.
pub const MAX_SEARCH_RESULTS: usize = 200;

/// Maximum characters preserved in a generated result snippet.
pub const MAX_SNIPPET_CHARS: usize = 160;

/// Errors emitted while serializing or restoring a [`LocalSearchIndex`] snapshot.
#[derive(Debug, Error)]
pub enum SearchError {
    /// Failed to serialize or deserialize the snapshot payload.
    #[error("search index codec error: {0}")]
    Codec(#[from] serde_json::Error),
}

/// Plaintext message document indexed strictly on-device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchDocument {
    /// Unique message identifier.
    pub msg_id: String,
    /// Owning conversation identifier.
    pub conversation_id: String,
    /// Sender account identifier.
    pub sender_account: String,
    /// Flattened plain message body (e.g. from `rich_messaging::extract_plain_text`).
    pub body_text: String,
    /// Message timestamp in milliseconds used for recency tie-breaking.
    pub client_ts_ms: u64,
}

/// Ranked search result returned by [`LocalSearchIndex::query`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    /// Matching message identifier.
    pub msg_id: String,
    /// Owning conversation identifier.
    pub conversation_id: String,
    /// Sender account identifier.
    pub sender_account: String,
    /// Message timestamp in milliseconds.
    pub client_ts_ms: u64,
    /// Relevance score (higher is better).
    pub score: f32,
    /// Short contextual snippet containing the match.
    pub snippet: String,
    /// Normalized query terms that matched this document.
    pub matched_terms: Vec<String>,
}

/// Serializable snapshot of the inverted index for encrypted at-rest storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SearchSnapshot {
    docs: BTreeMap<String, SearchDocument>,
}

/// Client-side inverted full-text search index supporting live edit/tombstone updates.
#[derive(Debug, Clone, Default)]
pub struct LocalSearchIndex {
    docs: BTreeMap<String, SearchDocument>,
    // Inverted postings: normalized token -> (msg_id -> term frequency)
    postings: BTreeMap<String, BTreeMap<String, u32>>,
    // Reverse map for O(terms in doc) updates and removals
    doc_terms: BTreeMap<String, Vec<String>>,
}

impl LocalSearchIndex {
    /// Create a new empty local search index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the number of indexed documents.
    #[must_use]
    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Return the number of distinct normalized tokens in the index.
    #[must_use]
    pub fn term_count(&self) -> usize {
        self.postings.len()
    }

    /// Insert a new document or replace an existing document (used on message edit).
    pub fn upsert(&mut self, doc: SearchDocument) {
        if self.docs.contains_key(&doc.msg_id) {
            self.remove(&doc.msg_id);
        }
        let tokens = tokenize(&doc.body_text);
        let mut freq: BTreeMap<String, u32> = BTreeMap::new();
        for tok in tokens {
            *freq.entry(tok).or_insert(0) += 1;
        }
        let unique_terms: Vec<String> = freq.keys().cloned().collect();
        for (term, count) in freq {
            self.postings
                .entry(term)
                .or_default()
                .insert(doc.msg_id.clone(), count);
        }
        self.doc_terms.insert(doc.msg_id.clone(), unique_terms);
        self.docs.insert(doc.msg_id.clone(), doc);
    }

    /// Remove a message from the index (used on tombstone, `delete_for_me`, or TTL expiry).
    pub fn remove(&mut self, msg_id: &str) -> bool {
        let Some(terms) = self.doc_terms.remove(msg_id) else {
            return false;
        };
        for term in terms {
            if let Some(posting) = self.postings.get_mut(&term) {
                posting.remove(msg_id);
                if posting.is_empty() {
                    self.postings.remove(&term);
                }
            }
        }
        self.docs.remove(msg_id).is_some()
    }

    /// Remove all indexed documents belonging to `conversation_id`.
    pub fn clear_conversation(&mut self, conversation_id: &str) -> usize {
        let ids: Vec<String> = self
            .docs
            .values()
            .filter(|d| d.conversation_id == conversation_id)
            .map(|d| d.msg_id.clone())
            .collect();
        let count = ids.len();
        for id in ids {
            self.remove(&id);
        }
        count
    }

    /// Execute a local full-text query with exact + prefix matching and relevance ranking.
    ///
    /// All query terms must match at least once (logical AND). Returns up to
    /// `limit.min(MAX_SEARCH_RESULTS)` ranked [`SearchHit`] entries.
    #[must_use]
    pub fn query(
        &self,
        query_text: &str,
        conversation_filter: Option<&str>,
        limit: usize,
    ) -> Vec<SearchHit> {
        let capped_limit = limit.min(MAX_SEARCH_RESULTS);
        if capped_limit == 0 {
            return Vec::new();
        }
        let query_terms: Vec<String> = {
            let mut seen = BTreeSet::new();
            tokenize(query_text)
                .into_iter()
                .filter(|t| seen.insert(t.clone()))
                .collect()
        };
        if query_terms.is_empty() {
            return Vec::new();
        }

        // Accumulate candidate scores per msg_id for each query term.
        let mut matched_by_doc: BTreeMap<String, (f32, Vec<String>)> = BTreeMap::new();
        let mut candidates: Option<BTreeSet<String>> = None;

        for qterm in &query_terms {
            let mut term_scores: BTreeMap<String, f32> = BTreeMap::new();

            // Exact token match gets a stronger weight than prefix matches.
            if let Some(posting) = self.postings.get(qterm) {
                for (msg_id, freq) in posting {
                    let score = 2.0 + (*freq as f32).min(8.0) * 0.5;
                    term_scores.insert(msg_id.clone(), score);
                }
            }

            // Prefix matches support incremental search-as-you-type.
            if qterm.len() >= 2 {
                for (indexed_term, posting) in self.postings.range(qterm.clone()..) {
                    if !indexed_term.starts_with(qterm.as_str()) {
                        break;
                    }
                    if indexed_term == qterm {
                        continue;
                    }
                    for (msg_id, freq) in posting {
                        let entry = term_scores.entry(msg_id.clone()).or_insert(0.0);
                        *entry = entry.max(1.0 + (*freq as f32).min(6.0) * 0.25);
                    }
                }
            }

            let term_docs: BTreeSet<String> = term_scores
                .keys()
                .filter(|id| {
                    conversation_filter.is_none_or(|conv| {
                        self.docs
                            .get(*id)
                            .is_some_and(|d| d.conversation_id == conv)
                    })
                })
                .cloned()
                .collect();

            candidates = Some(match candidates {
                None => term_docs,
                Some(prev) => prev.intersection(&term_docs).cloned().collect(),
            });

            if candidates.as_ref().is_some_and(BTreeSet::is_empty) {
                return Vec::new();
            }

            for (msg_id, score) in term_scores {
                if candidates.as_ref().is_some_and(|c| c.contains(&msg_id)) {
                    let entry = matched_by_doc
                        .entry(msg_id)
                        .or_insert_with(|| (0.0, Vec::new()));
                    entry.0 += score;
                    entry.1.push(qterm.clone());
                }
            }
        }

        let Some(final_ids) = candidates else {
            return Vec::new();
        };

        let mut hits: Vec<SearchHit> = final_ids
            .into_iter()
            .filter_map(|msg_id| {
                let doc = self.docs.get(&msg_id)?;
                let (score, matched_terms) = matched_by_doc.remove(&msg_id)?;
                let snippet = build_snippet(&doc.body_text, &matched_terms);
                Some(SearchHit {
                    msg_id,
                    conversation_id: doc.conversation_id.clone(),
                    sender_account: doc.sender_account.clone(),
                    client_ts_ms: doc.client_ts_ms,
                    score,
                    snippet,
                    matched_terms,
                })
            })
            .collect();

        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.client_ts_ms.cmp(&a.client_ts_ms))
        });
        hits.truncate(capped_limit);
        hits
    }

    /// Export index documents as JSON so callers can encrypt them at rest.
    ///
    /// Never write the returned plaintext JSON to disk unencrypted or send it to a server.
    pub fn export_snapshot_json(&self) -> Result<String, SearchError> {
        let snap = SearchSnapshot {
            docs: self.docs.clone(),
        };
        Ok(serde_json::to_string(&snap)?)
    }

    /// Restore an index from a previously decrypted JSON snapshot.
    pub fn import_snapshot_json(snapshot_json: &str) -> Result<Self, SearchError> {
        let snap: SearchSnapshot = serde_json::from_str(snapshot_json)?;
        let mut index = Self::new();
        for doc in snap.docs.into_values() {
            index.upsert(doc);
        }
        Ok(index)
    }
}

/// Normalize and split text into lowercase alphanumeric tokens.
#[must_use]
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn build_snippet(body: &str, matched_terms: &[String]) -> String {
    let clean = body.replace('\n', " ");
    if clean.chars().count() <= MAX_SNIPPET_CHARS {
        return clean;
    }
    let lower = clean.to_lowercase();
    let first_match_byte = matched_terms
        .iter()
        .filter_map(|t| lower.find(t.as_str()))
        .min()
        .unwrap_or(0);
    let char_pos = lower[..first_match_byte].chars().count();
    let start_char = char_pos.saturating_sub(32);
    let snippet_chars: String = clean
        .chars()
        .skip(start_char)
        .take(MAX_SNIPPET_CHARS)
        .collect();
    if start_char > 0 {
        format!("…{snippet_chars}…")
    } else {
        format!("{snippet_chars}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(id: &str, conv: &str, body: &str, ts: u64) -> SearchDocument {
        SearchDocument {
            msg_id: id.into(),
            conversation_id: conv.into(),
            sender_account: "alice".into(),
            body_text: body.into(),
            client_ts_ms: ts,
        }
    }

    #[test]
    fn search_upsert_edit_remove_and_filter() {
        let mut idx = LocalSearchIndex::new();
        idx.upsert(doc(
            "m1",
            "c1",
            "Confirmed 64 KiB STREAM frame alignment",
            100,
        ));
        idx.upsert(doc("m2", "c1", "STREAM chunk encryption test stream", 200));
        idx.upsert(doc("m3", "c2", "Unrelated stream note in other chat", 300));

        assert_eq!(idx.doc_count(), 3);
        let hits = idx.query("stream", Some("c1"), 10);
        assert_eq!(hits.len(), 2);
        // m2 repeats "stream" twice -> ranks higher than m1.
        assert_eq!(hits[0].msg_id, "m2");

        // Prefix match works.
        let prefix_hits = idx.query("align", Some("c1"), 10);
        assert_eq!(prefix_hits.len(), 1);
        assert_eq!(prefix_hits[0].msg_id, "m1");

        // Editing m1 replaces old tokens completely.
        idx.upsert(doc("m1", "c1", "Updated message body with MLS epoch", 150));
        assert!(idx.query("alignment", Some("c1"), 10).is_empty());
        assert_eq!(idx.query("epoch", Some("c1"), 10).len(), 1);

        // Tombstone removal drops postings.
        assert!(idx.remove("m2"));
        assert_eq!(idx.doc_count(), 2);
        assert!(idx.query("encryption", None, 10).is_empty());
    }

    #[test]
    fn search_snapshot_round_trip() {
        let mut idx = LocalSearchIndex::new();
        idx.upsert(doc("m1", "c1", "Zero plaintext on server", 500));
        let snap = idx.export_snapshot_json().unwrap();
        let restored = LocalSearchIndex::import_snapshot_json(&snap).unwrap();
        let hits = restored.query("plaintext server", None, 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].msg_id, "m1");
    }
}
