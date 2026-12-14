#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteCategory {
    Anomaly,
    Tab,
    Bookmark,
    Structure,
    Command,
}

impl PaletteCategory {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Anomaly => "!",
            Self::Tab => "Tab",
            Self::Bookmark => "BM",
            Self::Structure => "Tree",
            Self::Command => "Cmd",
        }
    }

    pub fn priority(self) -> u8 {
        match self {
            Self::Anomaly => 0,
            Self::Tab => 1,
            Self::Bookmark => 2,
            Self::Structure => 3,
            Self::Command => 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PaletteItem<M> {
    pub category: PaletteCategory,
    pub title: String,
    pub detail: String,
    pub keywords: String,
    pub shortcut: Option<String>,
    pub action: M,
}

/// Scores a multi-token fuzzy query against `haystack` (case-insensitive ASCII/UTF-8 lowercase).
/// Returns `None` if any whitespace-separated token fails to match.
pub fn fuzzy_match_score(query: &str, haystack: &str) -> Option<i32> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .map(str::to_lowercase)
        .collect();
    if tokens.is_empty() {
        return Some(0);
    }

    let hay_lower = haystack.to_lowercase();
    let hay_chars: Vec<char> = hay_lower.chars().collect();
    let mut total_score = 0i32;

    for tok in &tokens {
        total_score += score_single_token(tok, &hay_lower, &hay_chars)?;
    }

    Some(total_score)
}

fn is_word_boundary(prev: Option<char>) -> bool {
    match prev {
        None => true,
        Some(c) => !c.is_ascii_alphanumeric(),
    }
}

fn score_single_token(tok: &str, hay_lower: &str, hay_chars: &[char]) -> Option<i32> {
    if hay_lower == tok {
        return Some(10_000);
    }
    if hay_lower.starts_with(tok) {
        return Some(6_000 + (tok.len() as i32) * 20);
    }

    // Best contiguous substring match (preferring word-boundary hits)
    let mut best_substr: Option<i32> = None;
    let tok_len = tok.len();
    for (byte_idx, _) in hay_lower.match_indices(tok) {
        let prev_ch = hay_lower[..byte_idx].chars().next_back();
        let boundary_bonus = if is_word_boundary(prev_ch) { 1_500 } else { 0 };
        let pos_penalty = (byte_idx.min(200) as i32) * 2;
        let cand = 3_000 + boundary_bonus + (tok_len as i32) * 15 - pos_penalty;
        best_substr = Some(best_substr.map_or(cand, |b| b.max(cand)));
    }
    if let Some(score) = best_substr {
        return Some(score);
    }

    // Fallback: ordered subsequence matching with consecutive + boundary bonuses
    let tok_chars: Vec<char> = tok.chars().collect();
    let mut ti = 0usize;
    let mut last_match_idx: Option<usize> = None;
    let mut subseq_score = 500i32;

    for (hi, &ch) in hay_chars.iter().enumerate() {
        if ti < tok_chars.len() && ch == tok_chars[ti] {
            if last_match_idx == Some(hi.saturating_sub(1)) && hi > 0 {
                subseq_score += 80;
            }
            let prev = hi.checked_sub(1).and_then(|p| hay_chars.get(p).copied());
            if is_word_boundary(prev) {
                subseq_score += 120;
            }
            subseq_score -= (hi.min(150) as i32) / 3;
            last_match_idx = Some(hi);
            ti += 1;
        }
    }

    if ti == tok_chars.len() {
        Some(subseq_score)
    } else {
        None
    }
}

enum ScopeFilter {
    All,
    Only(PaletteCategory),
    NodesAndBookmarks,
}

impl ScopeFilter {
    fn matches(&self, cat: PaletteCategory) -> bool {
        match self {
            Self::All => true,
            Self::Only(target) => cat == *target,
            Self::NodesAndBookmarks => {
                matches!(cat, PaletteCategory::Structure | PaletteCategory::Bookmark)
            }
        }
    }
}

/// Filters and ranks palette entries according to optional leading scope prefix
/// (`!`, `@`, `>`, `#`) and fuzzy multi-token query.
pub fn filter_and_rank<M>(
    items: Vec<PaletteItem<M>>,
    raw_query: &str,
    max_results: usize,
) -> Vec<PaletteItem<M>> {
    let trimmed = raw_query.trim_start();
    let (scope, rest) = if let Some(r) = trimmed.strip_prefix('!') {
        (ScopeFilter::Only(PaletteCategory::Anomaly), r.trim())
    } else if let Some(r) = trimmed.strip_prefix('@') {
        (ScopeFilter::NodesAndBookmarks, r.trim())
    } else if let Some(r) = trimmed.strip_prefix('>') {
        (ScopeFilter::Only(PaletteCategory::Command), r.trim())
    } else if let Some(r) = trimmed.strip_prefix('#') {
        (ScopeFilter::Only(PaletteCategory::Tab), r.trim())
    } else {
        (ScopeFilter::All, trimmed.trim())
    };

    if rest.is_empty() {
        let mut kept: Vec<(u8, usize, PaletteItem<M>)> = items
            .into_iter()
            .enumerate()
            .filter(|(_, item)| scope.matches(item.category))
            .map(|(idx, item)| (item.category.priority(), idx, item))
            .collect();
        kept.sort_by_key(|(prio, idx, _)| (*prio, *idx));
        return kept
            .into_iter()
            .take(max_results)
            .map(|(_, _, item)| item)
            .collect();
    }

    let mut scored: Vec<(i32, u8, usize, PaletteItem<M>)> = items
        .into_iter()
        .enumerate()
        .filter_map(|(idx, item)| {
            if !scope.matches(item.category) {
                return None;
            }
            let title_score = fuzzy_match_score(rest, &item.title).map(|s| s + 2_000);
            let combined_score = if title_score.is_some() {
                title_score
            } else {
                let hay = format!("{} {} {}", item.title, item.detail, item.keywords);
                fuzzy_match_score(rest, &hay)
            }?;
            Some((combined_score, item.category.priority(), idx, item))
        })
        .collect();

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    scored
        .into_iter()
        .take(max_results)
        .map(|(_, _, _, item)| item)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{PaletteCategory, PaletteItem, filter_and_rank, fuzzy_match_score};

    fn mk_item(
        cat: PaletteCategory,
        title: &str,
        detail: &str,
        keywords: &str,
    ) -> PaletteItem<&'static str> {
        PaletteItem {
            category: cat,
            title: title.to_owned(),
            detail: detail.to_owned(),
            keywords: keywords.to_owned(),
            shortcut: None,
            action: "ok",
        }
    }

    #[test]
    fn palette_fuzzy_match_and_scope_prefixes_rank_accurately() {
        // Word-boundary prefix scores higher than mid-word subsequence
        let prefix = fuzzy_match_score("ihdr", "Chunk IHDR").unwrap();
        let subseq = fuzzy_match_score("ihdr", "Initial Header Directory Record").unwrap();
        assert!(prefix > subseq);
        assert!(fuzzy_match_score("endian big", "Toggle Endianness").is_none());
        assert!(fuzzy_match_score("tog end", "Toggle Endianness").is_some());

        let items = vec![
            mk_item(
                PaletteCategory::Command,
                "Toggle Endianness",
                "LE/BE",
                "byte order",
            ),
            mk_item(
                PaletteCategory::Structure,
                "Chunk IHDR",
                "0x8 (25 B)",
                "png header",
            ),
            mk_item(
                PaletteCategory::Anomaly,
                "Fix Checksum: IHDR CRC",
                "0x1D",
                "repair",
            ),
            mk_item(PaletteCategory::Tab, "Switch to Tab #2: dump.bin", "", ""),
            mk_item(
                PaletteCategory::Bookmark,
                "Bookmark: Entry",
                "0x40",
                "amber",
            ),
        ];

        // Empty query pins anomalies first, followed by Tab -> Bookmark -> Structure -> Command
        let empty_ranked = filter_and_rank(items.clone(), "", 10);
        assert_eq!(empty_ranked[0].category, PaletteCategory::Anomaly);
        assert_eq!(empty_ranked[1].category, PaletteCategory::Tab);
        assert_eq!(empty_ranked[2].category, PaletteCategory::Bookmark);

        // Scope prefixes restrict categories cleanly
        let only_anom = filter_and_rank(items.clone(), "!", 10);
        assert_eq!(only_anom.len(), 1);
        assert_eq!(only_anom[0].category, PaletteCategory::Anomaly);

        let nodes_and_bms = filter_and_rank(items.clone(), "@", 10);
        assert_eq!(nodes_and_bms.len(), 2);
        assert!(nodes_and_bms.iter().all(|i| matches!(
            i.category,
            PaletteCategory::Structure | PaletteCategory::Bookmark
        )));

        let cmds = filter_and_rank(items.clone(), ">end", 10);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].title, "Toggle Endianness");

        let tabs = filter_and_rank(items, "#dump", 10);
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].category, PaletteCategory::Tab);
    }
}
