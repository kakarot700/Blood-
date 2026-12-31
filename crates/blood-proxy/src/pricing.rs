//! Deterministic USD cost estimation for real-world AI model APIs.
//!
//! Normalizes provider prefixes (`anthropic/`, `openai/`, `google/`, `models/`) and date
//! suffixes (`-20250929`, `-2025-04-14`) and computes separate rates for uncached input,
//! cache creation, cache read, and output + reasoning tokens.

use crate::sse::TokenUsage;

/// Per-million-token USD pricing table for a model family.
#[derive(Debug, Clone, Copy)]
struct ModelRates {
    /// USD per 1M uncached input tokens.
    input_per_mtok: f64,
    /// USD per 1M cache-creation (write) input tokens.
    cache_creation_per_mtok: f64,
    /// USD per 1M cache-read input tokens.
    cache_read_per_mtok: f64,
    /// USD per 1M output / reasoning tokens.
    output_per_mtok: f64,
    /// Whether `usage.input_tokens` already includes `cache_read_input_tokens` (true for OpenAI
    /// and Gemini; false for Anthropic where `input_tokens` is strictly uncached input).
    input_includes_cache_read: bool,
    /// Whether `usage.reasoning_tokens` is billed separately from `usage.output_tokens`
    /// (true for Gemini `thoughtsTokenCount`; false for OpenAI/Anthropic where `output_tokens`
    /// already includes reasoning tokens).
    reasoning_separate_from_output: bool,
}

/// Normalizes a model identifier by lowercasing, stripping common provider prefixes
/// (`anthropic/`, `openai/`, `google/`, `models/`), and stripping trailing date suffixes
/// (e.g. `-20250929`, `-2025-04-14`, `@20250929`).
#[must_use]
pub fn normalize_model_name(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for prefix in [
        "anthropic/",
        "openai/",
        "google/",
        "models/",
        "vertex_ai/",
        "bedrock/",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_owned();
        }
    }
    if let Some((base, _tag)) = s.split_once('@') {
        s = base.to_owned();
    }
    if let Some((base, _tag)) = s.split_once(':') {
        s = base.to_owned();
    }
    strip_date_suffix(&s)
}

fn strip_date_suffix(s: &str) -> String {
    let bytes = s.as_bytes();
    // Strip `-YYYY-MM-DD` (11 ASCII bytes)
    if bytes.len() > 11 {
        let split = bytes.len() - 11;
        let b = &bytes[split..];
        if b[0] == b'-'
            && b[5] == b'-'
            && b[8] == b'-'
            && b[1..5].iter().all(u8::is_ascii_digit)
            && b[6..8].iter().all(u8::is_ascii_digit)
            && b[9..11].iter().all(u8::is_ascii_digit)
            && s.is_char_boundary(split)
        {
            return s[..split].to_owned();
        }
    }
    // Strip `-YYYYMMDD` (9 ASCII bytes)
    if bytes.len() > 9 {
        let split = bytes.len() - 9;
        let b = &bytes[split..];
        if b[0] == b'-' && b[1..9].iter().all(u8::is_ascii_digit) && s.is_char_boundary(split) {
            return s[..split].to_owned();
        }
    }
    // Strip `-latest`
    if let Some(base) = s.strip_suffix("-latest") {
        return base.to_owned();
    }
    s.to_owned()
}

fn lookup_rates(normalized: &str) -> Option<ModelRates> {
    // Anthropic Claude 4 / 4.5 / 3.7 / 3.5 families
    if normalized.starts_with("claude-") {
        if normalized.contains("opus-4-5") || normalized.contains("opus-4.5") {
            return Some(ModelRates {
                input_per_mtok: 5.0,
                cache_creation_per_mtok: 6.25,
                cache_read_per_mtok: 0.50,
                output_per_mtok: 25.0,
                input_includes_cache_read: false,
                reasoning_separate_from_output: false,
            });
        }
        if normalized.contains("opus-4") || normalized.contains("4-opus") {
            return Some(ModelRates {
                input_per_mtok: 15.0,
                cache_creation_per_mtok: 18.75,
                cache_read_per_mtok: 1.50,
                output_per_mtok: 75.0,
                input_includes_cache_read: false,
                reasoning_separate_from_output: false,
            });
        }
        if normalized.contains("sonnet-4")
            || normalized.contains("4-sonnet")
            || normalized.contains("sonnet-3-7")
            || normalized.contains("3-7-sonnet")
            || normalized.contains("3-5-sonnet")
        {
            return Some(ModelRates {
                input_per_mtok: 3.0,
                cache_creation_per_mtok: 3.75,
                cache_read_per_mtok: 0.30,
                output_per_mtok: 15.0,
                input_includes_cache_read: false,
                reasoning_separate_from_output: false,
            });
        }
        if normalized.contains("haiku-4") || normalized.contains("4-haiku") {
            return Some(ModelRates {
                input_per_mtok: 1.0,
                cache_creation_per_mtok: 1.25,
                cache_read_per_mtok: 0.10,
                output_per_mtok: 5.0,
                input_includes_cache_read: false,
                reasoning_separate_from_output: false,
            });
        }
        if normalized.contains("3-5-haiku") || normalized.contains("haiku-3-5") {
            return Some(ModelRates {
                input_per_mtok: 0.80,
                cache_creation_per_mtok: 1.00,
                cache_read_per_mtok: 0.08,
                output_per_mtok: 4.0,
                input_includes_cache_read: false,
                reasoning_separate_from_output: false,
            });
        }
        return None;
    }

    // OpenAI GPT-5 / GPT-4.1 / GPT-4o / o3 / o4-mini families
    if normalized.starts_with("gpt-5-nano") {
        return Some(ModelRates {
            input_per_mtok: 0.05,
            cache_creation_per_mtok: 0.05,
            cache_read_per_mtok: 0.005,
            output_per_mtok: 0.40,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("gpt-5-mini") {
        return Some(ModelRates {
            input_per_mtok: 0.25,
            cache_creation_per_mtok: 0.25,
            cache_read_per_mtok: 0.025,
            output_per_mtok: 2.00,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("gpt-5") {
        return Some(ModelRates {
            input_per_mtok: 1.25,
            cache_creation_per_mtok: 1.25,
            cache_read_per_mtok: 0.125,
            output_per_mtok: 10.00,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("gpt-4.1-nano") {
        return Some(ModelRates {
            input_per_mtok: 0.10,
            cache_creation_per_mtok: 0.10,
            cache_read_per_mtok: 0.025,
            output_per_mtok: 0.40,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("gpt-4.1-mini") {
        return Some(ModelRates {
            input_per_mtok: 0.40,
            cache_creation_per_mtok: 0.40,
            cache_read_per_mtok: 0.10,
            output_per_mtok: 1.60,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("gpt-4.1") {
        return Some(ModelRates {
            input_per_mtok: 2.00,
            cache_creation_per_mtok: 2.00,
            cache_read_per_mtok: 0.50,
            output_per_mtok: 8.00,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("gpt-4o-mini") {
        return Some(ModelRates {
            input_per_mtok: 0.15,
            cache_creation_per_mtok: 0.15,
            cache_read_per_mtok: 0.075,
            output_per_mtok: 0.60,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("gpt-4o") {
        return Some(ModelRates {
            input_per_mtok: 2.50,
            cache_creation_per_mtok: 2.50,
            cache_read_per_mtok: 1.25,
            output_per_mtok: 10.00,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("o3-mini") {
        return Some(ModelRates {
            input_per_mtok: 1.10,
            cache_creation_per_mtok: 1.10,
            cache_read_per_mtok: 0.55,
            output_per_mtok: 4.40,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized == "o3" || normalized.starts_with("o3-") {
        return Some(ModelRates {
            input_per_mtok: 2.00,
            cache_creation_per_mtok: 2.00,
            cache_read_per_mtok: 0.50,
            output_per_mtok: 8.00,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }
    if normalized.starts_with("o4-mini") {
        return Some(ModelRates {
            input_per_mtok: 1.10,
            cache_creation_per_mtok: 1.10,
            cache_read_per_mtok: 0.275,
            output_per_mtok: 4.40,
            input_includes_cache_read: true,
            reasoning_separate_from_output: false,
        });
    }

    // Google Gemini 2.5 / 2.0 families
    if normalized.starts_with("gemini-2.5-pro") {
        return Some(ModelRates {
            input_per_mtok: 1.25,
            cache_creation_per_mtok: 1.25,
            cache_read_per_mtok: 0.3125,
            output_per_mtok: 10.00,
            input_includes_cache_read: true,
            reasoning_separate_from_output: true,
        });
    }
    if normalized.starts_with("gemini-2.5-flash-lite") {
        return Some(ModelRates {
            input_per_mtok: 0.10,
            cache_creation_per_mtok: 0.10,
            cache_read_per_mtok: 0.025,
            output_per_mtok: 0.40,
            input_includes_cache_read: true,
            reasoning_separate_from_output: true,
        });
    }
    if normalized.starts_with("gemini-2.5-flash") {
        return Some(ModelRates {
            input_per_mtok: 0.30,
            cache_creation_per_mtok: 0.30,
            cache_read_per_mtok: 0.075,
            output_per_mtok: 2.50,
            input_includes_cache_read: true,
            reasoning_separate_from_output: true,
        });
    }
    if normalized.starts_with("gemini-2.0-flash-lite") {
        return Some(ModelRates {
            input_per_mtok: 0.075,
            cache_creation_per_mtok: 0.075,
            cache_read_per_mtok: 0.01875,
            output_per_mtok: 0.30,
            input_includes_cache_read: true,
            reasoning_separate_from_output: true,
        });
    }
    if normalized.starts_with("gemini-2.0-flash") {
        return Some(ModelRates {
            input_per_mtok: 0.10,
            cache_creation_per_mtok: 0.10,
            cache_read_per_mtok: 0.025,
            output_per_mtok: 0.40,
            input_includes_cache_read: true,
            reasoning_separate_from_output: true,
        });
    }

    None
}

/// Deterministically estimates the USD cost of a single LLM call from `model` and `usage`.
/// Returns `None` if `model` is unrecognized or no token counts were reported.
#[must_use]
pub fn estimate_cost_usd(model: &str, usage: &TokenUsage) -> Option<f64> {
    let normalized = normalize_model_name(model);
    let rates = lookup_rates(&normalized)?;

    if usage.input_tokens.is_none()
        && usage.output_tokens.is_none()
        && usage.cache_creation_input_tokens.is_none()
        && usage.cache_read_input_tokens.is_none()
        && usage.reasoning_tokens.is_none()
    {
        return None;
    }

    let raw_input = usage.input_tokens.unwrap_or(0);
    let cache_creation = usage.cache_creation_input_tokens.unwrap_or(0);
    let cache_read = usage.cache_read_input_tokens.unwrap_or(0);
    let raw_output = usage.output_tokens.unwrap_or(0);
    let reasoning = usage.reasoning_tokens.unwrap_or(0);

    let uncached_input = if rates.input_includes_cache_read {
        raw_input.saturating_sub(cache_read)
    } else {
        raw_input
    };

    let billable_output = if rates.reasoning_separate_from_output {
        raw_output.saturating_add(reasoning)
    } else {
        raw_output.max(reasoning)
    };

    let cost = (uncached_input as f64 * rates.input_per_mtok
        + cache_creation as f64 * rates.cache_creation_per_mtok
        + cache_read as f64 * rates.cache_read_per_mtok
        + billable_output as f64 * rates.output_per_mtok)
        / 1_000_000.0;

    if cost.is_finite() && cost >= 0.0 {
        Some(cost)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_prefixes_and_date_suffixes() {
        assert_eq!(
            normalize_model_name("anthropic/claude-sonnet-4-5-20250929"),
            "claude-sonnet-4-5"
        );
        assert_eq!(normalize_model_name("openai/gpt-4.1-2025-04-14"), "gpt-4.1");
        assert_eq!(
            normalize_model_name("google/gemini-2.5-pro-latest"),
            "gemini-2.5-pro"
        );
    }

    #[test]
    fn estimates_anthropic_cost_with_cache_tokens() {
        let usage = TokenUsage {
            input_tokens: Some(1_000_000),
            output_tokens: Some(1_000_000),
            total_tokens: Some(3_000_000),
            cache_creation_input_tokens: Some(1_000_000),
            cache_read_input_tokens: Some(1_000_000),
            reasoning_tokens: None,
        };
        let cost = estimate_cost_usd("anthropic/claude-sonnet-4-5-20250929", &usage);
        // 3.00 + 3.75 + 0.30 + 15.00 = 22.05
        assert!(cost.is_some());
        if let Some(c) = cost {
            assert!((c - 22.05).abs() < 1e-6, "got {c}");
        }
    }

    #[test]
    fn estimates_openai_and_gemini_costs() {
        let openai_usage = TokenUsage {
            input_tokens: Some(1_000_000),
            output_tokens: Some(500_000),
            total_tokens: Some(1_500_000),
            cache_creation_input_tokens: None,
            cache_read_input_tokens: Some(400_000),
            reasoning_tokens: Some(100_000),
        };
        // gpt-4.1: uncached 600k @ $2.00 ($1.20) + cached 400k @ $0.50 ($0.20) + output 500k @ $8.00 ($4.00) = $5.40
        let c_openai = estimate_cost_usd("openai/gpt-4.1", &openai_usage);
        assert!(c_openai.is_some());
        if let Some(c) = c_openai {
            assert!((c - 5.40).abs() < 1e-6, "got {c}");
        }

        let gemini_usage = TokenUsage {
            input_tokens: Some(1_000_000),
            output_tokens: Some(200_000),
            total_tokens: Some(1_500_000),
            cache_creation_input_tokens: None,
            cache_read_input_tokens: Some(500_000),
            reasoning_tokens: Some(300_000),
        };
        // gemini-2.5-pro: uncached 500k @ $1.25 ($0.625) + cached 500k @ $0.3125 ($0.15625) + (200k+300k) @ $10.00 ($5.00) = $5.78125
        let c_gemini = estimate_cost_usd("google/gemini-2.5-pro", &gemini_usage);
        assert!(c_gemini.is_some());
        if let Some(c) = c_gemini {
            assert!((c - 5.78125).abs() < 1e-6, "got {c}");
        }

        assert_eq!(
            estimate_cost_usd("unknown-local-model", &openai_usage),
            None
        );
    }

    #[test]
    fn normalize_model_name_handles_non_ascii_without_panicking() {
        assert_eq!(normalize_model_name("🔥-model-éééé"), "🔥-model-éééé");
        assert_eq!(normalize_model_name("モデル-2025-09-29"), "モデル");
        assert_eq!(normalize_model_name("éééééééééééé"), "éééééééééééé");
    }
}
