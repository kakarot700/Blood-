//! Pure, deterministic cost, step, wall-time, and thrash-loop circuit breakers.

use crate::error::{ExecError, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MICROS_PER_USD: f64 = 1_000_000.0;

fn usd_to_micros(amount: f64, label: &str) -> Result<u64> {
    if !amount.is_finite() || amount < 0.0 {
        return Err(ExecError::CircuitBreakerTripped {
            kind: BreakerKind::MaxCostUsd.as_str().to_owned(),
            reason: format!("invalid {label}: {amount} (must be finite and non-negative)"),
        });
    }
    let scaled = (amount * MICROS_PER_USD).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (u64::MAX as f64) {
        return Err(ExecError::CircuitBreakerTripped {
            kind: BreakerKind::MaxCostUsd.as_str().to_owned(),
            reason: format!("{label} overflowed microdollar range: {amount}"),
        });
    }
    Ok(scaled as u64)
}

/// Classification of a tripped circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerKind {
    MaxSteps,
    MaxCostUsd,
    ConsecutiveRepeats,
    MaxWallTime,
}

impl BreakerKind {
    /// Canonical snake_case identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::MaxSteps => "max_steps",
            Self::MaxCostUsd => "max_cost_usd",
            Self::ConsecutiveRepeats => "max_consecutive_repeats",
            Self::MaxWallTime => "max_wall_time_ms",
        }
    }
}

impl fmt::Display for BreakerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration thresholds for [`CircuitBreakerState`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    /// Maximum total steps allowed in a run (`None` = unlimited).
    pub max_steps: Option<u64>,
    /// Maximum cumulative LLM/API spend in USD (`None` = unlimited).
    pub max_cost_usd: Option<f64>,
    /// Trips when the same normalized command/tool call is repeated this many times consecutively
    /// (e.g. `Some(3)` trips on the 3rd consecutive identical invocation).
    pub max_consecutive_repeats: Option<usize>,
    /// Maximum wall-clock duration in milliseconds (`None` = unlimited).
    pub max_wall_time_ms: Option<u64>,
    /// Sliding window capacity retained for recent command inspection.
    pub window_size: usize,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_steps: Some(200),
            max_cost_usd: Some(25.0),
            max_consecutive_repeats: Some(5),
            max_wall_time_ms: Some(30 * 60 * 1_000),
            window_size: 32,
        }
    }
}

/// Deterministic state machine tracking execution budgets and thrash loops.
#[derive(Debug, Clone)]
pub struct CircuitBreakerState {
    config: CircuitBreakerConfig,
    started_at_ms: u64,
    started_instant: Instant,
    steps: u64,
    cost_micros: u64,
    consecutive_repeats: usize,
    last_normalized_command: Option<String>,
    recent_commands: VecDeque<String>,
}

impl CircuitBreakerState {
    /// Creates a new breaker state anchored at `started_at_ms` (deterministic for tests).
    #[must_use]
    pub fn new(config: CircuitBreakerConfig, started_at_ms: u64) -> Self {
        let cap = config.window_size.max(1);
        Self {
            config,
            started_at_ms,
            started_instant: Instant::now(),
            steps: 0,
            cost_micros: 0,
            consecutive_repeats: 0,
            last_normalized_command: None,
            recent_commands: VecDeque::with_capacity(cap),
        }
    }

    /// Creates a new breaker state anchored at the current system clock.
    #[must_use]
    pub fn start_now(config: CircuitBreakerConfig) -> Self {
        Self::new(config, current_time_ms())
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> &CircuitBreakerConfig {
        &self.config
    }

    /// Returns total recorded steps.
    #[must_use]
    pub const fn steps(&self) -> u64 {
        self.steps
    }

    /// Returns cumulative recorded cost in USD.
    #[must_use]
    pub fn cost_usd(&self) -> f64 {
        self.cost_micros as f64 / MICROS_PER_USD
    }

    /// Returns cumulative recorded cost in integer microdollars (`1e-6` USD).
    #[must_use]
    pub const fn cost_micros(&self) -> u64 {
        self.cost_micros
    }

    /// Returns the current consecutive repeat count of the last normalized command.
    #[must_use]
    pub const fn consecutive_repeats(&self) -> usize {
        self.consecutive_repeats
    }

    /// Returns elapsed wall-clock milliseconds relative to `now_ms`.
    #[must_use]
    pub const fn elapsed_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.started_at_ms)
    }

    /// Returns elapsed wall-clock milliseconds measured by the monotonic clock.
    #[must_use]
    pub fn monotonic_elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_instant.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns the sliding window of recent normalized commands.
    #[must_use]
    pub fn recent_commands(&self) -> &VecDeque<String> {
        &self.recent_commands
    }

    /// Checks whether the wall-clock time budget has been exceeded at `now_ms`.
    pub fn check_wall_time(&self, now_ms: u64) -> Result<()> {
        if let Some(limit) = self.config.max_wall_time_ms {
            let elapsed = self.elapsed_ms(now_ms);
            if elapsed > limit {
                return Err(ExecError::CircuitBreakerTripped {
                    kind: BreakerKind::MaxWallTime.as_str().to_owned(),
                    reason: format!("elapsed wall time {elapsed} ms exceeded limit {limit} ms"),
                });
            }
        }
        Ok(())
    }

    /// Checks whether the wall-clock time budget has been exceeded using the monotonic clock.
    pub fn check_wall_time_monotonic(&self) -> Result<()> {
        if let Some(limit) = self.config.max_wall_time_ms {
            let elapsed = self.monotonic_elapsed_ms();
            if elapsed > limit {
                return Err(ExecError::CircuitBreakerTripped {
                    kind: BreakerKind::MaxWallTime.as_str().to_owned(),
                    reason: format!(
                        "monotonic elapsed wall time {elapsed} ms exceeded limit {limit} ms"
                    ),
                });
            }
        }
        Ok(())
    }

    fn add_and_check_cost(&mut self, cost_delta_usd: f64) -> Result<()> {
        let delta_micros = usd_to_micros(cost_delta_usd, "cost_delta_usd")?;
        let limit_micros = match self.config.max_cost_usd {
            Some(limit) => Some(usd_to_micros(limit, "max_cost_usd")?),
            None => None,
        };

        self.cost_micros = self.cost_micros.saturating_add(delta_micros);

        if let Some(limit_m) = limit_micros
            && self.cost_micros > limit_m
        {
            return Err(ExecError::CircuitBreakerTripped {
                kind: BreakerKind::MaxCostUsd.as_str().to_owned(),
                reason: format!(
                    "cumulative cost ${:.6} exceeded max_cost_usd limit ${:.6}",
                    self.cost_usd(),
                    limit_m as f64 / MICROS_PER_USD
                ),
            });
        }
        Ok(())
    }

    /// Records a single step with an optional command/tool signature and optional USD cost delta,
    /// evaluating all configured circuit breakers in a deterministic order.
    pub fn record_step(
        &mut self,
        command: Option<&str>,
        cost_delta_usd: f64,
        now_ms: u64,
    ) -> Result<()> {
        self.check_wall_time(now_ms)?;

        self.steps = self.steps.saturating_add(1);
        if let Some(limit) = self.config.max_steps
            && self.steps > limit
        {
            return Err(ExecError::CircuitBreakerTripped {
                kind: BreakerKind::MaxSteps.as_str().to_owned(),
                reason: format!("step count {} exceeded max_steps limit {limit}", self.steps),
            });
        }

        self.add_and_check_cost(cost_delta_usd)?;

        if let Some(raw_cmd) = command {
            self.track_command(raw_cmd)?;
        }

        Ok(())
    }

    /// Convenience helper to record a command execution with zero cost delta.
    pub fn record_command(&mut self, command: &str, now_ms: u64) -> Result<()> {
        self.record_step(Some(command), 0.0, now_ms)
    }

    /// Records an LLM/API cost increment without incrementing the step counter.
    pub fn record_cost(&mut self, cost_delta_usd: f64, now_ms: u64) -> Result<()> {
        self.check_wall_time(now_ms)?;
        self.add_and_check_cost(cost_delta_usd)
    }

    /// Hydrates historical state (from `BloodStore`) without tripping breakers, so subsequent
    /// live calls to [`Self::record_step`] or [`Self::record_command`] enforce limits across
    /// separate CLI invocations.
    pub fn hydrate_step(&mut self, command: Option<&str>, cost_delta_usd: f64) {
        self.steps = self.steps.saturating_add(1);
        if cost_delta_usd.is_finite() && cost_delta_usd > 0.0 {
            let scaled = (cost_delta_usd * MICROS_PER_USD).round();
            if scaled.is_finite() && scaled >= 0.0 && scaled <= (u64::MAX as f64) {
                self.cost_micros = self.cost_micros.saturating_add(scaled as u64);
            }
        }
        if let Some(raw_cmd) = command {
            let normalized = normalize_command(raw_cmd);
            if !normalized.is_empty() {
                if self.last_normalized_command.as_deref() == Some(normalized.as_str()) {
                    self.consecutive_repeats = self.consecutive_repeats.saturating_add(1);
                } else {
                    self.last_normalized_command = Some(normalized.clone());
                    self.consecutive_repeats = 1;
                }
                let max_win = self.config.window_size.max(1);
                if self.recent_commands.len() >= max_win {
                    self.recent_commands.pop_front();
                }
                self.recent_commands.push_back(normalized);
            }
        }
    }

    fn track_command(&mut self, raw_cmd: &str) -> Result<()> {
        let normalized = normalize_command(raw_cmd);
        if normalized.is_empty() {
            return Ok(());
        }

        if self.last_normalized_command.as_deref() == Some(normalized.as_str()) {
            self.consecutive_repeats = self.consecutive_repeats.saturating_add(1);
        } else {
            self.last_normalized_command = Some(normalized.clone());
            self.consecutive_repeats = 1;
        }

        let max_win = self.config.window_size.max(1);
        if self.recent_commands.len() >= max_win {
            self.recent_commands.pop_front();
        }
        self.recent_commands.push_back(normalized.clone());

        if let Some(limit) = self.config.max_consecutive_repeats
            && limit > 0
        {
            if self.consecutive_repeats >= limit {
                return Err(ExecError::CircuitBreakerTripped {
                    kind: BreakerKind::ConsecutiveRepeats.as_str().to_owned(),
                    reason: format!(
                        "command '{normalized}' repeated {} consecutive times (limit {limit})",
                        self.consecutive_repeats
                    ),
                });
            }
            let min_cycles = limit.max(2);
            for period in 2..=3 {
                if detect_repeating_cycle(&self.recent_commands, period, min_cycles) {
                    return Err(ExecError::CircuitBreakerTripped {
                        kind: BreakerKind::ConsecutiveRepeats.as_str().to_owned(),
                        reason: format!(
                            "alternating command cycle of period {period} repeated {min_cycles} times (limit {limit})"
                        ),
                    });
                }
            }
        }

        Ok(())
    }
}

fn detect_repeating_cycle(recent: &VecDeque<String>, period: usize, min_cycles: usize) -> bool {
    let Some(needed) = period.checked_mul(min_cycles) else {
        return false;
    };
    if period < 2 || min_cycles < 2 || recent.len() < needed {
        return false;
    }
    let start = recent.len() - needed;
    for offset in 0..needed {
        if recent[start + offset] != recent[start + (offset % period)] {
            return false;
        }
    }
    true
}

/// Normalizes a command string by trimming and collapsing internal ASCII whitespace runs.
#[must_use]
pub fn normalize_command(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Returns current UNIX epoch time in milliseconds.
#[must_use]
pub fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_whitespace() {
        assert_eq!(
            normalize_command("  cargo   test\t --all \n"),
            "cargo test --all"
        );
        assert_eq!(normalize_command("   "), "");
    }

    #[test]
    fn trips_on_wall_time_limit() {
        let cfg = CircuitBreakerConfig {
            max_steps: None,
            max_cost_usd: None,
            max_consecutive_repeats: None,
            max_wall_time_ms: Some(1_000),
            window_size: 8,
        };
        let mut state = CircuitBreakerState::new(cfg, 10_000);
        assert!(state.record_step(Some("echo ok"), 0.0, 10_500).is_ok());
        assert!(state.record_step(Some("echo ok"), 0.0, 11_000).is_ok());
        let err = state.record_step(Some("echo late"), 0.0, 11_001);
        assert!(matches!(
            err,
            Err(ExecError::CircuitBreakerTripped { ref kind, .. })
                if kind == BreakerKind::MaxWallTime.as_str()
        ));
    }
}
