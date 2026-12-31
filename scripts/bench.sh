#!/usr/bin/env sh
# Reproducible local micro-benchmark for blood (verify --git-diff, checkpoint, rewind).
# Uses `hyperfine` when available, or falls back to POSIX `date` timing.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

if [ -n "${BLOOD_BIN:-}" ] && [ -x "${BLOOD_BIN}" ]; then
  BIN="$BLOOD_BIN"
elif [ -x "$REPO_ROOT/target/release/blood" ]; then
  BIN="$REPO_ROOT/target/release/blood"
elif [ -x "$REPO_ROOT/target/debug/blood" ]; then
  BIN="$REPO_ROOT/target/debug/blood"
elif command -v blood >/dev/null 2>&1; then
  BIN="$(command -v blood)"
else
  echo "Building release blood binary..."
  (cd "$REPO_ROOT" && cargo build --package blood-cli --locked --release)
  BIN="$REPO_ROOT/target/release/blood"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

FIXTURE="$TMP_DIR/repo"
mkdir -p "$FIXTURE/src" "$FIXTURE/pkg" "$FIXTURE/py" "$FIXTURE/web"

(
  cd "$FIXTURE"
  git init -q
  git config user.name "Blood Bench"
  git config user.email "bench@example.com"

  cat > src/lib.rs <<'EOF'
pub fn compute(x: i32, y: i32) -> i32 {
    x.saturating_add(y)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn computes_sum() {
        assert_eq!(compute(2, 3), 5);
    }
}
EOF

  cat > web/app.ts <<'EOF'
export function greet(name: string): string {
  return `hello ${name}`;
}
EOF

  cat > py/calc.py <<'EOF'
def multiply(a: int, b: int) -> int:
    return a * b
EOF

  cat > pkg/math.go <<'EOF'
package pkg

func Sub(a, b int) int {
	return a - b
}
EOF

  git add .
  git commit -q -m "Initial multi-language fixture"

  # Second commit with clean multi-language diff
  cat >> src/lib.rs <<'EOF'

pub fn double(x: i32) -> i32 {
    x.saturating_mul(2)
}
EOF
  cat >> web/app.ts <<'EOF'
export function shout(name: string): string {
  return name.toUpperCase();
}
EOF
  cat >> py/calc.py <<'EOF'

def divide(a: int, b: int) -> float:
    return a / b
EOF
  cat >> pkg/math.go <<'EOF'

func Add(a, b int) int {
	return a + b
}
EOF

  git add .
  git commit -q -m "Add helper functions"

  "$BIN" init --name bench >/dev/null
  BASE_STEP="$("$BIN" --json status | sed -n 's/.*"id": *"\(step_[^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "${BASE_STEP}" ]; then
    echo "error: failed to determine base step ID from blood status" >&2
    exit 1
  fi

  RUNS="${BLOOD_BENCH_RUNS:-5}"
  case "${RUNS}" in
    ''|*[!0-9]*)
      echo "error: BLOOD_BENCH_RUNS must be a positive integer (got '${RUNS}')" >&2
      exit 1
      ;;
  esac
  if [ "${RUNS}" -le 0 ]; then
    echo "error: BLOOD_BENCH_RUNS must be > 0 (got '${RUNS}')" >&2
    exit 1
  fi

  echo "Benchmarking: $BIN ($("$BIN" --version))"
  echo "Fixture: 4 languages (Rust, TypeScript, Python, Go)"
  echo ""

  if command -v hyperfine >/dev/null 2>&1; then
    hyperfine --warmup 2 --runs 10 \
      -n "blood verify --git-diff" "'$BIN' verify --git-diff"
    hyperfine --warmup 2 --runs 10 \
      --prepare "printf '\n// bench mutation %s\n' \"\$(date +%s%N 2>/dev/null || date +%s)\" >> src/lib.rs" \
      -n "blood checkpoint" "'$BIN' checkpoint -m bench-step"
    hyperfine --warmup 2 --runs 10 \
      --prepare "printf '\n// rewind mutation %s\n' \"\$(date +%s%N 2>/dev/null || date +%s)\" >> src/lib.rs" \
      -n "blood rewind" "'$BIN' rewind '$BASE_STEP' --force"
  else
    now_ms() {
      ts="$(date +%s%3N 2>/dev/null || true)"
      if printf '%s\n' "$ts" | grep -Eq '^[0-9]{13,}$'; then
        printf '%s\n' "$ts"
      elif command -v perl >/dev/null 2>&1; then
        perl -MTime::HiRes=time -e 'printf "%.0f\n", time()*1000'
      else
        echo "$(($(date +%s) * 1000))"
      fi
    }

    bench_cmd() {
      label="$1"
      mutate="$2"
      shift 2
      total_ms=0
      i=0
      while [ "$i" -lt "$RUNS" ]; do
        if [ "$mutate" = "1" ]; then
          printf '\n// bench mutation %d\n' "$i" >> src/lib.rs
        fi
        start="$(now_ms)"
        "$@" >/dev/null
        end="$(now_ms)"
        total_ms=$((total_ms + end - start))
        i=$((i + 1))
      done
      avg=$((total_ms / RUNS))
      printf "%-26s %d runs  total=%dms  avg=%dms\n" "$label" "$RUNS" "$total_ms" "$avg"
    }

    bench_cmd "blood verify --git-diff" 0 "$BIN" verify --git-diff
    bench_cmd "blood checkpoint" 1 "$BIN" checkpoint -m bench-step
    bench_cmd "blood rewind" 1 "$BIN" rewind "$BASE_STEP" --force
  fi
)
