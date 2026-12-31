# Homebrew formula template for blood.
# Asset names and checksums correspond to .github/workflows/release.yml and SHA256SUMS.txt.
class Blood < Formula
  desc "Causal Agent Flight Recorder, Per-Step Time-Travel, MITM/MCP Proxy & Verification Kernel"
  homepage "https://github.com/kakarot700/Blood-"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/kakarot700/Blood-/releases/download/v#{version}/blood-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_SHA256SUMS_AARCH64_APPLE_DARWIN"
    end

    on_intel do
      url "https://github.com/kakarot700/Blood-/releases/download/v#{version}/blood-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_SHA256SUMS_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/kakarot700/Blood-/releases/download/v#{version}/blood-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_SHA256SUMS_AARCH64_UNKNOWN_LINUX_GNU"
    end

    on_intel do
      url "https://github.com/kakarot700/Blood-/releases/download/v#{version}/blood-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_SHA256SUMS_X86_64_UNKNOWN_LINUX_GNU"
    end
  end

  def install
    bin.install "blood"
  end

  test do
    assert_match "blood #{version}", shell_output("#{bin}/blood --version")
  end
end
