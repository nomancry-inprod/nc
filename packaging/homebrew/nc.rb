# Homebrew formula for Nomancry. Update with tools/update_packaging.py, then copy to
# benthica/homebrew-tap as Formula/nc.rb.
class Nomancry < Formula
  desc "Systems language compiler with capability checks, contracts, and C99 codegen"
  homepage "https://benthica.github.io/nc/"
  version "3.5.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/nomancry-inprod/nomancry/releases/download/v#{version}/nc-macos-arm64.tar.gz"
      sha256 "f3a925d5a97a5172bbdecbe02938286876d1b6a017cbf7560f5a8056ce26d4f3"
    end

    on_intel do
      url "https://github.com/nomancry-inprod/nomancry/releases/download/v#{version}/nc-macos-x86_64.tar.gz"
      sha256 "3ac5f26a5014ecc2822d4822ba5e1a1d68bfc372e7847d13c98a75cf30cc433f"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/nomancry-inprod/nomancry/releases/download/v#{version}/nc-linux-arm64.tar.gz"
      sha256 "3ae92ee3a2bd758d82f27eca6db9562cf30e1b0c4effcad1dc54d5f4cf2077c4"
    end

    on_intel do
      url "https://github.com/nomancry-inprod/nomancry/releases/download/v#{version}/nc-linux-x86_64.tar.gz"
      sha256 "952a670cd7a87b3e45fae378332e8b53ad930804c581dfab91c8653cb19ed642"
    end
  end

  def install
    bin.install "nc"
  end

  def caveats
    <<~EOS
      `nc run` and `nc build` require a C99 compiler (for example,
      Xcode Command Line Tools on macOS, or `gcc`/`clang` on Linux).
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nc --version")
  end
end
