# Homebrew formula for Bloatrail.
#
#   brew install Juuzoe/tap/bloatrail
#
# Homebrew removed installation from a formula URL, so this file has to live in
# a tap repository named homebrew-tap before anyone can install from it.
class Bloatrail < Formula
  desc "Developer-aware disk analyser that explains what is safe to delete"
  homepage "https://github.com/Juuzoe/bloatrail"
  version "0.5.2"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.2/bloatrail-v0.5.2-aarch64-apple-darwin.tar.gz"
      sha256 "e7c80b3d4ceb80b8d6d53f2385b82cf74e97a115827f746cc189fa8d8e05b70e"
    end
    on_intel do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.2/bloatrail-v0.5.2-x86_64-apple-darwin.tar.gz"
      sha256 "639e5659682fc8e64b3e2d4dee0c4ff085353e38a98d79774e436f96538a3a6e"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.2/bloatrail-v0.5.2-aarch64-unknown-linux-musl.tar.gz"
      sha256 "b691041277e373cf1ae8199933ec2d228180471ccf45b9052afa615ccdcc47b7"
    end
    on_intel do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.2/bloatrail-v0.5.2-x86_64-unknown-linux-musl.tar.gz"
      sha256 "a759ba3355e1b6010dca3682863ddbe359fc35447fae211318a6551287a984c5"
    end
  end

  def install
    bin.install "bloatrail"
    # The desktop app ships in the macOS archives only.
    bin.install "bloatrail-gui" if File.exist?("bloatrail-gui")
    generate_completions_from_executable(bin/"bloatrail", "completions", shells: [:bash, :zsh, :fish])
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/bloatrail --version")
    system bin/"bloatrail", "scan", testpath, "--no-progress", "--json"
  end
end
