# Homebrew formula for Bloatrail.
#
#   brew install Juuzoe/tap/bloatrail
#
# Homebrew removed installation from a formula URL, so this file has to live in
# a tap repository named homebrew-tap before anyone can install from it.
class Bloatrail < Formula
  desc "Developer-aware disk analyser that explains what is safe to delete"
  homepage "https://github.com/Juuzoe/bloatrail"
  version "0.5.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.0/bloatrail-v0.5.0-aarch64-apple-darwin.tar.gz"
      sha256 "1e209d65705cc27ba168a8b3941692c079f563407945de3cff44e73d88cde4a9"
    end
    on_intel do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.0/bloatrail-v0.5.0-x86_64-apple-darwin.tar.gz"
      sha256 "3385d2b5384b5f9762cfd8959c7371851ea5d2cd625f665ffe381601cca314db"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.0/bloatrail-v0.5.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "6b3fb846172c20bb87379ff5adb4172f52d50cb477975adc4d369622a9dc3ac3"
    end
    on_intel do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.0/bloatrail-v0.5.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "60d1fe7edf53bb3642cda7f7d9e98e8265457f8c6ffd52acbafe223b744cc971"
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
