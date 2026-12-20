# Homebrew formula for Bloatrail.
#
#   brew install Juuzoe/tap/bloatrail
#
# Homebrew removed installation from a formula URL, so this file has to live in
# a tap repository named homebrew-tap before anyone can install from it.
class Bloatrail < Formula
  desc "Developer-aware disk analyser that explains what is safe to delete"
  homepage "https://github.com/Juuzoe/bloatrail"
  version "0.5.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.1/bloatrail-v0.5.1-aarch64-apple-darwin.tar.gz"
      sha256 "218785bde3359ac8b68fa1810985ca778e7c2d73db73ba2f3ca5739c023475b4"
    end
    on_intel do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.1/bloatrail-v0.5.1-x86_64-apple-darwin.tar.gz"
      sha256 "dfe01ed5b5d5deef9e2b23206f43e4d622a8f4e92bc2296947040e784f3f6212"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.1/bloatrail-v0.5.1-aarch64-unknown-linux-musl.tar.gz"
      sha256 "fdc1dbfbe1a004d28de51ad247c64c54682abf99ef1d92df514cc13a8b29ebe8"
    end
    on_intel do
      url "https://github.com/Juuzoe/bloatrail/releases/download/v0.5.1/bloatrail-v0.5.1-x86_64-unknown-linux-musl.tar.gz"
      sha256 "346cbee243341b1e53538dd8c98c2bbc8e38530a788a3b18462bcd0478876d77"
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
