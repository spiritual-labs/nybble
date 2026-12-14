class Nybble < Formula
  desc "Fast, lightweight hex editor with zero-config binary parsing and diff"
  homepage "https://github.com/spiritual-labs/nybble"
  version "@VERSION@"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    url "https://github.com/spiritual-labs/nybble/releases/download/v@VERSION@/nybble-v@VERSION@-universal-macos.tar.gz"
    sha256 "@SHA256_MACOS_TAR@"
  end

  on_linux do
    on_intel do
      url "https://github.com/spiritual-labs/nybble/releases/download/v@VERSION@/nybble-v@VERSION@-x86_64-linux.tar.gz"
      sha256 "@SHA256_LINUX_TAR@"
    end
  end

  def install
    bin.install "nybble"
    pkgshare.install "schemas"
    doc.install "README.md"
  end

  test do
    assert_match "HEADLESS CHECK PASS", shell_output("#{bin}/nybble --headless-check")
  end
end
