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
    url "https://github.com/spiritual-labs/nybble/releases/download/v@VERSION@/nybble-v@VERSION@-x86_64-linux.tar.gz"
    sha256 "@SHA256_LINUX_TAR@"
    # Releases include only an x86_64 Linux build. The URL is set for every Linux architecture, so
    # that on ARM this requirement fails with a clear message rather than a missing-URL error.
    depends_on arch: :x86_64
  end

  def install
    # The release tarballs hold a single top-level directory (nybble-v<version>-<platform>/), and
    # Homebrew changes into it before calling install, so these paths are relative to it.
    bin.install "nybble"
    pkgshare.install "schemas"
    doc.install "README.md"
    doc.install "THIRD-PARTY-NOTICES.txt"
  end

  test do
    assert_match "HEADLESS CHECK PASS", shell_output("#{bin}/nybble --headless-check")
  end
end
