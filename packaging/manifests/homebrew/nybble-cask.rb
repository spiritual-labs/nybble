cask "nybble" do
  version "@VERSION@"
  sha256 "@SHA256_MACOS_DMG@"

  url "https://github.com/spiritual-labs/nybble/releases/download/v#{version}/Nybble-v#{version}-universal-macos.dmg"
  name "Nybble"
  desc "Fast, lightweight hex editor with zero-config binary parsing and diff"
  homepage "https://github.com/spiritual-labs/nybble"

  depends_on macos: ">= :big_sur"

  app "Nybble.app"
  # No `binary` stanza: the nybble formula installs the command-line tool as bin/nybble, and a cask
  # link at the same path would collide with it (Homebrew does not enforce `conflicts_with formula:`).

  # Nybble keeps its settings, schemas, bookmarks and session in ~/.config/nybble (or
  # $XDG_CONFIG_HOME/nybble, which zap cannot follow); the formula's command-line tool shares it.
  zap trash: [
    "~/.config/nybble",
    "~/Library/Preferences/io.github.spiritual-labs.nybble.plist",
    "~/Library/Saved Application State/io.github.spiritual-labs.nybble.savedState",
  ]

  caveats <<~EOS
    The nybble command-line tool is installed by the nybble formula:
      brew install nybble
  EOS
end
