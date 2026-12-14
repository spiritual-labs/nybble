cask "nybble" do
  version "@VERSION@"
  sha256 "@SHA256_MACOS_DMG@"

  url "https://github.com/spiritual-labs/nybble/releases/download/v#{version}/Nybble-v#{version}-universal-macos.dmg"
  name "Nybble"
  desc "Fast, lightweight hex editor with zero-config binary parsing and diff"
  homepage "https://github.com/spiritual-labs/nybble"

  depends_on macos: ">= :big_sur"

  app "Nybble.app"
  binary "#{appdir}/Nybble.app/Contents/MacOS/nybble"

  zap trash: [
    "~/Library/Application Support/nybble",
    "~/Library/Preferences/io.github.spiritual-labs.nybble.plist",
  ]
end
