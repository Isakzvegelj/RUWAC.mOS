cask "ruwac" do
  version "0.1.0"
  sha256 "3f616d82ee2aa0c2b31f3c6cb2d072ad80af267d25ecd5c37a8df67523f62f17"

  url "https://github.com/w3fans/RUWAC.mOS/releases/download/v0.1.0/RUWAC-macOS-0.1.0.zip"
  name "RUWAC"
  desc "Manage remote RUWAC terminals and files"
  homepage "https://github.com/w3fans/RUWAC.mOS"

  if ::Version.new(::HOMEBREW_VERSION) >= ::Version.new("6.0.0")
    depends_on macos: :sonoma
  else
    depends_on macos: ">= :sonoma"
  end

  app "RUWAC.app"
end
