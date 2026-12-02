cask "ruwac" do
  version "0.4.99m1"
  sha256 "a2275e9bff3426593f84cc4395f6c99b1bebb1fcebd07cfd5c0696c180f871a6"

  url "https://github.com/w3fans/RUWAC.mOS/releases/download/v0.4.99m1/RUWAC-macOS-0.4.99.zip"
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
