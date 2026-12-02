#!/usr/bin/env ruby

require 'uri'

version, sha256, url, homepage = ARGV
abort 'Usage: render-cask.rb VERSION SHA256 DOWNLOAD_URL HOMEPAGE' unless ARGV.length == 4
abort 'Expected a release version' unless version.match?(/\A(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:m[1-9][0-9]*)?\z/)
abort 'Expected the SHA-256 of the notarized release archive' unless sha256.match?(/\A[0-9a-f]{64}\z/)

[url, homepage].each do |value|
  begin
    parsed = URI.parse(value)
    abort 'Expected an HTTPS URL without embedded credentials' unless parsed.is_a?(URI::HTTPS) && parsed.host && parsed.userinfo.nil?
  rescue URI::InvalidURIError
    abort 'Expected a valid HTTPS URL'
  end
end

bundle_version = version.split("m", 2).first
abort 'Expected a notarized distribution archive name' unless URI.parse(url).path.end_with?("/RUWAC-macOS-#{bundle_version}.zip")

puts <<~CASK
  cask "ruwac" do
    version #{version.dump}
    sha256 #{sha256.dump}

    url #{url.dump}
    name "RUWAC"
    desc "Manage remote RUWAC terminals and files"
    homepage #{homepage.dump}

    if ::Version.new(::HOMEBREW_VERSION) >= ::Version.new("6.0.0")
      depends_on macos: :sonoma
    else
      depends_on macos: ">= :sonoma"
    end

    app "RUWAC.app"
  end
CASK
