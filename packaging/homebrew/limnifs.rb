class Limnifs < Formula
  desc "Content-addressed, compressed, immutable filesystem image format"
  homepage "https://limnifs.org"
  version "0.4.17"
  license any_of: ["Apache-2.0", "MIT"]

  # Prebuilt release binaries: limni-vX.Y.Z-<target>.tar.gz with a matching
  # .sha256 published on the GitHub release for the limni-vX.Y.Z tag.
  # Rendered by scripts/render_homebrew_formula.py from the release
  # checksums; the copy attached to the release is `limnifs.rb`.
  on_macos do
    on_arm do
      url "https://github.com/limnifs/limnifs/releases/download/limni-v#{version}/limni-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "98894be9f57d6a29bb317d7c8b5bd75ee75cc72118b2d149e945640723cdace2"
    end
    on_intel do
      url "https://github.com/limnifs/limnifs/releases/download/limni-v#{version}/limni-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "c692f89b2f205d3c7f1d01f26925dfdeef250c80b89392fa83205e27b5e4774e"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/limnifs/limnifs/releases/download/limni-v#{version}/limni-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "589956a31c240d41c36db822031ff4024426af6903fdecb7a00a8381b7b08245"
    end
    on_intel do
      url "https://github.com/limnifs/limnifs/releases/download/limni-v#{version}/limni-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "2bff411fc9def66bc6e2ae3d567c7dfb936c026273ee071575e7ba799e0fd492"
    end
  end

  def install
    bin.install "limni"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/limni --version")
  end
end
