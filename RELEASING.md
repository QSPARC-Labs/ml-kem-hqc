# Releasing

1. In a pull request, set the version in `Cargo.toml`, run `cargo check` to
   update `Cargo.lock`, and add a `## X.Y.Z (YYYY-MM-DD)` section to
   `CHANGELOG.md`. Merge it once CI passes.
2. Check that the last commit on `main` is the release, then tag it:

   ```sh
   git fetch origin
   git log -1 origin/main
   git tag -a vX.Y.Z -m vX.Y.Z origin/main
   git push origin vX.Y.Z
   ```

3. Under Actions, check that the run is for that commit and approve the
   `publish` job.

The [workflow](.github/workflows/release.yml) tests the tagged commit,
publishes it to crates.io and creates the GitHub release.

If only the GitHub release fails, use "Re-run failed jobs", or create it by hand
from the tag. A published version cannot be replaced: fix the problem and
release a new one.
