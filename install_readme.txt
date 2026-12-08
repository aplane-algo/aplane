This v0.56.0 release is NOT compatible with previous versions and must be
installed as a new release, not as an upgrade.

Native key types are renamed: ed25519 is now native.ed25519, and falcon1024 is
now native.falcon1024. A signer store from an earlier release will not open on
this release.

Before removing the old install, read "Moving a signer to v0.56.0" in the
release notes. Some of its steps must run on the old install.

  https://github.com/aplane-algo/aplane/blob/v0.56.0/docs/RELEASE_NOTES.md
