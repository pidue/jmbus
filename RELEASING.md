# Making a release

A version on Maven Central cannot be changed or removed. Check everything first.

## Once on a computer

- A GPG key whose public half is on `keyserver.ubuntu.com`.
- A program that asks for its passphrase in a window, because Gradle has no
  terminal for `gpg` to ask in. On a Mac: `brew install pinentry-mac`, then the
  line `pinentry-program /opt/homebrew/bin/pinentry-mac` in
  `~/.gnupg/gpg-agent.conf`, then `gpgconf --kill gpg-agent`.
- A user token of <https://central.sonatype.com> in `~/.gradle/gradle.properties`,
  as `mavenCentralUsername` and `mavenCentralPassword`. Never in this repository.

## Each release

1. Commit everything, and run `./gradlew build`.
2. Upload: `./gradlew publishToMavenCentral -PreleaseVersion=1.0.0`.
3. On <https://central.sonatype.com>, under Deployments, check the files, then
   press **Publish**. Press **Drop** to throw the upload away.
4. Tag the commit: `git tag v1.0.0 && git push origin v1.0.0`.

To try a version on this computer only: `./gradlew publishToMavenLocal`.
