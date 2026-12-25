# Signing a release tag

From the next release on, the maintainer signs the version tag with their own key. This page has two parts: the steps
for the maintainer (Windows 11, Git for Windows), and how anybody checks such a tag.

**No tag is signed yet.** v0.1.0 to v0.13.0 carry no signature and stay that way: nobody can
change a release tag while the tag ruleset "Release tags" is active ([GOVERNANCE.md](../../GOVERNANCE.md)).

## For the maintainer

Open **Git Bash** (it comes with Git for Windows) for every step. Git must be 2.34 or newer: `git --version`.

### Once: make the key and tell git and GitHub

1. Make a key that is used for nothing else:

   ```sh
   ssh-keygen -t ed25519 -f ~/.ssh/fengarde_signing -C "FENGARDE release signing"
   ```

   It asks for a passphrase twice. Choose a real one. Without it, every program that runs under your Windows account
   can sign a release in your name, an AI session included. For the same reason, don't put this key into an SSH agent.

2. There are two files now. `~/.ssh/fengarde_signing` is the private key: it stays on this computer, plus one backup
   offline, and never goes into a repository, a chat or an email. `~/.ssh/fengarde_signing.pub` is the public key.

3. In the folder of your FENGARDE clone, tell git to sign with it:

   ```sh
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/fengarde_signing.pub
   ```

4. Tell git which key counts as yours when it checks a signature:

   ```sh
   echo "supermhel namespaces=\"git\" $(cat ~/.ssh/fengarde_signing.pub)" > ~/.ssh/fengarde_signers
   git config gpg.ssh.allowedSignersFile ~/.ssh/fengarde_signers
   ```

5. Show the public key with `cat ~/.ssh/fengarde_signing.pub` and copy the line. On GitHub: your picture, Settings,
   SSH and GPG keys, New SSH key. **Key type: "Signing Key"**, not "Authentication Key". Paste, save.

6. GitHub shows a tag as "Verified" only when the tag's email address is a confirmed address of your account.
   `git config user.email` shows the address git will write into the tag. It becomes public with the tag.

7. Try it with a tag that stays on your computer:

   ```sh
   git tag -s signing-test -m "signing test"
   git tag -v signing-test
   git tag -d signing-test
   ```

   The second command must say `Good "git" signature for supermhel`.

### For each release

> **Read this before you type the commands.** Once a `v*` tag is on GitHub, nobody can move or delete it, you included,
> while the tag ruleset "Release tags" is active. A tag pushed without a signature, with a wrong key or on the wrong
> commit then stays, and the repair is a new version number. Until the push, everything is on your computer and can be
> corrected. The push also starts the release workflow.

The release pull request is merged ([changelog.d/README.md](../../changelog.d/README.md#release)). The example uses
v0.14.0.

1. Go to the merged state and look at it. The commit must be the merge of the release pull request:

   ```sh
   git switch main
   git pull --ff-only
   git log -1
   ```

2. Sign the tag:

   ```sh
   git tag -s v0.14.0 -m "FENGARDE v0.14.0"
   ```

3. Check it, still on your computer. The first command must say `Good "git" signature for supermhel`, and the second
   must show the commit from step 1:

   ```sh
   git tag -v v0.14.0
   git log -1 v0.14.0
   ```

   Something is wrong? `git tag -d v0.14.0` removes it here, and you start again at step 1.

4. Only now push this one tag:

   ```sh
   git push origin v0.14.0
   ```

5. Open <https://github.com/supermhel/fengarde/tags>. The tag must be marked "Verified". Put the key's fingerprint into
   the release notes, so that a user has a second place to compare it with:

   ```sh
   ssh-keygen -lf ~/.ssh/fengarde_signing.pub
   ```

**Leave the key on GitHub** when you replace it by a new one. Users read it from there, and without it they cannot
check the older tags. If somebody else may have the private key, delete it on GitHub, sign with a new key from then
on, and say in a security advisory which releases you signed yourself.

## For users: check a signed tag

Look at <https://github.com/supermhel/fengarde/tags>: "Verified" means GitHub checked the signature against a key of
the account that made the tag. To check it yourself you need Git 2.34 and OpenSSH 8.2 or newer.

GitHub publishes the maintainer's signing keys at <https://api.github.com/users/supermhel/ssh_signing_keys>. (The
address `github.com/supermhel.keys` lists the keys for signing in, not these.) In a clone, for example for
v0.14.0, in a shell on Linux or macOS, or in **Git Bash on Windows** (not PowerShell, where these lines do not work as written):

```sh
curl -fsS https://api.github.com/users/supermhel/ssh_signing_keys \
  | sed -n 's/.*"key": *"\([^"]*\)".*/supermhel namespaces="git" \1/p' > fengarde-signers
git fetch origin tag v0.14.0
git -c gpg.ssh.allowedSignersFile="$PWD/fengarde-signers" verify-tag v0.14.0
```

- The last command must say `Good "git" signature for supermhel` and end with exit code 0. It also prints the key's
  fingerprint (`SHA256:...`): compare it with the one in the release notes.
- `Good "git" signature` **without** "for supermhel", followed by `No principal matched`, is a failure: signed, but not
  with one of these keys. `error: no signature found` means: not signed.
- An empty `fengarde-signers` means that no signing key is published.

## What this does not cover

- **Older tags.** v0.1.0 to v0.13.0 are not signed, and `verify-tag` fails for them.
- **The downloads.** The signature belongs to the tag, so to the source in git. The source archive and the images are
  signed separately, by the release workflow, not with this key:
  [SECURITY.md, "Verifying release artifacts"](../../SECURITY.md#verifying-release-artifacts).
- **A taken-over GitHub account.** Key list and release notes both come from GitHub. Whoever controls the account can
  add another key. Keep the fingerprint you saw first and compare it at the next release.
- **Whether the code is good.** A signature says who released it.
- **A forgotten signature.** No automatic check refuses an unsigned tag. Step 3 is the check.
