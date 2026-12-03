English | [한국어](README.ko.md)

# pcguard-oss

A Claude Code plugin for Windows that looks at downloaded files, links, open-source repositories and package names **without opening, running or visiting them**, and that stops secrets from slipping into a git commit. Every result says why it was reached, so you learn something each time. It is defensive only: it has no attack features.

## What it does

- **Never runs what it checks.** Files are read as bytes only. Nothing is opened, unpacked, mounted or installed.
- **Never visits a link.** Addresses are analysed as text. There is not even a DNS lookup.
- **Sends nothing out by default.** See "Privacy" below.
- **Explains itself.** Each finding has a rule ID, a reason and a way to check it yourself.

Results use four verdicts:

| Verdict | Meaning | Remember |
|---|---|---|
| Safe (no signs of a problem) | The tool found nothing suspicious in what it can see. | **Not a guarantee.** The tool cannot see everything. |
| Caution | Something may be wrong. Normal files can show it too. | Read the reasons, check the source, decide yourself. |
| Danger | Traits common in malicious files or scam links were found. | Do not open or visit it. Quarantine a file. |
| Unknown | The check could not be finished (read error, unsupported format, short URL, ...). | It means "I don't know", not "fine". |

## Requirements

| Item | Detail |
|---|---|
| OS | Windows 11 |
| Rights | No administrator rights needed (install, run, update) |
| PowerShell | Windows PowerShell 5.1, built into Windows |
| Python | 3.8 or newer, **optional**, standard library only. If present, Office macros are analysed in more depth. Without it only that part is reported as "not checked". |

## Install

Type these in the Claude Code input box:

```
/plugin marketplace add junsu0505-art/pcguard-oss#v1.1.1
/plugin install pcguard-oss@pcguard-oss
/pcguard-oss:setup
```

`setup` checks your PC, can create the settings file and runs a self-test that proves the hook really works.

> **Install it as a plugin. Copying only the `skills` folder does not work.** The skills call the plugin's own scripts and rules, and the hook only exists in a plugin install, so copied skills fail or run without protection. If you copied them earlier, remove the copies and install with the commands above.

To update, read the change list of the new version first, then:

```
/plugin marketplace update pcguard-oss
/reload-plugins
```

Keeping automatic updates off and installing a pinned version tag (as above) is recommended. A plugin runs code on your PC, so read what changed before you move to a new version.

## Commands

| Command | What it does |
|---|---|
| `/pcguard-oss:check-file` | Inspects one file, or up to 200 files in a folder, without opening them: disguised names, download-origin mark, digital signature, archive listing, Office macros, scripts, shortcuts, and the SHA-256 hash. |
| `/pcguard-oss:check-link` | Analyses a link, or every link in a paragraph (up to 50), as text only, with no connection. |
| `/pcguard-oss:check-repo` | Checks a downloaded repository folder before you install or run anything: auto-run spots, risky code patterns, hidden executables, suspicious package names, addresses outside the official registries. |
| `/pcguard-oss:check-package` | Checks an npm, PyPI or Composer package name (and version) against built-in lists: known malicious packages, look-alike names, mixed-alphabet names. It never downloads the package. |
| `/pcguard-oss:quarantine` | **Moves** a suspicious file into a quarantine folder (adds `.quarantined`, keeps a ledger) and can restore it. It never deletes. |
| `/pcguard-oss:setup` | Checks your environment, creates the settings file with your approval and self-tests the hook. Run it once after installing. |
| `/pcguard-oss:explain` | Explains a rule ID from a result (for example `F-EXT-01`, `L-USR-01`): meaning, kind of situation, sources and how to check it safely yourself. |
| `/pcguard-oss:stats` | Summarises your own usage as numbers and records "false alarm", "missed" or "helpful" feedback. |

## Feature table

| Feature | Command or hook | Capability | Last verified |
|---|---|---|---|
| File inspection | `check-file` | Native | 2026-11-11 |
| Office macro deep analysis | `check-file` with optional Python 3.8+ | Adapter | 2026-11-11 |
| Link analysis | `check-link` | Native | 2026-11-11 |
| Repository inspection | `check-repo` | Native | 2026-12-03 |
| Package-name check | `check-package` | Native | 2026-12-03 |
| Online advisory lookup (off by default) | `check-repo`, `check-package`, config `online_lookup` | Adapter | 2026-12-03 |
| Quarantine and restore | `quarantine` | Native | 2026-12-03 |
| Environment check, settings file, hook self-test | `setup` | Native | 2026-11-12 |
| Usage numbers and feedback | `stats` | Native | 2026-12-03 |
| Commit protection (H1) and self-test marker | PreToolUse hook | Native | 2026-12-03 |
| Rule explanations | `explain` | Instruction-only | 2026-12-03 |
| Plain-language explanation of results | every skill | Instruction-only | 2026-12-03 |

Capability levels:

- **Native**: the plugin's own scripts or hook decide, using only Windows PowerShell 5.1. Nothing else has to be installed.
- **Adapter**: relies on something outside the plugin's own scripts that may be missing, here the optional Python runtime or, when you switch it on, the public OSV vulnerability database. If it is missing the result says "not checked" instead of guessing.
- **Instruction-only**: only the written instructions of the skill, followed by Claude. No script makes the decision, so it is only as reliable as the model's reading of them.

"Last verified" is the date of the latest commit that changed the files of that feature (its skill, engine entry point, module folder and rule data), and the automated tests in `tests\` are how it is checked. Shared helper code (`engine\common`) is not counted in the rows; it was last changed 2026-12-03.

## Automatic protection (hook)

A hook looks at a command just before Claude Code runs it. If it is risky it stops it and tells you why and how to get out.

On now:

- **Commit protection (H1)** before `git add`, `git commit` and `git push`: it blocks files such as `.claude/settings.local.json`, `.env` files, certificates and keys (`*.pem`, `*.key`, `id_rsa*`), and changes that contain something shaped like a secret (API key, token, private key). It reports only the pattern name, a count and file names, never the value.
- **Self-test marker**: when `setup` tests the hook it sends a command containing the marker `PCGUARD-SELFTEST` and the hook blocks it on purpose. That block is normal and proves protection works.

Guards for outbound data (H2), deleting (H3) and running downloaded files (H4) come in a later version. They are not active now.

## What it cannot stop

This tool does **not replace Windows Security (Microsoft Defender)**. Use both. These seven things cannot be stopped in principle:

1. **Reading a value that is already in a file and sending it.** The hook sees only the command text just before it runs. A script that reads a key from a file and sends it never shows the key in the command.
2. **The commit author e-mail.** git records an author e-mail in every commit and it travels with a push. Use your host's private no-reply address. `setup` shows your current setting.
3. **Agents running on another computer or in the cloud.** The hook lives only inside Claude Code on this PC.
4. **Endless obfuscation variants.** There are unlimited ways to hide the same thing; the tool catches only the shapes it knows.
5. **Behaviour that only appears when something runs.** This is static inspection. A file that is harmful only when executed can come out as "Safe (no signs of a problem)".
6. **A hook that cannot start at all.** Missing file or time-out is blocked by the escape wiring described below, but if a group policy blocks PowerShell itself the protection may not run. The self-test in `setup` shows "not protected" loudly when it fails.
7. **Editing the settings file with a file-edit tool.** The hook watches shell commands only (Bash, PowerShell). If Claude switches a mode to `off` in `config.json` with an edit tool, nothing blocks it at that moment; it is recorded and reported at the next command.

Also: **intercepting install commands (`npm install` and similar) is planned for the next version.** For now `check-package` and `check-repo` help only if you run them yourself before installing.

"Safe (no signs of a problem)" and "not blocked" are never a guarantee. If in doubt, do not open the file; quarantine it.

## If you get blocked

There is always a way out.

1. **The hook blocked a command and showed a message**: follow it. For commit protection, set `commit_guard` in `config.json` to `"warn"` (warn only) or `"off"`; it applies from the next command. First make sure the value really is not a secret. Make this change yourself rather than asking Claude: turning protection off is your decision.
2. **Every command is blocked with `failed; blocking because onFailure is "block"` or `timed out; blocking because onFailure is "block"`**: the hook program cannot start at all (an antivirus may have quarantined the hook file, or it is damaged). It cannot even show a message, so you only see that sentence. The error text may show `${CLAUDE_PLUGIN_ROOT}` unexpanded; that is just a sign the hook is broken, not a path to fix. Claude may not know the fix, so **type this yourself** in the Claude Code input box. Slash commands do not go through the hook, so it works even now:

   ```
   /plugin disable pcguard-oss
   ```

3. **Turn it back on** after fixing the cause (restore the file from your antivirus quarantine, or reinstall), then run the self-test:

   ```
   /plugin enable pcguard-oss
   /pcguard-oss:setup
   ```

## Settings file

Location: `%USERPROFILE%\.pcguard\config.json` (created by `setup`, not part of the repository).

| Key | Meaning |
|---|---|
| `protected_emails` | Your e-mail addresses to protect |
| `allow_hosts` | Hosts that may receive data (exact name or a `*.` sub-domain) |
| `watch_dirs` | Folders to watch for downloaded files (default: Downloads) |
| `commit_guard` | Commit protection mode: `block` (default), `warn` or `off`. The mode key in use today. |
| `egress_guard`, `delete_guard`, `exec_guard` | Modes for the later guards (H2 to H4); changing them has no effect yet |
| `selfprotect_guard` | Self-protection mode |
| `online_lookup` | `true` turns on the OSV lookup described under "Privacy" (default off) |
| `lang` | Output language, `en` or `ko` (see "Language") |

A mode change applies from the next command. If a protection is `off`, `setup` and the first use in a session tell you once.

## Quarantine folder

`%USERPROFILE%\.pcguard\quarantine\`. `quarantine` moves the file into a dated folder and adds `.quarantined` to its name so a double-click does not run it. It keeps the download-origin mark (Mark of the Web) when it can. A `ledger.jsonl` in the same folder records every move so the file can be put back. It never overwrites a file at the original place.

## Uninstall and clean-up

`/plugin uninstall pcguard-oss@pcguard-oss` removes the plugin but **does not remove what it left on your PC**. Look at each item and remove it yourself if you want it gone; nothing here is removed automatically and no command is given for it on purpose.

- **`%USERPROFILE%\.pcguard\`**: your settings, the usage log (`logs\events.jsonl`), the quarantine folder and backups. **Look inside `quarantine\` first**: it holds the suspicious files you moved there.
- **One line in your global git ignore file**, if you answered yes during `setup`: `**/.claude/settings.local.json`. The file is the one named by `git config --global core.excludesFile`; if that is not set, it is `%XDG_CONFIG_HOME%\git\ignore`, or `%USERPROFILE%\.config\git\ignore` when `XDG_CONFIG_HOME` is not set. Before adding the line, `setup` copied the old file into `%USERPROFILE%\.pcguard\backups\`. Removing that single line is enough; it is harmless to leave.

## Privacy

- By default the engine and the hook **send nothing off your PC**.
- If you set `online_lookup` to `true` in `config.json`, `check-repo` and `check-package` send the **package ecosystem, package name and version only** to the public OSV vulnerability database to look for newer advisories. File contents, paths, the repository address and user data are never sent. It is off unless you switch it on yourself, and the skills never switch it on for you.
- VirusTotal is **not** given your file. A result may contain a search address built from the file hash; whether to open it is your choice, and opening it makes your browser search for that hash.
- The usage log `%USERPROFILE%\.pcguard\logs\events.jsonl` stays on your PC and holds no file names, paths, link addresses or e-mail addresses, only counts, verdicts and rule IDs.

## Language

Output language follows `lang` in `config.json` (`en` or `ko`). If it is not set, this edition shows English. Ask Claude's explanations in your own language and it answers in that language.

## License

Apache License 2.0. See the `LICENSE` file, and `NOTICE` for the data sources the rule lists rely on.
