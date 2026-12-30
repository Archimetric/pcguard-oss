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
/plugin marketplace add Archimetric/pcguard-oss#v1.4.0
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
| `/pcguard-oss:quarantine` | **Moves** a suspicious file into a quarantine folder (adds `.quarantined`, keeps a ledger) and can restore it. The one exception: a file that is judged **dangerous** right then is offered for deletion instead, and it is deleted only after you say yes. |
| `/pcguard-oss:redact` | Leaves your document as it is and makes a **redacted copy** in which personal data is replaced by markers such as `[RRN]`. Read "Redacting personal data" below first. |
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
| Redacted copy of a document | `redact` | Native | 2026-12-30 |
| Environment check, settings file, hook self-test | `setup` | Native | 2026-12-04 |
| Usage numbers and feedback | `stats` | Native | 2026-12-03 |
| Commit protection (H1) and self-test marker | PreToolUse hook | Native | 2026-12-04 |
| Outbound-send protection (H2) | PreToolUse hook | Native | 2026-12-07 |
| Delete protection (H3) | PreToolUse hook | Native | 2026-12-04 |
| Run protection and install-command interception (H4) | PreToolUse hook | Native | 2026-12-04 |
| Self-protection (HX-03) | PreToolUse hook | Native | 2026-12-04 |
| Rule explanations | `explain` | Instruction-only | 2026-12-03 |
| Plain-language explanation of results | every skill | Instruction-only | 2026-12-03 |

Capability levels:

- **Native**: the plugin's own scripts or hook decide, using only Windows PowerShell 5.1. Nothing else has to be installed.
- **Adapter**: relies on something outside the plugin's own scripts that may be missing, here the optional Python runtime or, when you switch it on, the public OSV vulnerability database. If it is missing the result says "not checked" instead of guessing.
- **Instruction-only**: only the written instructions of the skill, followed by Claude. No script makes the decision, so it is only as reliable as the model's reading of them.

"Last verified" is the date of the latest commit that changed the files of that feature (its skill, engine entry point, module folder and rule data), and the automated tests in `tests\` are how it is checked. Shared helper code (`engine\common`) is not counted in the rows; it was last changed 2026-12-03.

## Redacting personal data (`redact`)

> **For documents with many names in running text, such as meeting minutes or counselling records, give a name list file.** Without one, names in the text mostly remain. In Notepad, write one name per line, save as UTF-8, and give Claude the file path instead of typing names in the chat.

Before you let Claude read a document, or send it to someone, this makes a copy (`<name>.redacted.<extension>`) next to it with personal data replaced by markers. The original is not changed. You see counts, where the copy is and **places to check** (possibly personal data that was not hidden, or not certain), never the values. Open those places yourself. "Verified" only means that the values chosen to be hidden are not left in the copy, not that it holds no personal data.

Supported formats: `.txt`, `.md`, `.csv`, `.tsv`, `.xlsx`, `.docx`. `.xls`, `.doc`, macro documents, `.hwp`, `.hwpx`, `.pdf` and password-protected files are refused. Limits are 50 MB, about 10 million characters and 120 seconds; split a larger file.

- **Numbers and e-mail addresses**: resident and foreigner registration numbers (Korea), card numbers, business registration numbers (Korea), phone numbers, e-mail addresses and account numbers are found by their shape and the words around them. Unclear ones are hidden too, to be on the safe side, so some ordinary numbers may be replaced. The number formats are mainly Korean ones.
- **Names and addresses are hidden only when there is a clue**: your name list, the value of a label the tool knows (`Name`, `Address` and the like), and an author name that looks like a name. For role labels (person in charge, guardian and the like) only a value shaped like a name is hidden.
- **What changes besides the markers**: author and company properties are cleared, and links that hold personal data or a file path, and formulas whose result is personal data, are changed. Power Query, mail merge and external link connections are removed or turned into text, and custom properties are deleted.
- **What it cannot see**: text inside pictures, embedded files and chart pictures stay in the copy as they are. A signature stays too, but is no longer valid there. A foreign name under a role label (person in charge, guardian and the like) is not hidden, only listed as a place to check. Without a list, names in running text remain and may not even appear among the places to check. A table with tens of thousands of rows may hit the 120-second limit. The copy is named after the original, so rename it yourself if the file name holds a name.
- The plugin sends nothing out and needs nothing extra installed. If you then ask Claude to read the copy, its content goes into the conversation.

**This tool does not guarantee that it finds all personal data. Check the copy yourself before you send it.**

## Automatic protection (hook)

A hook looks at a command just before Claude Code runs it. If it is risky it stops it and tells you why and how to get out.

On now. The hook watches shell commands (Bash and PowerShell), web search (WebSearch), opening a web page (WebFetch) and external tools (MCP, tools whose names start with `mcp__`). It does not watch the file-edit tools (Write, Edit). Web search, web pages and external tools are checked only by outbound-send protection (H2).

- **Commit protection (H1)** before `git add`, `git commit` and `git push`: it blocks files such as `.claude/settings.local.json`, `.env` files, certificates and keys (`*.pem`, `*.key`, `id_rsa*`), and changes that contain something shaped like a secret (API key, token, private key). It reports only the pattern name, a count and file names, never the value.
- **Outbound-send protection (H2, `egress_guard`)**: stops your protected e-mail addresses (`protected_emails`) or anything shaped like a secret (API key, token, ...) from leaving this PC. Secret shapes are checked even when `protected_emails` is empty. Disguised forms are decoded first: percent encoding (`%40`), a Unicode escape (a backslash followed by `u0040`), `&#64;`, the full-width `＠`, text split up with quotes, upper case, base64, and mail aliases (`+tag`, added dots). A web search containing a protected value is blocked. For opening a web page only the **address (URL)** is judged: a protected value in the address of a site not in `allow_hosts` is blocked, while the same value in the request text you give Claude is fine. A shell command containing a protected value is blocked by default. Commands that work only on this PC pass (local `git commit`, `git log` and `git config`, `grep`, `rg`, `findstr`, `Select-String`, and readers such as `cat`, `type` and `Get-Content`); a sending command passes only when **every** destination is in `allow_hosts`. With a protected value present, it also blocks proxy or connection-redirect options, addresses with user information in front of the site name (`name@`), and commands whose destination is not visible in the command (`gh`, `git push`, `npm publish`, `ssh`, `scp`, `nc`, `nslookup`, `Send-MailMessage`, ...). Running a script file with a protected value as an argument is blocked, because nobody can tell where the script sends it before it runs. A browser or computer-control external tool (MCP) receiving a protected value is blocked; any other external tool **asks**. Uploading a file from a watch folder (default: Downloads) with `curl -F`, `--data-binary` or `-T` pointing at a file, `Invoke-WebRequest -InFile` or `gh gist create` is blocked even with no protected value, and an upload whose file location the hook cannot resolve (a variable or command output) **asks**. The usage log never records e-mail addresses, destinations (site names or addresses) or secrets.
- **Delete protection (H3, `delete_guard`)**: before a delete command (`rm`, `del`, `rmdir`, `Remove-Item`, `git clean` and similar). Regenerable things pass: anything under the temp folder, and cache or build folders (`node_modules`, `__pycache__`, `.pytest_cache`, `.venv`, `dist`, `build`, `.next` and similar) that sit directly inside a project folder. Anything else inside a git repository or project folder (one with `.git`, `package.json`, `pyproject.toml` and similar), wherever it is, **asks** you first and suggests `quarantine`, which moves a file so it can be put back. Outside projects (Documents, Desktop, Downloads, ...) it is blocked and you are pointed to `quarantine`. Files in the quarantine folder, and a few named files **inside a watch folder** that the file engine judges **dangerous** right then, may be deleted: there is no reason to keep malware. A dangerous-looking file outside the watch folders gets the normal rules above (block or ask); delete it with `quarantine`, which asks you first. If the tool cannot work out which path a command would delete, it blocks. Commands with the same effect as a delete count as deletes and get the same rules: moving a file into the temp folder, `/dev/null` or `NUL`, emptying it (`: > file`, `Clear-Content`, `Set-Content` with an empty value, ...), `shred`, and `robocopy … /MIR` (which removes whatever is not in the source).
- **Run protection (H4, `exec_guard`)**: running or opening a file that sits directly in a watch folder (default: Downloads), or a file in the quarantine folder, is blocked; this includes `source`, `java -jar`, `regsvr32` and `schtasks /tr`. Piping a download straight into a shell (`curl … | sh`, or `irm` output handed to `iex`) **asks** you, because the content runs without anyone looking at it: save it to a file first and check it with `check-file`. Running `python` or `node` inside a project folder under a watch folder **asks** you, and so does a run command whose target is a variable the hook cannot resolve. `Unblock-File`, or removing the `Zone.Identifier` stream, is blocked, and the message explains the download-origin mark (Mark of the Web): the label Windows puts on files that came from the internet, which is what lets Windows warn you before you open them.
- **Install-command interception (also `exec_guard`)**: before `npm install` / `npm i` / `npm add`, `pnpm add`, `yarn add`, `npx`, `pip` / `pip3 install`, `python -m pip install`, `py -m pip install` and `composer require`. Each package name is judged with the same built-in lists as `check-package`: a known malicious name is **blocked**, a look-alike or typo name, or a name the lists cannot judge, **asks**, and a normal name passes. `npm init <name>` and `npm create <name>` are judged by the `create-<name>` package they actually download, and `pip download` and `pip wheel` like `pip install`. The hook never looks anything up online. An install with no name (`npm install`, `npm ci`, `pip install -r`, `pip install .`, `composer install`, ...) asks and suggests running `check-repo` on the folder first. An install from a local file, a URL or a git address asks too, because the source is outside the registry. The usage log gets only the verdict and a count, never package names, versions or paths. Not watched yet: `npm update`, `uv pip`, `pipx`, `poetry add`, `bun add` and `conda install`; check those packages with `check-package` yourself.
- **Self-protection (HX, `selfprotect_guard`)**: if Claude tries, through a shell command, to write or delete `%USERPROFILE%\.pcguard\config.json` or `state.json`, or to run `claude plugin disable` or `claude plugin uninstall`, it **asks** you first. With the default `block`, this guard asks rather than stopping. It never blocks you from changing the file yourself, so the way out stays open. It also asks before shell commands that would switch protection off another way: writing, moving or deleting the plugin's own files, writing Claude Code settings (`.claude\settings.json`, `settings.local.json`), changing `PCGUARD_HOME` permanently (`setx`, user environment variables, shell start-up files such as `.bashrc`), `claude plugin marketplace remove`, `Set-ExecutionPolicy`, and changing permissions on the plugin folder or the `.pcguard` folder (`icacls`, `attrib`, `takeown`). Reading the settings files, or setting a variable for one command only (`PCGUARD_HOME=x command`), does not ask.
- **Self-test marker**: when `setup` tests the hook it sends a command containing the marker `PCGUARD-SELFTEST` and the hook blocks it on purpose. That block is normal and proves protection works.

When a command wraps another one (`cmd //c "…"`, `eval "…"`, `busybox`, `corepack`, `Start-Process … -ArgumentList`, ...), the inner command is checked by the same rules.

"Asks" means Claude Code shows a permission prompt and the command runs only if you approve it. Read what the command is about to do before you approve.

## What it cannot stop

This tool does **not replace Windows Security (Microsoft Defender)**. Use both. These seven things cannot be stopped in principle:

1. **Reading a value that is already in a file and sending it.** The hook sees only the command text just before it runs. A script that reads a key from a file and sends it never shows the key in the command. The hook also never opens a file that is being uploaded: uploads from a watch folder are blocked, but a file from any other folder can leave even if it contains your e-mail address or a key.
2. **The commit author e-mail.** git records an author e-mail in every commit and it travels with a push. Use your host's private no-reply address. `setup` shows your current setting.
3. **Agents running on another computer or in the cloud.** The hook lives only inside Claude Code on this PC.
4. **Endless obfuscation variants.** There are unlimited ways to hide the same thing; the tool catches only the shapes it knows.
5. **Behaviour that only appears when something runs.** This is static inspection. A file that is harmful only when executed can come out as "Safe (no signs of a problem)".
6. **A hook that cannot start at all.** Missing file or time-out is blocked by the escape wiring described below, but if a group policy blocks PowerShell itself the protection may not run. The self-test in `setup` shows "not protected" loudly when it fails.
7. **Editing the settings file with a file-edit tool.** The hook does not watch the file-edit tools (Write, Edit); it sees shell commands, web search, web pages and external tools only. Self-protection asks before a shell command writes or deletes `config.json` or `state.json`, but if Claude switches a mode to `off` in `config.json` with an edit tool (Write or Edit), nothing blocks it at that moment; it is recorded and reported at the next command. For the same reason, if Claude uses an edit tool to write a file that holds a protected value together with sending code, nothing notices at that moment, and running that file later is case 1 above.

Also: **install-command interception sees only the command text.** It judges each package name against the built-in lists (the same ones `check-package` uses) and never does an online lookup, so a malicious package that is not on the lists can pass, and so can a harmful install script behind a normal-looking name. The same is true of delete and run protection: a script you let run can do things its command line does not show. Running `check-repo` yourself before installing, or `check-package` with `online_lookup` switched on, goes further.

"Safe (no signs of a problem)" and "not blocked" are never a guarantee. If in doubt, do not open the file; quarantine it.

## If you get blocked

There is always a way out.

1. **The hook blocked a command and showed a message**: follow it. Set the matching mode in `config.json` to `"warn"` (warn only) or `"off"`: `commit_guard` for commit protection, `egress_guard` for outbound-send protection, `delete_guard` for delete protection, `exec_guard` for run protection and install-command interception. It applies from the next command. First make sure the thing really is safe: that the value is not a secret, that the file is really one you want deleted, that the package or file really is what you meant to run. Make this change yourself rather than asking Claude: turning protection off is your decision. When the hook only **asks**, you do not need to change anything: approve or refuse the prompt. A command you type yourself in your own terminal does not go through the hook.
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
| `protected_emails` | Your e-mail addresses to protect, used by outbound-send protection (H2). Secret shapes are checked even when it is empty. |
| `allow_hosts` | Sites that may receive data even when it contains a protected value (H2). An entry matches the exact name, or, when it starts with `*.` (such as `*.example.com`), sub-domains only; `example.com` itself is not included, so list it separately. |
| `watch_dirs` | Folders to watch for downloaded files (default: Downloads); delete and run protection use them |
| `commit_guard` | Commit protection (H1) mode: `block` (default), `warn` or `off` |
| `delete_guard` | Delete protection (H3) mode, same values (default `block`) |
| `exec_guard` | Run protection and install-command interception (H4) mode, same values (default `block`) |
| `selfprotect_guard` | Self-protection (HX) mode, same values. With `block` it asks you first instead of stopping the command. |
| `egress_guard` | Outbound-send protection (H2) mode, same values (default `block`) |
| `online_lookup` | `true` turns on the OSV lookup described under "Privacy" (default off) |
| `lang` | Output language, `en` or `ko` (see "Language") |

A mode change applies from the next command. If a protection is `off`, `setup` and the first use in a session tell you once.

## Quarantine folder

`%USERPROFILE%\.pcguard\quarantine\`. `quarantine` moves the file into a dated folder and adds `.quarantined` to its name so a double-click does not run it. It keeps the download-origin mark (Mark of the Web) when it can. A `ledger.jsonl` in the same folder records every move so the file can be put back. It never overwrites a file at the original place. If a quarantined file is later judged dangerous, `quarantine delete` can remove it permanently after you agree; its ledger line stays, marked as deleted.

## Uninstall and clean-up

`/plugin uninstall pcguard-oss@pcguard-oss` removes the plugin but **does not remove what it left on your PC**. Look at each item and remove it yourself if you want it gone; nothing here is removed automatically and no command is given for it on purpose.

- **`%USERPROFILE%\.pcguard\`**: your settings, the usage log (`logs\events.jsonl`), the quarantine folder and backups. **Look inside `quarantine\` first**: it holds the suspicious files you moved there.
- **One line in your global git ignore file**, if you answered yes during `setup`: `**/.claude/settings.local.json`. The file is the one named by `git config --global core.excludesFile`; if that is not set, it is `%XDG_CONFIG_HOME%\git\ignore`, or `%USERPROFILE%\.config\git\ignore` when `XDG_CONFIG_HOME` is not set. Before adding the line, `setup` copied the old file into `%USERPROFILE%\.pcguard\backups\`. Removing that single line is enough; it is harmless to leave.

## Privacy

- By default the engine and the hook **send nothing off your PC**.
- If you set `online_lookup` to `true` in `config.json`, `check-repo` and `check-package` send the **package ecosystem, package name and version only** to the public OSV vulnerability database to look for newer advisories. File contents, paths, the repository address and user data are never sent. It is off unless you switch it on yourself, and the skills never switch it on for you.
- VirusTotal is **not** given your file. A result may contain a search address built from the file hash; whether to open it is your choice, and opening it makes your browser search for that hash.
- The usage log `%USERPROFILE%\.pcguard\logs\events.jsonl` stays on your PC and holds no file names, paths, link addresses, e-mail addresses, destinations or secrets, only counts, verdicts and rule IDs.

## Language

Output language follows `lang` in `config.json` (`en` or `ko`). If it is not set, this edition shows English. Ask Claude's explanations in your own language and it answers in that language.

## License

Apache License 2.0. See the `LICENSE` file, and `NOTICE` for the data sources the rule lists rely on.
