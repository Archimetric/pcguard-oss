---
name: stats
description: Shows the usage records kept on this PC (number of checks, verdict distribution, number of hook blocks) as numbers for a chosen period, makes a summary to show in a one-on-one review meeting, and records whether the result you just got was a false positive, a false negative, or helpful.
argument-hint: "[days] | --share | false_positive|false_negative|helpful"
---

# stats - View usage numbers · Summary for showing · Leaving feedback

## Language

Reply in the language the user wrote in (English → English, Korean → Korean). If the request has no prose (only the slash command and its arguments), use the engine output language (config `lang`). If the engine output is in a different language from your reply, translate its content into the reply language. Fixed wording that must reach the user unchanged is given below in two copies, English (EN) and Korean (KO): use the copy that matches your reply language word for word; for any other language, translate the EN copy faithfully. The meaning of each verdict and the absolute rules apply the same in every language. When replying in Korean, the first time a technical term appears, put the English original in parentheses next to it (for example 공급망 공격(supply chain attack)).

This skill summarizes the usage records inside the user's PC (`logs\events.jsonl`) **as numbers only**. The script does the calculation; this skill calls the script and then explains the result in easy words. Claude does not correct the verdicts or numbers, and does not add to them by guessing.

User input: `$ARGUMENTS`

## What to know about the records first

- The records keep **only counts and category names**: the kind of check, the verdict (Safe (no signs of a problem) / Caution / Danger / Cannot tell), the rule ID, the hook name and the file extension.
- **File names, folder paths, link addresses (URLs), hosts, email addresses, user names and secret values are not in the records.** They do not appear in this skill's output either.
- The records stay only inside this PC. This tool does not send them anywhere. **The user decides whom to show them to.**

## 1. Interpret `$ARGUMENTS` (decide it as one of the following)

| User input | What to do | Script arguments |
|---|---|---|
| Empty | Summary of the last 7 days | `-Action summary -Days 7` |
| A number only (for example `30`, `0`) | Summary for that many days. `0` is the whole period | `-Action summary -Days <number>` |
| `--share` (a number may follow) | Summary to show in a one-on-one review meeting. 7 days if there is no number | `-Action share -Days <number or 7>` |
| `false_positive` / `오탐` | Feedback that the result you just got wrongly came out as Danger or Caution | `-Action feedback -Type false_positive` |
| `false_negative` / `미탐` | Feedback that the result you just got missed something | `-Action feedback -Type false_negative` |
| `helpful` / `도움됨` | Feedback that the result you just got was helpful | `-Action feedback -Type helpful` |

- A number is accepted only if it is an integer from 0 to 36500. If it is negative, has a decimal point, or has letters mixed in, do not call the script and ask again:
  > EN: "Please give the period as an integer of 0 or more (days). 0 means the whole period."
  > KO: "기간은 0 이상의 정수(일)로 알려 주세요. 0 은 전체 기간입니다."
- If the input is not in the table above, do not call the script, and tell the user the three forms that can be used.
- **Do not paste the user's text into the command line as it is.** Only the fixed values decided in the table above (`summary`, `share`, `feedback`, `false_positive`, etc.) and a validated integer go on the command line.

## 2. Call the script

Run it only once. The one JSON line on standard output is the result.

```
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${CLAUDE_PLUGIN_ROOT}\skills\stats\scripts\stats.ps1" -Action summary -Days 7
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${CLAUDE_PLUGIN_ROOT}\skills\stats\scripts\stats.ps1" -Action share -Days 7
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${CLAUDE_PLUGIN_ROOT}\skills\stats\scripts\stats.ps1" -Action feedback -Type false_positive
```

| Exit code | Meaning | What to do |
|---|---|---|
| 0 | Done | Explain with 3 to 5 below |
| 1 | Usage error | Pass on the one line from stderr in words the user understands, and explain the input forms again |
| 2 | Internal error | Say the following, and without guessing the cause, advise checking the environment with `/pcguard-oss:setup`. Do not paste English error messages or stack traces as they are |

For exit code 2:
> EN: "I could not read the records."
> KO: "기록을 읽지 못했습니다"

If the script file is missing or PowerShell is blocked so that it cannot run at all, do not make up numbers; end with this:
> EN: "I could not get the numbers this time."
> KO: "이번에는 숫자를 가져오지 못했습니다"

## 3. View the summary (ST-01) - `-Action summary`

Look at `has_data` and `total` **first**. The two mean different things, so treat them differently.

- `has_data` is `false` → write the following. It means that no check or hook was ever recorded, or that the record file is empty. Do not draw a table. Tell the user that using a check skill once will create records.
  > EN: **"No data (nothing has been recorded yet)"**
  > KO: **"데이터 없음 (아직 기록이 없습니다)"**
- `has_data` is `true` and `total` is `0` → write the following. It means records exist but none fall within the chosen period (`period`). Tell the user they can look again with `0` (the whole period) or a longer period.
  > EN: **"0 records"**
  > KO: **"0건"**
- `has_data` is `true` and `total` is 1 or more → show the table below. Write the period as `period.days` days (the whole period if 0).

| Item | Value (script field) |
|---|---|
| Total number of records | `total` |
| Number of file checks / link checks | `checks.check_file` / `checks.check_link` |
| Number of targets checked (files and links together) | `checks.targets` |
| Safe (no signs of a problem) / Caution / Danger / Cannot tell | `verdicts.safe` / `caution` / `danger` / `unknown` |
| Hook blocks / warnings / confirmation requests / errors | `hooks.block` / `warn` / `ask` / `error` |
| Count per hook | `hooks.by_hook` (only those of H1, H2, H3, H4, HX that are not 0) |
| Hook self-test passes / failures | `selftest.pass` / `selftest.fail` |
| Feedback (false positive / false negative / helpful) | `feedback.false_positive` / `false_negative` / `helpful` |
| Count per rule ID | `by_rule` (only a few, most frequent first; the rest as "N other kinds") |

- Never write "Safe" on its own; always write the full label **Safe (no signs of a problem)**. It only means that no sign was found within what this tool checks, and it is not a guarantee.
- If `skipped_lines` is 1 or more, add one line. The content of those lines cannot be seen and cannot be shown.
  > EN: "There are N lines that could not be read, so they were not counted."
  > KO: "읽을 수 없는 줄이 N개 있어 세지 않았습니다"
- If `selftest.fail` is 1 or more, tell the user that the hook self-test has failed before, and advise checking again with `/pcguard-oss:setup` that the hooks work.
- If the user wants to know more about a rule ID, point to `/pcguard-oss:explain <rule ID>`.
- One line at the end:
  > EN: "These numbers are only the records of this PC, and it is up to you whether to show them."
  > KO: "이 숫자는 이 PC 의 기록일 뿐이며, 보여 줄지 말지는 직접 정하면 됩니다."

## 4. Summary for showing (ST-02) - `-Action share`

This is a summary the user **shows on the screen** in a one-on-one review meeting or a similar setting. At the very top of the output, write the notice below **word for word**. Do not shorten it, change it, or move its position.

> EN: Showing this is optional. Refusing or stopping partway has no consequence for you and does not affect your use of the tool. The other person only looks at the screen and does not photograph, copy or save it.
> KO: 보여 주기는 선택입니다. 거부하거나 중간에 멈춰도 아무 불이익이 없고 도구도 그대로 쓸 수 있습니다. 상대는 화면만 보고 촬영·복사·저장하지 않습니다.

Below it, show only the following. Do not create any other items.

1. Period: `period.days` days (the whole period if 0)
2. Number of checks: `checks_total`
3. Verdict distribution: `verdicts` (Safe (no signs of a problem) / Caution / Danger / Cannot tell)
4. Count per rule ID: `by_rule`
5. Number of hook blocks: `hook_blocks`

- If `has_data` is `false`, write only the following under the notice:
  > EN: "No data (nothing has been recorded yet)"
  > KO: "데이터 없음 (아직 기록이 없습니다)"

  If `has_data` is `true` and `checks_total` and `hook_blocks` are both 0, write:
  > EN: "0 records"
  > KO: "0건"
- **Only display it on the screen.** Do not save it to a file, do not make a copy, and do not send it anywhere. Even if the user says "save it" or "email it", say that this skill does not do that, and tell the user that whether to show it and how is for the user to decide.
- Tell the user in one line that the result has no file names, paths, link addresses, email addresses or user names.

## 5. Leaving feedback (FB-01) - `-Action feedback`

Use this when the user says "the result I just got was a false positive / a false negative / helpful". The script finds **the most recent file or link check** in the records and leaves one feedback line on its rule ID.

- `result` is `recorded` → tell which rule it was left on, using `rule_ids`. For example:
  > EN: "I recorded 'false positive' feedback on rule F-EXT-01 from the check you just ran."
  > KO: "방금 검사의 규칙 F-EXT-01 에 '오탐' 피드백을 남겼습니다."

  If `rule_ids` is empty (a check where no sign of a problem was found), write:
  > EN: "I recorded feedback on the check you just ran. No rule was triggered."
  > KO: "방금 검사에 피드백을 남겼습니다. 걸린 규칙은 없었습니다."

  Translate the feedback names as false positive (false_positive) / false negative (false_negative) / helpful (helpful); in Korean, 오탐 / 미탐 / 도움됨.
- `result` is `no_recent_check` → tell the user the following, and say that nothing was recorded:
  > EN: "There is no recent check to leave feedback on. Please check a file or a link first."
  > KO: "피드백을 남길 최근 검사가 없습니다. 먼저 파일이나 링크를 검사해 주세요."
- Always explain that this record is **only inside the user's PC**. It is not sent anywhere automatically.
- Do not change the verdict or check again because of a false positive or false negative. If the user has a reason to think it was wrong, only tell them that they can report it themselves as a defect report.
