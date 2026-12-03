# common.ps1 - entry point of the shared engine library (Windows PowerShell 5.1).
#
# Usage: dot-source this file, then call the Pcg* functions.
#   . (Join-Path $PSScriptRoot 'common\common.ps1')
#
# It only defines variables and functions; nothing runs and nothing is written
# at load time. Each sibling file has exactly one responsibility:
#   constants.ps1  closed value sets (verdicts, severities, hook names, event kinds)
#   env.ps1        runtime environment, paths, version, clock
#   text.ps1       safe text for terminals, defanging of URLs
#   json.ps1       strict JSON reading, JSON writing, rule/list/message loaders
#   lang.ps1       output language (ko / en) decision, { ko, en } text picker
#   verdict.ps1    verdict ranking, aggregation, finding objects
#   output.ps1     raw UTF-8 stdout/stderr writers
#   events.ps1     privacy-guarded events.jsonl writer
#
# This file must stay pure ASCII.

. (Join-Path $PSScriptRoot 'constants.ps1')
. (Join-Path $PSScriptRoot 'env.ps1')
. (Join-Path $PSScriptRoot 'text.ps1')
. (Join-Path $PSScriptRoot 'json.ps1')
. (Join-Path $PSScriptRoot 'lang.ps1')
. (Join-Path $PSScriptRoot 'verdict.ps1')
. (Join-Path $PSScriptRoot 'output.ps1')
. (Join-Path $PSScriptRoot 'events.ps1')
