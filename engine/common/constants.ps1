# constants.ps1 - shared enum values for every engine script (Windows PowerShell 5.1).
#
# Single source for the closed value sets of the data model. Other engine files
# compare against these arrays; they never repeat the literals.
# This file must stay pure ASCII. Student-facing text lives only in the messages-<lang>.json files.

$PcgVerdicts   = @('safe', 'caution', 'danger', 'unknown')
$PcgSeverities = @('info', 'caution', 'danger')
$PcgHookModes  = @('block', 'warn', 'off')
$PcgHookNames  = @('H1', 'H2', 'H3', 'H4', 'HX')
$PcgEventKinds = @(
    'check_file',
    'check_link',
    'hook_block',
    'hook_warn',
    'hook_ask',
    'hook_error',
    'selftest',
    'quarantine',
    'restore',
    'delete',
    'feedback',
    'mode_change',
    'check_repo',
    'check_package',
    'redact'
)
