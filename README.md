# @wonzt/pe-triage

Static PE triage (no execution): RWX sections, section entropy, entry point outside .text, suspicious imports (debugger / injection / dynamic resolution).

`ash
npx @wonzt/pe-triage C:\\Windows\\System32\\cmd.exe
npx @wonzt/pe-triage sample.exe --json
`
