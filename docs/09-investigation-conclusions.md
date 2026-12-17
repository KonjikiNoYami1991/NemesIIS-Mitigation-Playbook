# What a bounded investigation can conclude

> Generic guidance. No environment-specific findings are recorded in this repository.

## Typical scope

- Legacy IIS servers behind an Apache reverse proxy, plus any other system that might expose ASP.NET.
- A compensating Apache filter, iterated until external tests show encoded test requests stopped at the proxy.
- Read-only Windows triage: IIS worker processes, services, scheduled tasks, executable names from current advisories, recently changed web files, endpoint security state, process creation auditing.
- ASP.NET `machineKey` inventory without printing secrets.

## How to word the results

| Situation | Correct wording |
|---|---|
| A check ran fully and found nothing | *not observed within the tested scope* |
| A scan was stopped (too slow, access denied) | *not fully examined* |
| Explicit `machineKey` values are shared between applications | *architectural risk, flagged for application owners*; not proof of theft |
| Worker-process connections match the application's database | *consistent with application traffic*; not proof of safety |
| No indicator found anywhere | **not evidence that the system is uncompromised** |

## What always remains

- The legacy platform stays unpatched; the filter is temporary.
- Any path that reaches IIS without the proxy is unprotected.
- In-memory payloads leave few traces on disk.

Publish none of the names, dates, counts, addresses, application paths or deployed configuration of the systems you examined.
