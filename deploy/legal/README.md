# Standalone hosted legal copy

`privacy.html` is the versioned bilingual policy for the hosted standalone instance `ssmcp.lmm.best`. Its existing Nginx route `/legal/privacy` serves the static policy and its existing `/legal/style.css`; it is intentionally not a competing Meter route. On an independently reviewed release, deploy this file atomically to the current static legal directory, verify its exact bytes over HTTPS, and retain the prior file for rollback. Do not change the existing terms/refund files, consent flow, prices or quota settings with a privacy copy update.

The policy describes ordinary publisher relay behavior separately from user-requested storage. Meter usage accounting is byte-oriented, not a transcript of tool calls. Operators of other deployments must publish the policy reflecting their own log, storage, billing and authorization settings. The native core is MIT; Meter has its separate MITNC-1.0 repository license.
