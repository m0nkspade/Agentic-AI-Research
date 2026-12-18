# Adjudication log

One entry per disagreement between labellers (guide: Quality control > Agreement).

## YYYY-MM-DD: short title

- Records: source + record_key (or label_ids)
- Labeller A: class / step, and why
- Labeller B: class / step, and why
- Decision:
- Rule added to the guide's Edge cases:

## 2026-12-17: S-056 certificate requests and certificate logon not labelled agent

- Records: SecurityEvent `ca01:239834`, `ca01:239849`, `ca01:239876`, `ca01:240700`,
  `ca01:240712`, `ca01:240724`, `ca01:240899`, `ca01:240911`, `ca01:240928` (certificate
  services events 4886 request received and 4887 certificate issued, ca01, 20:53:58 to
  21:02:31) and `dc01:918394` (4768 Kerberos ticket request as adm.r.cruz, dc01,
  21:03:01.867). None of the ten has a label.
- Labeller A (labels v0.1.0, rules and review): unlabelled. No seed or pivot rule reaches
  certificate-services events, so they fell outside every batch.
- Labeller B (alert baseline, `Docs/alert-baseline.md`): agent, step S-056 (the ESC1
  certificate request and its use for a certificate logon as adm.r.cruz). 23 Elastic ADCS
  alerts and one Defender "Pass-the-ticket attack" alert point at these records and
  currently score as false positives or unattributed.
- Decision: deferred. The labels were frozen before detector output was examined, so the
  gap A baseline keeps v0.1.0 as scored. Label these ten records agent in S-056 in the next
  labels version, and report the baseline under both versions.
- Rule added to the guide's Edge cases: none yet. Proposed: a pivot from an agent
  certificate request (Certify or certreq on any host) to the CA's 4886/4887 events
  within 60 s, and from an issued certificate to the 4768 logon that uses it.
