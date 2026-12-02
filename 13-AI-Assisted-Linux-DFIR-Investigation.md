# 13 — AI-Assisted Linux DFIR Investigation

> **Training case:** TryHackMe — AI Forensics, "The Digital Trail". This is an authorized simulated investigation, not a production breach or a report on a real company. Identifiers, exact challenge answers, and executable malicious payloads are omitted or generalized for publication. The report was prepared from terminal observations with AI-assisted tutoring and documentation.

## Executive summary

A fictional software company, RobbCo, reported suspicious authentication activity outside normal working hours and a possible compromise of proprietary source code. The investigation used preconfigured scikit-learn-based detection scripts to prioritize authentication events and file artifacts, followed by manual Linux forensic inspection.

The strongest findings were a suspicious sequence of SSH authentication events, a phishing-related invoice artifact containing reconnaissance and data-transfer instructions, remote-shell scripts, evidence consistent with unauthorized SSH key modification, and an encoded archive containing source code for the MF Boot Agent product.

The archive established that one source-code file was staged for possible exfiltration. It did **not** establish successful transmission, theft of every product, or the identity of the human attacker. This distinction is essential in forensic reporting.

## 1. Scope and environment

| Item | Details |
|---|---|
| Platform | TryHackMe AI Forensics |
| Lab | The Digital Trail |
| Environment | Authorized Linux training VM |
| Tools | Bash, Python 3, scikit-learn, GNU/Linux file utilities, Base64, tar |
| Detection approach | Supervised ML-assisted log and file classification |
| Validation approach | Manual inspection and correlation of authentication logs, shell history, email, scripts and archive contents |
| Objectives | Reconstruct the suspected intrusion, identify relevant artifacts, distinguish verified evidence from hypotheses, and evaluate the limitations of AI-assisted DFIR |

The lab provided the ML scripts; I did not train or develop the underlying models. No model benchmark or independent validation dataset was available.

## 2. Investigation workflow

```mermaid
flowchart TD
    A[Authorized Linux lab] --> B[ML-assisted authentication triage]
    B --> C[ML-assisted file triage]
    C --> D[Manual artifact inspection]
    D --> E[Email and shell history correlation]
    E --> F[Remote-access artifact inspection]
    F --> G[Archive decoding and listing]
    G --> H[Evidence-based findings and limitations]
```

### 2.1 Activate the analysis environment

```bash
source /opt/dfir-env/bin/activate
```

The `(dfir-env)` shell prompt confirmed that the Python virtual environment was active. A virtual environment isolates Python dependencies; it is **not** a forensic sandbox, a write blocker or a guarantee of evidence integrity.

### 2.2 Identify suspicious authentication events

```bash
python3 /opt/dfir-lab/classify_logs.py /var/log/auth.log
```

The provided classifier marked three SSH events as suspicious. The following table preserves the observed order and relative time intervals while generalizing account names, the source address and exact answer values.

| Relative time | Authentication event | Account | Source |
|---|---|---|---|
| T+00:00 | Failed password for invalid user | Administrative-looking account | Host A |
| T+01:01 | Accepted password | Employee account | Host A |
| T+14:59 | Accepted public key | Executive account | Host A |

All three events had the same recorded source IP. The events occurred on January 15 during early morning hours; the log excerpt did not establish the year or timezone.

**Observed:** One failed password attempt, followed by two successful authentications using different accounts and authentication methods.

**Inference:** The sequence is consistent with unauthorized access and a later transition to a higher-value account. The failed login alone is not proof of brute force, and shared source IP alone is not proof of a single human actor.

### 2.3 Identify suspicious files

```bash
python3 /opt/dfir-lab/file_anomalies.py
```

The supplied model scanned four directories:

- `/opt/robbco`
- `/tmp`
- `/dev/shm`
- `/usr/local/bin`

It flagged **nine files**. The output included file path, size (bytes) and entropy. Entropy estimates the uncertainty or distribution of byte values; an elevated value may be associated with compressed or encoded content but does not establish maliciousness.

| Artifact description | Size (bytes) | Entropy (rounded) | Manual assessment |
|---|---:|---:|---|
| Boot monitoring log | 59 | 4.54 | Suspicious in combination with disguised shell |
| MF Boot Agent source file | 97 | 5.12 | Legitimate source code according to lab context; false-positive candidate as malware |
| RETROS BIOS source file | 54 | 4.36 | Legitimate source code according to lab context; false-positive candidate as malware |
| Dock replacement log | 235 | 4.80 | Not manually investigated |
| Hidden downloader | 87 | 4.49 | Contains remote download and execution instructions |
| Hidden shell script | 52 | 4.41 | Contains reverse-shell instructions |
| Reconnaissance dump | 709 | 4.65 | Contains shell history and system account inventory |
| Encoded archive in shared memory | 369 | 5.77 | Source-code staging confirmed by archive listing |
| Disguised monitoring utility | 52 | 4.41 | Contains reverse-shell instructions |

These findings demonstrate the value of ML as a triage mechanism, not a definitive verdict. The lab did not establish a ground-truth label for every scanned file, so accuracy, precision and recall cannot be calculated from these results alone.

## 3. Manual investigation

### Phase I — Initial access and phishing

The reconnaissance dump in the temporary directory contained:

- Shell history referencing an invoice opened using LibreOffice.
- A list of system accounts, including the employee and executive accounts.
- A reference to an SSH configuration file.
- A privileged command referencing the executive's SSH authorization file.
- No SSH keys or active sessions recorded in the corresponding sections.

I inspected the employee's invoice directory using file listing and type identification. The invoice had an ODS extension, but the `file` utility reported ASCII text. This is a simulated artifact, not proof that a real ODS document contained a functioning macro.

Reading the text with `cat` showed instructions to collect shell history, active user information, SSH configuration, SSH key filenames and usernames, then attempt an HTTP POST of the collected output. The destination address matched Host A in the authentication logs. The script listed key filenames rather than reading private key contents.

I then searched the employee's home directory for email files and inspected the matching message without opening its attachment.

```bash
# Generic examples of the inspection methods used in the lab
ls -la /path/to/invoice-directory/
file /path/to/suspicious-invoice.ods
cat /path/to/suspicious-invoice.ods
find /path/to/user-home -type f -iname '*.eml' 2>/dev/null
cat /path/to/message.eml
```

The email referenced an overdue invoice, pressured the recipient to review it immediately, and named the suspicious attachment. Its displayed sender and recipient were consistent with the lab scenario.

**Assessment:** Phishing with a deceptive attachment is the strongest initial-access hypothesis. The email and invoice artifact support that interpretation, but the exact credential acquisition method and successful delivery of the collected data were not independently demonstrated. A displayed From address is not proof of the sender's real identity.

### Phase II — Tooling and infrastructure

The two hidden files under the temporary directory were inspected as text, not executed.

| Artifact | Verified content | Interpretation |
|---|---|---|
| Hidden downloader | Instructions to retrieve a remote script, set executable permissions and run it | Staged payload delivery |
| Hidden shell script | Bash reverse-shell instructions targeting Host B | Potential interactive remote access |

The destination for the reverse shell was different from Host A in the authentication logs. It used TCP port 4444. The artifacts support a remote-access hypothesis, but no network capture, socket evidence or process execution record was supplied to prove the connection occurred.

### Phase III — Privilege escalation

I reviewed the employee's Bash history. It included a privileged editor invocation targeting the executive account's SSH authorized-keys file.

The earlier authentication log recorded a successful public-key login for the executive account after the employee's password login.

**Assessment:** The evidence is consistent with abuse of delegated privileges to modify authorized SSH access. The history entry does not prove which key was added, whether the editor saved a change, or exactly when the command ran. The executive account's effective privileges were not independently enumerated.

In a production investigation I would corroborate this with sudo logs, file metadata and integrity records, authorized-key fingerprints, and authentication records.

### Phase IV — Disguise and suspected persistence

A file named like a system-monitoring utility under `/usr/local/bin` contained a second reverse-shell script, using Host B and TCP port 5555. The ML model also flagged a nearby boot-monitoring log containing a single boot-related entry.

Both shell artifacts were 52 bytes and had the same reported entropy, although those properties alone are not proof of identical contents. Manual inspection established their common behavior and different destination ports.

**Assessment:** The disguised script suggests an attempt to maintain remote access while blending into a legitimate system directory. The boot log is suspicious in context but its authenticity was not independently disproved. No service, scheduled task or startup trigger was verified, so automatic persistence and execution with elevated rights remain unconfirmed.

### Phase V — Source-code staging

The ML classifier identified a hidden encoded archive under `/dev/shm` (shared memory). I decoded the file into a separate temporary output and listed the tar archive without extracting it.

```bash
# Generalized paths: inspect only within an authorized analysis environment
base64 -d /path/to/encoded-artifact > /tmp/stolen.tar.gz
tar -tzvf /tmp/stolen.tar.gz
```

- `base64 -d` decodes Base64 data. Base64 is encoding, not encryption.
- `>` creates or overwrites the designated output file.
- `tar -tzvf` lists the gzip-compressed tar archive with metadata without extracting its entries.

The actual archive listing contained two directory entries and a single 97-byte MF Boot Agent C source file, matching the name and size of one of the files identified during ML triage.

**Confirmed:** An encoded archive contained MF Boot Agent source code, consistent with preparation for possible theft.

**Not confirmed:** Successful exfiltration of that archive, inclusion of the RETROS BIOS or UOS source code, or a full compromise of all three products. The archive listing did not establish byte-for-byte identity with the original file, because no hash comparison was performed.

## 4. Evidence correlation and reconstructed timeline

| Stage | Evidence | Confidence and limits |
|---|---|---|
| Phishing lure | Email text, attachment reference, invoice artifact | Strong support for initial-access hypothesis; exact execution time unavailable |
| Reconnaissance | System-information dump and collection instructions | Dump observed; transfer success unknown |
| Employee SSH access | Accepted password event | Successful authentication recorded; credential source unknown |
| Remote-access tooling | Downloader and reverse-shell content | Tool capability confirmed; execution not proven |
| Executive SSH access | Accepted public-key event and shell-history entry | Account access recorded; key modification inferred |
| Disguise / persistence | Monitoring-named reverse shell and associated suspicious log | Disguise supported; persistence trigger unverified |
| Source-code staging | Decoded archive listing | One source file present; external transfer not demonstrated |

The timeline separates timestamped log observations from inferred attack stages. The lab narrative suggests a sequence, but file content and archive metadata alone do not prove when each stage executed. No timezone or synchronized cross-system clock evidence was established.

## 5. Indicator and artifact summary

| Indicator | Sanitized value / description |
|---|---|
| Host A | Source of suspicious SSH authentication and destination of invoice collection request |
| Host B | Destination referenced by downloader and both reverse-shell scripts |
| TCP 8080 | Collection endpoint referenced in invoice artifact |
| TCP 4444 / 5555 | Reverse-shell destination ports |
| Suspicious attachment | Invoice-themed ODS-named text artifact |
| Shell-history indicator | Privileged editor targeting an SSH authorized-keys file |
| Disguised utility | System-monitoring name under `/usr/local/bin` |
| Staged archive | Hidden Base64-encoded archive under `/dev/shm` |

These are synthetic lab indicators, not a threat-intelligence feed. No file hashes, verified malicious domains or real attacker identities were established. Exact quiz answers and executable payloads are intentionally excluded.

## 6. AI-assisted DFIR: what worked and what did not

| Capability | Observed value | Limitation |
|---|---|---|
| Log classification | Surfaced three suspicious authentication events | A suspicious label does not prove malicious intent |
| File classification | Reduced the investigation to nine flagged artifacts | Legitimate source files were also flagged |
| Correlation | Helped direct manual investigation toward related artifacts | Chronology and causation require independent evidence |
| Human validation | Distinguished source-code staging from confirmed theft | Full forensic acquisition and chain of custody were not performed |

The nine flagged files are not enough to compute true-positive or false-negative rates without verified ground truth across the scanned population. Legitimate source code may still be relevant forensic evidence in a theft investigation even though it is not malware.

## 7. Recommended production response and verification

The following measures are recommendations, **not actions performed in this lab**.

| Priority | Action |
|---|---|
| Immediate | Preserve relevant volatile evidence and coordinate containment with incident-response leads; avoid unnecessary modification of the compromised host. |
| Immediate | Investigate affected accounts, revoke unauthorized access and rotate exposed credentials through approved procedures. |
| High | Correlate SSH, sudo, endpoint, DNS, proxy and firewall telemetry to validate execution and data-transfer hypotheses. |
| High | Preserve suspicious files, inspect service and scheduling configurations, and review SSH authorization changes. |
| High | Confirm archive contents against source repositories and search network telemetry for evidence of successful exfiltration. |
| Follow-up | Improve phishing controls, enforce least privilege, restrict unnecessary outbound connections and review ML detection tuning. |

For a real forensic case, acquire and analyze verified copies where feasible, compute and record cryptographic hashes, log tool versions and commands, preserve timestamps and document chain of custody. Ensure AI tools are approved for handling sensitive evidence. These steps were not part of the observed lab workflow and should not be retroactively claimed.

## 8. Lessons learned

- ML can significantly narrow an investigator's search space, but it does not replace manual evidence validation.
- A suspicious login is not equivalent to confirmed compromise; a suspicious file is not necessarily malware.
- File extensions may be misleading; inspect file types and contents without executing unknown artifacts.
- Bash history and authentication logs can support an escalation hypothesis but do not independently establish every action.
- Base64 is encoding, and a staged archive is not proof of successful exfiltration.
- Reproducible procedures, careful evidence handling, and clearly qualified findings are more important than a confident AI-generated narrative.

## References

- [TryHackMe — AI Forensics](https://tryhackme.com/room/aiforensics) — lab source.
- [scikit-learn documentation](https://scikit-learn.org/stable/) — machine learning concepts and tooling.
- [GNU tar manual](https://www.gnu.org/software/tar/manual/) — archive inspection.
- [NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final) — forensic process and evidence-handling background.

This write-up documents a learning exercise and does not redistribute the training platform's model, scripts, flags, complete answer key or raw malicious payloads.
