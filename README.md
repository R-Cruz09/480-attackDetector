# ModbusGuard — Offline Modbus/TCP and M221 UMAS IDS

**Research-aligned classroom version — 11 December 2026**

ModbusGuard inspects recorded industrial network traffic, reconstructs Modbus/TCP requests, identifies certain unusual PLC write patterns, and exports the **observed** write data and supporting evidence. It runs offline and **never sends packets to a PLC**.

> **Important:** This is a transparent, rule-based forensic tool, **not** a trained AI malware classifier, an automatic blocker, or a certified IEEE-compliant system. An alert is evidence for investigation, not proof of an attack. SHADE-style machine learning would additionally require labeled, independent training/testing data and verified PLC executable-memory parsing.

## 1. What to install or download

1. **Python 3.10 or newer** from <https://www.python.org/downloads/>. Python 3.11+ is a reasonable choice.
2. **Visual Studio Code** from <https://code.visualstudio.com/> (optional; Terminal also works).
3. **The entire project ZIP**, keeping the Python files and `profiles.json` together.
4. **A PCAP to inspect**. The ZIP includes `sample_umas_capture.pcap` for your first run. Your professor's `Password_attack.pcap`, `Password_attack_v2.pcap`, `xor_attack1.pcap`, etc. must be copied into the folder separately.
5. **Scapy (optional)** for the Scapy reader or pcapng. The built-in reader works without extra packages for classic Ethernet/IPv4/TCP `.pcap` files.

### Files required for a standard single-capture run

| File | Purpose |
| --- | --- |
| `CS480_Project_Code.py` | Main command-line tool; runs analysis and produces reports. |
| `ics_write_detector.py` | TCP sequence reassembly and behavioral IDS checks. |
| `write_reassembler.py` | Validates Modbus writes and M221 UMAS 0x29; builds a sparse observed-memory view. |
| `binary_analyzer.py` | Compares observed bytes, overwrites, bursts, and optional trusted baselines. |
| `reporting.py` | Groups findings while preserving individual evidence. |
| `offline_pcap.py` | Built-in PCAP reader (classic Ethernet IPv4/TCP only). |
| `payload_features.py` | Shannon entropy and simple statistical features of decoded writes. No AI predictions. |
| `frontier_reconstruction.py` | Lists newly exposed bytes at the edge of overlapping writes. |
| `profiles.json` | Device settings; defaults deliberately avoid unverified RAP aliases/regions. |

**Additional tools:** `run_batch.py` handles multiple PCAPs; `evaluate_results.py` calculates *capture-level* metrics with separately validated labels; `acceptance_check.py` replays the known class samples; `test_modbusguard.py` and `test_research_quality.py` contain automated tests. `sample_umas_baseline.json` is a synthetic baseline example, **not** a trusted real PLC memory dump.

## 2. Quick setup in VS Code or Terminal

Open the extracted project folder in VS Code, select **Terminal > New Terminal**, then run:

**macOS/Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m unittest discover -v -p 'test*.py'
```

**Windows PowerShell:**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m unittest discover -v -p "test*.py"
```

A successful test run reports `OK` (36 regression tests in this release). The code uses Python's standard library for classic PCAP input. To read other Scapy-supported capture formats, install Scapy:

```bash
python -m pip install scapy
```

If macOS says `python: command not found`, activate `.venv` first or try `python3`. If PowerShell prevents activation, choose VS Code's Python interpreter inside `.venv` and run it from Terminal; avoid changing global security settings unnecessarily.

## 3. Analyze your first PCAP

```bash
python CS480_Project_Code.py --pcap sample_umas_capture.pcap --reader stdlib --outdir results_sample
```

Open `results_sample/summary.txt` in VS Code, or print it:

**macOS/Linux:** `cat results_sample/summary.txt`  
**Windows PowerShell:** `Get-Content results_sample/summary.txt`

For a professor-provided capture copied into the current folder:

```bash
python CS480_Project_Code.py --pcap Password_attack_v2.pcap --reader stdlib --outdir results_password_v2
```

Use `--reader auto` for Scapy if available, otherwise classic PCAP fallback. The fallback rejects unsupported capture formats instead of silently pretending to decode them. The program only analyzes client-to-PLC TCP requests addressed to the configured Modbus port (usually 502); it does not verify whether the PLC executed them.

Run multiple captures:

```bash
python run_batch.py --pcaps . --outdir results_all --reader stdlib
```

### Option: analyze pre-reassembled messages

If another team member has already run the standalone `tcp_reassembler.py` and produced JSONL with valid complete Modbus ADUs:

```bash
python CS480_Project_Code.py --messages messages.jsonl --outdir results_from_messages
```

Input records need valid `adu_hex`, `source`, `destination`, `destination_port`, `timestamp`, and preferably `packet_numbers` / `packet_completed_at`. This input path does not recheck missing TCP segments from the original capture.

## 4. What the results mean

Read **`summary.txt` first**. More detailed information is in `alerts.json`.

| Summary term | Meaning | What it **does not** mean |
| --- | --- | --- |
| Complete client requests | Complete ADUs reconstructed from observed client TCP bytes | Requests that reached or succeeded on a physical PLC |
| Validated write requests | Supported FC06, FC16, or M221 UMAS 0x29 writes whose fields were consistent | All possible Schneider UMAS write/authorization operations |
| Behavioral findings | Individual triggered structural/write-pattern rules (OVERLAP, PADDING, etc.) | Number of independent attacks |
| Binary/memory findings | Differences between *observed* writes, bursts, or trusted-baseline differences if available | Proof of malicious executable code |
| Context review items | High-frequency unsupported UMAS subcommands and isolated UMAS writes | Confirmed credential compromise |
| Grouped overlap episodes | Consecutive overlapping writes grouped as an investigative activity | Distinct attack instances |
| Range-extending write fragments | Bytes newly outside the **previous write's range** | Automatically reconstructed executable instructions |
| Capture limitations | Unsupported IPv4 fragments etc. skipped by reader | A fully captured, lossless memory image |

The **same write** can produce multiple findings, so raw findings must not be summed as independent attacks.

### Key output files

| Output | How to use it |
| --- | --- |
| `summary.txt` | Human-readable overview to show your professor. |
| `alerts.json` | All findings and explicit limitations. Contains input file SHA-256. |
| `behavior_events.jsonl` | Each raw triggered behavioral rule and associated packet-number evidence. |
| `detector_summary.json` | Per-source/per-PLC rule totals, reconstructed event excerpts, overlap episodes. |
| `write_history.json` | Every accepted write, target address, data, timestamp, packet numbers; overwrites. |
| `memory_regions.json` | Sparse observed bytes grouped into contiguous addresses. **Not** full PLC memory. |
| `observed_bin/` | Binary export of observed regions with source mapping and hashes. |
| `binary_findings.json` | Memory overwrite/baseline/burst/trailing-byte forensic findings. |
| `frontier_fragments.json` | Per-write new range-edge bytes for overlapping write sequences. |
| `write_features.json` | Statistical feature values and hashes of each write (no ML output). |
| `umas_command_summary.json` | Unsupported UMAS command counts and review-only high-rate bursts. |
| `grouped_findings.json` | Related alerts grouped for reading; raw findings remain intact. |
| `write_episodes.json` | Groups of nearby writes from the same writer/target/address-space. |
| `parse_issues.json` | Unsupported/malformed decodes and why the decoder declined them. |
| `tcp_open_streams.json` | TCP connections still incomplete at the end of capture. |
| `report_manifest.json` | SHA-256 hashes and sizes of each generated report, source code hashes, for reproducibility and integrity checking. |
| `simulated_hold_queue.json` | Sources that reached the alert threshold and need operator review; **does not pause or block** PLC traffic. |

**Finding definitions:**

- `OVERLAP`: two nearby, validated writes share part of the *same device/unit and address-space range*, including backward movement.
- `BUFFWARP`: rapid, repeated, changed small writes near the same address.
- `PADDING`: a sufficiently large write consists mainly of a repeated byte value. A repeated value alone does not prove it was attack padding.
- `FRAG`: ADU assembled from multiple TCP segments. TCP segmentation is normal in many circumstances.
- `TCP_OVERLAP`: two overlapping TCP transmissions supplied conflicting bytes. This can indicate ambiguity or evasion, but needs review.
- `MALFORMED` / `MBAP_INVALID`: an inconsistent write or invalid frame header. Decoder does not invent missing bytes.
- `UNPARSED_TRAILING_BYTES`: bytes following the declared UMAS write data, preserved separately rather than merged into PLC memory.
- `TRUSTED_BASELINE_DIFFERENCE`: observed bytes disagree with a *separately verified* reference; the tool does not establish trust by itself.

## 5. Example reference-capture results

These are **structural outputs** on the originally supplied captures, using generic settings. They are not detection rates or proof of attack identity.

| PCAP | Complete requests | Validated writes | Behavioral findings | Important explanation |
| --- | ---: | ---: | ---: | --- |
| `Password_attack.pcap` | 262 | 0 | 1 | Mostly unsupported UMAS subcommands; one TCP anomaly, not proof of password attack detection. |
| `Password_attack_v2.pcap` | 3,763 | 1,880 | 1,879 | Each consecutive 32-byte write shifts backward one byte; one grouped overlap episode. |
| `xor_attack1.pcap` | 3 | 1 | 0 | One 10-byte UMAS write is decoded; context review but no attack-specific rule verdict. |
| `test.pcap` | 2,943 | 2,941 | 4,498 | Many findings require grouping and benign-traffic comparison. |

For `Password_attack_v2.pcap`, inspect frames **44** and **48** in Wireshark. They write 32 bytes to `0x0700DFE0` and `0x0700DFDF`, overlapping in 31 bytes. The `frontier_fragments.json` file identifies the newly exposed one-byte address edge for each subsequent write; these bytes are **not** asserted to be malicious code.

## 6. Optional: real baseline comparison

```bash
python CS480_Project_Code.py --pcap capture.pcap --baseline trusted_reference.json --outdir results_with_baseline
```

The baseline JSON must have a `regions` array with **matching** `device_id`, `address_space`, `start_address`, and `data_hex` fields. A supplied baseline that matches **zero** observed addresses is reported as `no_matching_addresses`: it does **not** establish detection success. A baseline must be obtained and authenticated independently from trusted PLC state.

## 7. Confirm results and calculate evaluation metrics

Run the test suite:

```bash
python -m unittest discover -v -p 'test*.py'
python CS480_Project_Code.py --self-test
```

If you have the exact original capture files in the parent directory:

```bash
python acceptance_check.py --pcap-dir .. --out acceptance_results.json
```

This checks reproducibility of known write/reassembly patterns, **not** whether the capture contains a real-world attack.

For a formal confusion matrix, collect **independently labeled** benign and attack PCAPs, run them through `run_batch.py`, and create a CSV such as:

```csv
pcap,known_attack
verified_attack_capture.pcap,attack
verified_normal_capture.pcap,benign
```

```bash
python evaluate_results.py --reports results_all --labels your_verified_labels.csv --out evaluation_summary.json
```

These are *capture-level* statistics. A capture flagged for a different reason than its documented attack is not proof that the relevant technique was detected. Do not label a capture from its filename alone.

## 8. Troubleshooting

**`ModuleNotFoundError`**: keep **all** project Python files together; activate `.venv`; run from the extracted project root.

**`FileNotFoundError: profiles.json`**: your Terminal is not in the project folder, or `profiles.json` is missing. `cd` into the extracted project folder.

**No decoded writes**: inspect `umas_command_summary.json` and `parse_issues.json`; non-0x29 proprietary UMAS operations are not automatically parsed as memory writes.

**Lots of findings**: open `grouped_findings.json` and `write_episodes.json`. A large count may reflect one repeated sequence and must not be described as hundreds of attacks.

**`pcapng` with `--reader stdlib` fails**: install Scapy and rerun with `--reader scapy` or convert the capture to classic PCAP using a trusted tool; do not rename the extension.

**IPv4-fragmented packets in capture**: current readers do not reassemble IPv4 datagrams. See `capture_limitations` and obtain an unfragmented capture or a separately verified IP reassembly layer. TCP segmentation *is* supported.

## 9. Limitations and safety

- **Passive/offline:** reads captures, never sends PLC commands or enforces network blocking. Simulated hold in the standalone teammate detector is not a firewall.
- No exhaustive parser for proprietary UMAS 0x24, 0x04, or other non-0x29 commands. The program preserves coverage gaps instead of guessing operations.
- UMAS 0x29 structure is M221-specific and should be confirmed against the target model. Generic `profiles.json` does **not** make unverified RAP or sensitive-memory assumptions.
- Memory contains only bytes observed in **requests**, not independently confirmed PLC execution and not necessarily the original PLC code.
- This package does not include Shade's 42-feature classifier, training data, PLC-specific control-logic decompiler, AI model weights, or independently established ground-truth labels. It cannot claim Shade's published performance.
- The built-in PCAP reader is limited to classic Ethernet IPv4/TCP PCAP; Scapy path has wider input support but was not independently verified for all captures in this release. IPv4-fragmented datagrams are explicitly excluded.
- False-positive/false-negative rates require independently verified normal and attack captures. Automatic precision or accuracy claims without those inputs would be misleading.
- The threshold creates a **simulated hold review queue**; the integrated analyzer intentionally continues offline analysis and never interrupts live traffic.

For implementation-to-research correspondence, testing boundaries, and citations, see **`SOURCE_AND_TEST_MAPPING.md`** and **`VERIFICATION_RESULTS.md`**.
