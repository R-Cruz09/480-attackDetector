# ModbusGuard — Beginner's Setup, User Guide, and Results Guide

**Start here if you have never used ModbusGuard before.** This guide shows what to download, how to run the software in VS Code, what each Python file does, and how to interpret a PCAP analysis report.

> **What ModbusGuard is:** A passive, **offline intrusion-detection and forensic-analysis tool** for Modbus/TCP and supported Schneider Modicon M221 UMAS traffic. You give it a network capture (`.pcap` or, with Scapy, `.pcapng`); it reconstructs complete client-to-PLC messages, examines write behavior, rebuilds **observed** memory bytes, and saves reports. **It is software, not a physical device. It does not need a connected PLC, does not send PLC commands, and does not block network traffic.**
>
> **What it does NOT do:** It does not prove a PLC was hacked, decide whether executable code is malicious, confirm a password reset succeeded, or tell you how many attacks were missed without independently verified test labels. An alert is a reason to investigate, not a confirmed attack.

## 1. What you need to download

### Required downloads

1. **ModbusGuard final project ZIP** (`ModbusGuard_Final_Code.zip`, provided with this project). **Download and extract the entire ZIP**; you do *not* need to download the Python files one at a time. The extracted project folder is named `ModbusGuard_Final`.
2. **Python 3.10 or newer** on your computer. Verify with `python3 --version` on macOS or `py -3 --version` on Windows.
3. **VS Code** (recommended for opening, editing and running the project). Another text editor plus terminal also works.
4. **At least one `.pcap` capture** to analyze. A synthetic `sample_umas_capture.pcap` is already included. To evaluate the course attack captures, copy those PCAP files into the project folder; they are **not** bundled as real attacks in this ZIP.

### Optional download

- **Scapy**, a Python packet-reading library, is recommended if you want to analyze `.pcapng` files or use Scapy's packet reader. It can be installed in the project's virtual environment with `python -m pip install scapy`. **Scapy is not needed** for the included classic Ethernet/IPv4/TCP `.pcap` sample when using `--reader stdlib`.
- **Wireshark** is optional if you want to open the original PCAP and inspect the packet numbers shown in reports. It is not required to run ModbusGuard.

### Which project files are required?

Keep these files **together in the same directory**:

| File | Required for a normal run? | What it does |
|---|---|---|
| **`CS480_Project_Code.py`** | **Yes** | Main program: accepts a PCAP, runs the analysis, and writes the final reports. **This is the file you run.** |
| `ics_write_detector.py` | **Yes** | TCP stream reconstruction, Modbus/UMAS request parsing, and behavioral rules for overlaps, BuffWarp-like writes, padding, RAP (when configured), and TCP anomalies. |
| `write_reassembler.py` | **Yes** | Decodes supported writes and places observed bytes into memory regions using their destination addresses; tracks write history. |
| `binary_analyzer.py` | **Yes** | Finds observed value changes, repeated overwrites, related small-write bursts, and optionally differences against a trusted baseline. **It is not a malware classifier.** |
| `reporting.py` | **Yes** | Groups related findings and memory writes into review episodes; summarizes unsupported UMAS commands. |
| `offline_pcap.py` | **Yes for `--reader stdlib`** | Built-in reader for **classic Ethernet/IPv4/TCP PCAPs**. No Scapy installation is necessary for this reader. |
| `profiles.json` | **Yes** | Defines settings and verified PLC-specific characteristics. The bundled generic profile makes no assumptions about protected memory or RAP alias bits. |
| `run_batch.py` | Only for batch runs | Runs the main analysis separately on every PCAP in a folder. |
| `evaluate_results.py` | Only for evaluation | Compares **capture-level** reports against independently verified attack/benign labels. |
| `test_modbusguard.py` | Only for automated tests | Regression tests for known parsing, overlap, and reporting behavior. |
| `sample_umas_capture.pcap` | Only for the example | A **synthetic** UMAS test capture for your first run. Not a real attack. |
| `sample_umas_messages.jsonl` | Optional testing | The same type of messages already reconstructed; does **not** test TCP reassembly when passed through `--messages`. |
| `sample_umas_baseline.json` | Optional testing | Demonstration baseline for the **synthetic example only**. Do not use it for real M221 captures. |
| `labels_template.csv` | Optional evaluation | Blank template to record whether a PCAP is an independently confirmed attack or benign. |
| `requirements.txt` | Reference | Notes the optional Scapy dependency. |
| `VERIFICATION_RESULTS.md` | Reference | Previously recorded test results for the supplied course captures. |
| `README_FINAL.md` / `README.md` | Guide | This document. |

**You do not need to download or separately run the older `tcp_reassembler.py`.** The integrated detector already includes TCP stream reconstruction.

## 2. Open the project in VS Code

1. Extract the ZIP. You should see a `ModbusGuard_Final` folder containing the Python files above.
2. In VS Code select **File → Open Folder** and open `ModbusGuard_Final` (not the ZIP itself).
3. Open **Terminal → New Terminal**. The terminal should be inside `ModbusGuard_Final`.
4. Confirm that you can see `CS480_Project_Code.py`, `ics_write_detector.py`, and `profiles.json` in the VS Code Explorer.

### macOS (including Apple Silicon Macs)

Copy each command into the VS Code terminal in order:

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python --version
```

Your terminal should begin with `(.venv)` when the virtual environment is active. Inside this environment, use `python` for the commands in this guide. If you previously created `.venv` in this folder, you only need to **activate** it; do not recreate it every time.

### Windows (PowerShell)

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
```

If Windows PowerShell blocks activation, use a Command Prompt terminal and run `.venv\Scripts\activate.bat`, or follow your organization's approved PowerShell environment settings. Do not disable security protections unnecessarily.

### Optional: install Scapy

With `(.venv)` active:

```bash
python -m pip install scapy
```

You can skip this for the included synthetic `.pcap` when using `--reader stdlib`.

## 3. Confirm everything is installed correctly

From the `ModbusGuard_Final` folder, run:

```bash
python -m unittest -v test_modbusguard
python CS480_Project_Code.py --self-test
```

Both commands should finish successfully. If you need to verify that Python is importing the detector from the expected folder, use:

```bash
python -c "import ics_write_detector as d; print(d.__file__); print('Full-range overlap check:', d.address_ranges_overlap(100, 32, 99, 32))"
```

The final value should be `True`. If any test fails, **do not interpret PCAP results yet**; fix the installation or module version first.

## 4. First run: analyze the included sample capture

This sample is already in the project folder. No PLC hardware or external PCAP download is required.

```bash
python CS480_Project_Code.py --pcap sample_umas_capture.pcap --reader stdlib --outdir results_sample
```

The command means:

- `--pcap sample_umas_capture.pcap`: read this network capture.
- `--reader stdlib`: use the built-in classic-PCAP reader (avoids requiring Scapy).
- `--outdir results_sample`: save all reports in a folder named `results_sample`.

**Expected results for the bundled synthetic sample:**

| Measurement | Expected |
|---|---:|
| Complete client-to-PLC Modbus messages | 4 |
| Validated write requests | 3 |
| Behavioral rule findings | 3 |
| Memory/binary findings | 2 |
| Raw investigative findings | 5 |
| Grouped overlap episodes | 1 |

These findings were deliberately created by the synthetic example. **They are not five confirmed attacks.**

### Open your first report

Start with the **human-readable** report:

```bash
cat results_sample/summary.txt
```

On Windows PowerShell, use `Get-Content results_sample/summary.txt`; or simply click `results_sample/summary.txt` in VS Code.

To open the complete machine-readable report:

```bash
python -m json.tool results_sample/alerts.json
```

You may also open `alerts.json` in VS Code and collapse/expand its sections.

## 5. Analyze one of your own PCAP files

Copy the PCAP into the project folder, or provide its full path after `--pcap` (wrap paths containing spaces in quotes). Use a **different output directory for every capture**; otherwise an earlier report can be overwritten.

Example commands from inside `ModbusGuard_Final`:

```bash
python CS480_Project_Code.py --pcap Password_attack.pcap --outdir results_password1
python CS480_Project_Code.py --pcap Password_attack_v2.pcap --outdir results_password2
python CS480_Project_Code.py --pcap xor_attack1.pcap --outdir results_xor
```

If your captures are classic Ethernet/IPv4/TCP PCAPs and you want to reproduce the supplied verification environment, add `--reader stdlib` before `--outdir`:

```bash
python CS480_Project_Code.py --pcap Password_attack_v2.pcap --reader stdlib --outdir results_password2
```

For `.pcapng`, install Scapy and use `--reader scapy`, or leave the default `--reader auto` so the program selects an available reader. The `stdlib` reader does **not** support `.pcapng`, all link types, IPv6, or IPv4 fragmentation.

**Other useful options:**

```bash
# Use a different device configuration rather than replacing profiles.json
python CS480_Project_Code.py --pcap test.pcap --config profiles_generic.json --outdir results_test

# Adjust the number of anomalies needed for a breach warning
python CS480_Project_Code.py --pcap test.pcap --threshold 5 --outdir results_test

# Supply a genuine trusted baseline, if one is available for this PLC
python CS480_Project_Code.py --pcap test.pcap --baseline verified_baseline.json --outdir results_test
```

Only use a `--config` or `--baseline` filename that actually exists. The generic `profiles.json` included in the ZIP is a safe starting configuration; it does not activate device-specific RAP or protected-region checks without evidence.

## 6. What happens when you run ModbusGuard?

```text
PCAP file
   ↓
Filter client-to-PLC TCP requests (port 502)
   ↓
Reassemble complete Modbus/UMAS messages
   ↓
            ┌───────────────────────────┐
            │                           │
    Behavioral detection       Decode write requests
    (overlaps, BuffWarp,       (FC06, FC16, supported
     padding, TCP issues)       M221 UMAS 0x29)
            │                           ↓
            │                  Reconstruct observed
            │                  PLC memory and history
            │                           ↓
            │                  Memory / binary analysis
            │                  (changes, overwrites,
            │                   bursts, optional baseline)
            │                           │
            └──────────┬────────────────┘
                       ↓
                Combine raw findings
                and group related events
                       ↓
               summary.txt + alerts.json
               and supporting evidence
```

This is **offline analysis**: the system inspects the capture and writes report files; it does not take control of the PLC.

## 7. How to understand the terminal results

These terms are easy to confuse, so read them carefully:

| Terminal field | What it **actually** means |
|---|---|
| **Packets processed** | Total packets read from the capture; many may not contain Modbus writes. |
| **Complete client→PLC messages** | Complete Modbus/UMAS **requests** recovered after TCP stream reconstruction; responses are not counted here. |
| **Validated writes** | Supported FC06, FC16, and M221 UMAS `0x29` write requests decoded and recorded. Not the total number of writes of *every possible proprietary command*. |
| **Behavioral findings** | Raw rule matches for patterns such as overlapping writes, BuffWarp-like writes, padding, and TCP framing anomalies. A single request can trigger multiple rules. |
| **Binary findings** | Raw findings from reconstructed memory and write history, including changed values, overwritten bytes, or related small-write bursts. **Not** confirmed malicious instructions. |
| **Unsupported UMAS messages** | Proprietary UMAS requests this version does not decode as supported memory writes; they may still be relevant and are summarized separately. |
| **Context-only review items** | Informational items, such as an isolated physical-memory write or an unusual volume of unsupported UMAS commands. These do **not** count as attack-detection flags in the provided evaluator. |
| **Total investigative findings** | All raw findings combined, including context reviews. **Not** the number of attacks. |
| **Grouped finding episodes** | Related findings of a similar type/source/time/address grouped to make the report easier to review; **not** confirmed incidents. |
| **Grouped overlapping-write episodes** | Continuous sequences of overlapping writes grouped into review episodes. A sequence can generate thousands of raw findings but just one overlap episode. |
| **Confirmed malicious code: False** | The tool has **not** established malicious executable code. `False` does *not* certify the traffic is safe. |

### Example: why 1,880 writes can produce thousands of findings

In the previously supplied `Password_attack_v2.pcap`, the generic-profile verification reported:

```text
Complete Modbus client requests: 3763
Validated write requests:       1880
Behavioral rule findings:        1879
Binary/memory findings:          3786
Context-only review items:       1
Raw investigative findings:     5666
Grouped overlap episodes:       1
```

**Interpretation:** The capture contains 1,880 decoded writes. Consecutive 32-byte writes move backward by one memory address and overlap substantially. That pattern produces 1,879 behavioral overlap findings and many memory findings, but the system groups the sustained overlap activity as **one episode for review**. It does **not** mean that 5,666 independent attacks occurred.

### Example: why zero validated writes may still matter

In the supplied `Password_attack.pcap`, the tool recovered 262 client requests and zero *supported* write requests. This is because the capture uses proprietary UMAS subcommands that the current write decoder does not interpret as M221 `0x29` memory writes. **Zero validated writes does not mean no attack or no network activity.** Inspect `umas_command_summary.json` and the capture in Wireshark before drawing conclusions.

### Example: why one observed write may produce only a review item

In `xor_attack1.pcap`, the generic-profile verification recovered one supported UMAS write and no behavioral or binary anomaly findings; it also created one **informational** isolated-write review item. This is not a confirmed XOR-attack detection.

## 8. Which output file should I open?

After running `--outdir results_password2`, look in the `results_password2/` folder:

| Output file | What to use it for |
|---|---|
| **`summary.txt`** | **Start here.** Short, readable results and counts by type. |
| **`alerts.json`** | Complete report: counts, raw findings, grouped episodes, input capture details, and limitations. |
| **`grouped_findings.json`** | Review related alerts together instead of reading thousands of nearly identical warning entries. |
| **`write_episodes.json`** | See groups of writes to nearby/overlapping addresses, their duration, how many writes occurred, and example packet numbers. |
| **`write_history.json`** | See individual decoded write requests, their memory address, data in hexadecimal, source/destination, timestamp and packet evidence. **Best file for seeing how many writes were decoded.** |
| **`memory_regions.json`** | Latest reconstructed **observed** bytes by address. These are not a complete memory dump. |
| **`binary_findings.json`** | Memory-value changes, overwrite findings, related small-write bursts, and baseline comparison results (when supplied). |
| **`behavior_events.jsonl`** | One JSON object per behavioral event (JSON Lines). Useful for finding the original reason for an alert. |
| **`umas_command_summary.json`** | Frequencies of unsupported UMAS subcommands; distinguishes unsupported protocol operations from supported writes. |
| **`detector_summary.json`** | Lower-level behavioral detector and TCP statistics. |
| **`parse_issues.json`** | Write-decoding errors. Check this when messages are unexpectedly skipped. |
| **`tcp_open_streams.json`** | Stream buffers left incomplete at the end of a capture. |
| **`observed_bin/`** | Exported reconstructed bytes and a manifest. Raw bytes are **not automatically verified as executable code**. |

### Useful commands to inspect reports

```bash
# Show readable summary (macOS/Linux)
cat results_password2/summary.txt

# Show complete JSON report
python -m json.tool results_password2/alerts.json

# Show only the summary object (paste as one line)
python -c 'import json; print(json.dumps(json.load(open("results_password2/alerts.json"))["summary"], indent=2))'
```

You can also click these report files directly in the VS Code Explorer; you do not need to print thousands of lines in the terminal.

**To inspect a particular suspected write:** Open `write_history.json`, find the `packet_numbers` for the write, and open the same frame number in Wireshark. Packet numbers identify the recorded evidence; an ADU-completing packet number might not list *every* segment involved in a fragmented message.

## 9. Run all PCAP files in a folder

Instead of repeating the single-PCAP command, run:

```bash
python run_batch.py --pcaps . --outdir results_all
```

- Reads all `*.pcap` and `*.pcapng` files directly inside the specified folder.
- Saves **one output folder per capture**, for example `results_all/Password_attack_v2/`.
- Prints a short comparison of decoded writes, behavioral/binary findings, context reviews and grouped episodes.

If captures are in a folder named `captures`:

```bash
python run_batch.py --pcaps captures --outdir results_all
```

If every file is a compatible classic PCAP and Scapy is not installed, you can explicitly use `--reader stdlib` with `run_batch.py` as well.

## 10. How to tell which attacks were detected or missed

**Important:** ModbusGuard does **not** automatically know the ground truth of a PCAP. Without independently verified attack/benign labels, it cannot calculate meaningful missed-attack counts, recall, precision or false-positive rate.

To run a **capture-level** evaluation:

1. Run all captures with `run_batch.py` to create the result folders.
2. Copy `labels_template.csv` to `labels.csv`.
3. Fill in the `known_attack` column with `1` for independently verified attack captures and `0` for independently verified benign captures. Leave an uncertain label blank; do not decide the label from ModbusGuard's own alerts.
4. Run:

```bash
python evaluate_results.py --reports results_all --labels labels.csv --out evaluation_summary.json
```

| Term | Meaning at the **capture level** |
|---|---|
| True Positive (TP) | Verified attack capture with at least one non-context detection finding. |
| False Negative (FN) | Verified attack capture with no non-context detection findings. |
| False Positive (FP) | Verified benign capture with at least one non-context detection finding. |
| True Negative (TN) | Verified benign capture with no non-context detection findings. |

The evaluator reports **capture-level rule triggering**, not whether the relevant technique, specific malicious packet, or malicious instructions were identified. An unrelated `FRAG` or `TCP_OVERLAP` finding can cause a capture to be counted as flagged; review the finding *type* before claiming you detected the intended attack. Context-only reviews are excluded from the attack flag.

## 11. Troubleshooting common errors

| Error / problem | What to do |
|---|---|
| `zsh: command not found: python` | On macOS use `python3` to create the environment, then `source .venv/bin/activate`; the `python` command should work inside it. |
| `ModuleNotFoundError: No module named 'ics_write_detector'` | Confirm `ics_write_detector.py` is **in the same folder** as `CS480_Project_Code.py` and has the exact filename (no `(1)` or `.txt`). Open that folder in VS Code. |
| `FileNotFoundError: profiles.json` | Use the supplied `profiles.json` or pass a correct path using `--config`. Keep profile settings alongside the project. |
| `FileNotFoundError` for a PCAP | Make sure the file is in the terminal's working directory, or provide its full path after `--pcap`. Check with `ls` on macOS / `dir` on Windows. |
| `No module named scapy` | For `.pcapng`, install Scapy with `python -m pip install scapy`. For a compatible classic Ethernet PCAP, use `--reader stdlib` instead. |
| `unsupported capture format` | Use Scapy or convert to a supported classic Ethernet PCAP using a trusted packet-analysis tool; do not rename file extensions to change formats. |
| `Validated writes: 0` | Check `umas_command_summary.json` and `parse_issues.json`. Your capture may contain read requests, replies, or unsupported UMAS subcommands—not necessarily missing TCP messages. |
| `Behavioral findings: 0` | No current behavioral rule matched. This does **not** prove the traffic was benign. Review decoded writes and other output. |
| Reports disappeared or changed | Each new run can overwrite files in the specified `--outdir`. Give different captures different result directories. |
| Very large `alerts.json` | Open `summary.txt`, `grouped_findings.json`, or `write_episodes.json` first. Raw evidence is retained for detailed review. |
| RAP/protected-memory findings missing | The generic profile intentionally disables unverified RAP alias and protected-region detection. Enable them only from a verified PLC configuration, not guesses. |

## 12. Limitations and safe interpretation

- **Offline and passive:** ModbusGuard reads PCAP files and produces reports. It does not prevent an attack or alter PLC memory.
- **Supported writes:** Standard Modbus FC06/FC16 and the documented M221 UMAS `0x29` write format. Other proprietary commands are counted, not completely decoded.
- **TCP:** Full-message reconstruction is implemented, but the standard-library reader supports only classic Ethernet/IPv4/TCP captures and does not reconstruct IPv4 fragments. Scapy is available for additional capture support, but no parser should be assumed perfect.
- **Memory:** The tool reconstructs only observed write data. It cannot infer original bytes never present in the capture or verify that the PLC executed the data.
- **Binary analysis:** It reports memory changes and write patterns. It does **not** disassemble and judge arbitrary Renesas RX instructions or establish malicious intent.
- **Alert interpretation:** TCP segmentation, an isolated write, a changed byte, or a protected-region warning may occur during authorized operations. A very large number of raw findings is not a large number of confirmed attacks.
- **Profile configuration:** Device-specific alias bits and protected regions require independent verification.
- **Accuracy:** Detection-rate claims require ground truth, benign test traffic, and careful review of the alert that matched the attack; counting all rule matches is insufficient.

## 13. Quick command reference

```bash
# Activate virtual environment (Mac)
source .venv/bin/activate

# Test your installation
python -m unittest -v test_modbusguard
python CS480_Project_Code.py --self-test

# First-time demo
python CS480_Project_Code.py --pcap sample_umas_capture.pcap --reader stdlib --outdir results_sample

# Analyze one real capture
python CS480_Project_Code.py --pcap Password_attack_v2.pcap --outdir results_password2

# Analyze all captures
python run_batch.py --pcaps . --outdir results_all

# Evaluate independently labeled captures
python evaluate_results.py --reports results_all --labels labels.csv --out evaluation_summary.json
```

**For a first-time user:** Extract the ZIP → Open `ModbusGuard_Final` in VS Code → Create/activate `.venv` → Run the unit tests → Run the included sample → Read `summary.txt` → Analyze your own PCAPs → Review the detailed evidence in `alerts.json` and `write_history.json`.
