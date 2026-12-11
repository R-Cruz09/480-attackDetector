# ModbusGuard — Quick Start and User Guide

ModbusGuard is an **offline, passive intrusion detection and forensic analysis tool** for recorded Modbus/TCP traffic and selected Schneider M221 UMAS write operations. It analyzes a capture supplied by the user and produces reports. It **does not connect to a PLC, transmit commands, block traffic, or determine conclusively that an attack occurred**.

**No PCAP files are included or required in the download.** You supply your own supported capture when running the program.

## 1. What you need

- **Python 3.10 or newer** installed on macOS, Windows, or Linux.
- This project folder, including **all eight `.py` files and `profiles.json`**.
- Your own `.pcap` capture containing traffic relevant to Modbus/TCP. The built-in reader supports **classic Ethernet/IPv4/TCP PCAP** files.
- Optional: Visual Studio Code to edit and run Python, and Wireshark to inspect source packets.
- Optional: Scapy for its alternative capture reader, including some other formats such as PCAPNG: `python -m pip install scapy`.

The code does not need a trained AI model, proprietary database, or sample PCAP. It uses rule-based detection and simple statistical analysis, not a trained classifier.

## 2. What each included file does

| File | What it does |
| --- | --- |
| `CS480_Project_Code.py` | **Main entry point**: runs the capture analysis and writes the reports. |
| `ics_write_detector.py` | Reassembles TCP messages and checks protocol/write behavior, including overlapping writes. |
| `write_reassembler.py` | Decodes supported PLC writes and reconstructs *observed* memory contents. |
| `binary_analyzer.py` | Checks memory changes, repeated overwrites, bursts, and optionally a trusted baseline. |
| `reporting.py` | Groups related findings and write episodes while retaining individual evidence. |
| `offline_pcap.py` | Reads classic Ethernet/IPv4/TCP PCAP captures without extra Python packages. |
| `payload_features.py` | Calculates statistical features and hashes of accepted write payloads; **not AI predictions**. |
| `frontier_reconstruction.py` | Records new address-edge bytes observed during overlapping write sequences. |
| `profiles.json` | Device profile and detection settings. The included generic profile avoids guessing protected PLC addresses. |
| `README.md` | This setup and results guide. |

**Keep all these files together in one folder.** There are no bundled attack captures or previous results to delete.

## 3. Open and prepare the project

1. Extract the ZIP file.
2. Open the extracted `ModbusGuard_Ready_to_Run` folder in VS Code or a terminal.
3. Create a Python virtual environment and activate it:

**macOS / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell**
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

For a classic `.pcap` file, **no `pip install` is necessary**. Python's standard library is sufficient.

### Verify installation

```bash
python CS480_Project_Code.py --self-test
```

The built-in test uses synthetic writes and does **not** require a PCAP. It should print `PASS combined integration`. It does not replace validation with real benign and malicious capture sets.

## 4. Analyze your own capture

You may store your PCAP anywhere. In the terminal, run the command from the folder containing `CS480_Project_Code.py`.

**If your file is in the project folder:**
```bash
python CS480_Project_Code.py --pcap my_capture.pcap --reader stdlib --outdir results
```

**If your file is somewhere else on your Mac:**
```bash
python CS480_Project_Code.py --pcap "/Users/yourname/Downloads/my_capture.pcap" --reader stdlib --outdir results
```

**Windows example:**
```powershell
python CS480_Project_Code.py --pcap "C:\Users\YourName\Downloads\my_capture.pcap" --reader stdlib --outdir results
```

Replace the example filename and path with the **actual file you want to inspect**.

To use Scapy for a compatible different capture format, install it and select its reader:

```bash
python -m pip install scapy
python CS480_Project_Code.py --pcap my_capture.pcapng --reader scapy --outdir results
```

Scapy does not guarantee that every capture format, link type, or fragmented IP packet will be supported. Check capture limitations in the reports.

### Optional: analyze already reconstructed messages

If you already have complete, compatible Modbus ADUs in JSONL format:

```bash
python CS480_Project_Code.py --messages messages.jsonl --outdir results_messages
```

This bypasses TCP reassembly and assumes the supplied records were prepared correctly.

### Optional: change the PLC configuration

You can edit `profiles.json` to define **verified** PLC profiles and detection settings. Do not add unverified protected memory regions or alias mappings just to increase alert counts.

## 5. Read your results

After analysis, open the output folder chosen with `--outdir`.

**Start with `results/summary.txt`.**

**macOS/Linux:**
```bash
cat results/summary.txt
```

**Windows PowerShell:**
```powershell
Get-Content results/summary.txt
```

| Term in summary | What it means |
| --- | --- |
| **Complete Modbus client requests** | Requests successfully reconstructed from captured TCP bytes. It does not prove the PLC executed them. |
| **Validated write requests** | Recognized and well-formed write commands. Unsupported proprietary UMAS commands are not silently treated as writes. |
| **Behavioral rule findings** | Triggered rules such as overlapping writes, padding, suspicious bursts, or conflicting TCP overlaps. |
| **Binary/memory findings** | Changes to observed memory bytes, repeated overwrites, or trusted-baseline differences when a baseline is supplied. |
| **Context-only review items** | Activity worth reviewing, such as frequent unsupported UMAS commands or an isolated write. These are not attack verdicts. |
| **Grouped finding/write/overlap episodes** | Related events grouped to make the report easier to interpret. One episode can contain many raw findings. |
| **Unsupported UMAS messages** | Proprietary commands for which complete operation decoding has not been implemented. |

**Important:** `1,000 findings` does **not** mean `1,000 separate attacks`. A single repeated-write sequence can trigger many rules. **Zero findings** does **not** prove traffic is safe.

### Most useful output files

| Result file | Purpose |
| --- | --- |
| `summary.txt` | Best first stop: readable counts and detected categories. |
| `alerts.json` | Full findings and context for investigation. |
| `grouped_findings.json` | Groups related findings to reduce duplicate-looking reports. |
| `write_episodes.json` | Groups nearby writes into activity sequences. |
| `detector_summary.json` | Behavioral detector totals and overlapping-write episodes. |
| `behavior_events.jsonl` | Raw behavioral events, with available packet evidence. |
| `write_history.json` | Decoded writes, memory addresses, data, and packet references. |
| `memory_regions.json` | Sparse memory contents **observed in requests**, not a full PLC dump. |
| `binary_findings.json` | Memory change, overwrite, burst, and baseline findings. |
| `frontier_fragments.json` | New boundary bytes exposed by consecutive overlapping writes. |
| `umas_command_summary.json` | Counts and review details for supported/unsupported UMAS commands. |
| `parse_issues.json` | Malformed or unsupported messages that could not be decoded as expected. |
| `tcp_open_streams.json` | TCP streams that remained incomplete at capture end. |
| `write_features.json` | Statistical write-payload features and hashes, not ML results. |
| `report_manifest.json` | Input and output checksums for reproducibility. |
| `observed_bin/` | Optional exports of observed memory bytes with a mapping file. |
| `simulated_hold_queue.json` | Offline operator-review suggestions; **does not block network traffic**. |

### Example: overlapping writes

If a capture contains repeated 32-byte writes where each successive starting address moves back one byte, the writes overlap by 31 bytes. The system's behavioral component should record an `OVERLAP` finding, and grouping can summarize many related findings as one activity episode. Investigate the pattern using packet numbers and memory addresses; do not call every finding an independent attack.

## 6. Troubleshooting

- **`python: command not found`**: activate the virtual environment, or try `python3` on macOS/Linux.
- **`ModuleNotFoundError`**: make sure all eight `.py` files are in the same directory, then run from that directory.
- **`profiles.json` not found**: open a terminal in the extracted project folder; do not run from another working directory.
- **`No such file or directory` for your PCAP**: check its name/path or use an absolute path in quotes.
- **PCAPNG rejected with `--reader stdlib`**: install Scapy and choose `--reader scapy`. Renaming a `.pcapng` extension does not convert its format.
- **No writes decoded**: check `umas_command_summary.json` and `parse_issues.json`; the capture may use different or unsupported operations.
- **No findings**: this is not evidence that the capture is benign; verify traffic, scope, address/port profile, and known attack behaviors.

## 7. Project limits

ModbusGuard is a **passive forensic IDS**, not live blocking and not a trained AI classifier. It only recognizes supported Modbus/TCP functions and selected Schneider M221 UMAS `0x29` memory writes. Other proprietary UMAS commands need additional protocol research and validation. The built-in reader handles classic Ethernet IPv4/TCP PCAP and does **not** reassemble fragmented IPv4 datagrams. No detection-rate, accuracy, or false-positive-rate claims can be made without independently verified benign and attack datasets.

If using it in a class or lab, follow authorization rules and treat all findings as **investigative evidence rather than confirmed attacks**.

