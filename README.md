![K404T](assets/b04.svg)

# K404T Ransomware Analysis

**Static and dynamic analysis of a Windows encryptor that poses as ransomware.**

<details>
<summary><b>Contents</b></summary>

1. [Summary in two lines](#1-summary-in-two-lines)
2. [Sample details](#2-sample-details)
3. [Source](#3-source)
4. [Files analysed](#4-files-analysed)
5. [Where each file lives](#5-where-each-file-lives)
6. [A Python version of the same campaign](#6-a-python-version-of-the-same-campaign)
7. [Persistence](#7-persistence)
8. [Components and execution chain](#8-components-and-execution-chain)
9. [Targeted folders](#9-targeted-folders)
10. [Encryption in detail](#10-encryption-in-detail)
11. [Key lifecycle](#11-key-lifecycle)
12. [Behaviour on restart](#12-behaviour-on-restart)
13. [What I proved in practice](#13-what-i-proved-in-practice)
14. [The ransom screen](#14-the-ransom-screen)
15. [Weaknesses](#15-weaknesses)
16. [Recommendations](#16-recommendations)
17. [Indicators of compromise (IOCs)](#17-indicators-of-compromise-iocs)
18. [Open questions](#18-open-questions)
19. [Detection: YARA](#19-detection-yara)
20. [Disclaimer](#20-disclaimer)

</details>

> [!IMPORTANT]
> **Despite the name and the ransom screen, this is not ransomware.** It is destructive encryption dressed up as extortion, and a paying victim gets nothing back. [Section 11](#11-key-lifecycle) explains why.

## 1. Summary in two lines

A native Windows executable that looks like ransomware but is not. It walks six folders on the victim's machine, encrypts what's in them, then opens a ransom screen.

The main finding: **the key isn't stored anywhere**. It's generated in memory and dies with the process. So even if the victim pays, nothing comes back.

### At a glance

| Question | Answer |
| :-- | :-- |
| **What is it?** | A native PE32+ x64 Windows executable that encrypts six user folders, then opens a ransom screen. |
| **What encryption?** | AES-256-CFB8 through `bcrypt.dll` (CNG), PKCS7 padding, a fresh IV per file. |
| **Is the key stored?** | No. It is generated in memory once per run and dies with the process. |
| **Can files be recovered?** | Only from memory, while the process is still running. |
| **Does paying help?** | Nothing. I found no decryption function in the program. |
| **How does it persist?** | A `HKCU\...\Run` value, so it starts at every logon (I observed this; the repo holds no registry capture). |
| **How is it detected?** | Behaviour, not signatures: the YARA rule in [section 19](#19-detection-yara). |

### Downloads

**[Everything is on the release page](https://github.com/q-Maher-p/K404T-Ransomware-Analysis/releases/latest)** - the three files below, plus the two source archives GitHub adds to every release:

| File | What it is |
| :-- | :-- |
| `k404t-encrypted-samples.zip` | The encrypted test files, `Test 1.k404` and `Test 2.k404` |
| `hook.js` | The Frida hook script |
| `k404t.yar` | The YARA rule from [section 19](#19-detection-yara) |

**The sample binary is not hosted here.** Get it from the sandbox report in [section 3](#3-source).

## 2. Sample details

| Field | Value |
| :-- | :-- |
| File name | `system_update.exe` |
| Size | 253,440 bytes |
| Type | Native PE32+ x64 (MSVC), no .NET, no PyInstaller |
| Compile date | 17 November 2026, 20:37 UTC |
| Run path | `%APPDATA%\WindowsSystemUpdate\system_update.exe` |
| Encryption extension | `.k404` |

![Run folder](photo/IMG-20261207-WA0075.jpg)

## 3. Source

I got the sample from a public sandbox report on an analysis platform, with no attribution to any party.

- https://tria.ge/261117-zfgc8agv2x

## 4. Files analysed

| File | Size | SHA-256 |
| :-- | :-- | :-- |
| `system_update.exe` | 253,440 bytes | `85d5395ea7c24fb7e3ed36784190c370f5080632edc0cd0d0ecb721bef1e4f0d` |
| `lock.ps1` | 3,779 bytes | `53099e090069ed92c96e4b53f4516b5471ef1e62037d87a8a890709a803795dc` |
| `test.txt.k404` | 48 bytes (see note below) | `2c4ac6a29c70ce324b50219683218a912ed4595e749fce1b1a6432212378096a` |
| `sample.k404` | 122,528 bytes | `6fea8a837e1383b9e0354b28a855e9aa862021e50c419b708f44e138bfd6bbf2` |
| `Test 1.k404` | 108,512 bytes | `f47f3e2da51800c6fa5630bc8f9e4900b2334635c8fe10f77a31005b6b46200c` |
| `Test 2.k404` | 78,384 bytes | `6616b322963e1262a5aba9ce9c0fb4b896a9f0f63a5d6ed10770fa0484f55697` |

Only the files marked as repo files in [section 5](#5-where-each-file-lives) are in the repo. The hashes above are from the copies I analysed.

The 48-byte `test.txt.k404` does not match any of the three encryptions in `frida-output.txt`. Those produced files of 80, 64 and 544 bytes (16-byte IV plus 64, 48 and 528 bytes of ciphertext), so `test.txt.k404` came from a different encryption than the one logged.

## 5. Where each file lives

| File | Where it lives | What it is |
| :-- | :-- | :-- |
| `README.md`, `LICENSE`, `photo/`, `assets/b04.svg` | Repo | This report, the licence, the screenshots it uses, and the banner at the top. |
| `frida-output.txt` | Repo | The full Frida console log behind [section 13](#13-what-i-proved-in-practice), keys and IVs included, one run's worth. |
| `hook.js` | [Releases](https://github.com/q-Maher-p/K404T-Ransomware-Analysis/releases) | The Frida script I used to hook the crypto functions and pull the key and the IV out of memory. |
| `k404t.yar` | [Releases](https://github.com/q-Maher-p/K404T-Ransomware-Analysis/releases) | The YARA rule from [section 19](#19-detection-yara). |
| `k404t-encrypted-samples.zip` | [Releases](https://github.com/q-Maher-p/K404T-Ransomware-Analysis/releases) | `Test 1.k404` and `Test 2.k404`, the encrypted test files. |
| `lock.ps1` | Local only | The ransom screen script I observed on the test machine ([section 8](#8-components-and-execution-chain)). Not in the repo and not on the release. |
| `sample.k404` | Local only | A file from the set I analysed ([section 4](#4-files-analysed)). Not in the repo and not on the release. |
| `test.txt.k404` | Local only | The 48-byte file discussed in [section 4](#4-files-analysed). Not in the repo and not on the release. |
| `system_update.exe` | Not hosted | The sample binary. See [section 3](#3-source). |

The encrypted test files are shipped as the `k404t-encrypted-samples.zip` release asset, not committed to the repository itself. The three local-only files are not hosted anywhere, and the hashes in [section 4](#4-files-analysed) come from my own copies.

The sample binary is not hosted here. GitHub's acceptable use policies don't allow malware to be stored or distributed, and the sandbox report linked in [section 3](#3-source) is where I got it.

## 6. A Python version of the same campaign

In my observation, the same campaign also has a Python version named `system_update.pyw`, using the same `.k404` extension and the same naming pattern. So it's not one file, it's a family. That version is not in this repo and the log doesn't cover it.

It didn't turn up in static scanners on the first pass, which is why I think detection has to lean on behaviour rather than signatures, and why dynamic analysis is the practical route with this family.

## 7. Persistence

In my observation, the program registers itself under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, so it starts on its own at every logon and encrypts any new file on the next run.

The repo has no registry capture of this. The only evidence here is the Run key string the YARA rule in [section 19](#19-detection-yara) looks for.

## Diagram

```mermaid
%%{init: {"theme":"base","themeVariables":{"background":"#0d1117","primaryTextColor":"#c9d1d9","lineColor":"#8b949e","clusterBkg":"#161b22","clusterBorder":"#30363d","edgeLabelBackground":"#0d1117","titleColor":"#8b949e","fontFamily":"-apple-system,Segoe UI,Helvetica,Arial,sans-serif"},"themeCSS":"svg,#diagram{background-color:#0d1117!important}"}}%%
%% Generated by https://gitdiagram.com/q-Maher-p/K404T-Ransomware-Analysis
flowchart TD

subgraph group_malware_engine["Malware Engine"]
  node_system_update_exe["System Update EXE"]
  node_target_folders[("Six Target Folders")]
  node_python_variant["Python Campaign Variant<br/>[not in repo]"]
end

subgraph group_encryption_persistence["Encryption and Persistence"]
  node_key_lifecycle["Ephemeral Key Lifecycle"]
  node_aes_encryption["AES-256 CFB8 Encryption"]
  node_encrypted_files["K404 Encrypted Files"]
  node_persistence_run_key["HKCU Run Persistence"]
end

subgraph group_ransom_screen["Ransom Screen"]
  node_cmd_delay["CMD Delay Noise"]
  node_lock_ps1["Lock PS1 Script<br/>[local only, not in repo]"]
  node_powershell_launch["Hidden PowerShell Launch"]
end

subgraph group_analysis_detection["Analysis and Detection"]
  node_frida_hook["Frida Hook Script"]
  node_frida_output["Frida Output Log<br/>[frida-output.txt]"]
  node_analysis_report["README Analysis Report<br/>[README.md]"]
  node_yara_rule["YARA Detection Rule"]
  node_encrypted_samples["Encrypted Test Samples"]
end

node_victim_user(("Victim User"))
node_analyst(("Malware Analyst"))

node_victim_user -->|"executes sample"| node_system_update_exe
node_system_update_exe -->|"enumerates folders"| node_target_folders
node_system_update_exe -->|"generates in memory"| node_key_lifecycle
node_key_lifecycle -->|"supplies key IV"| node_aes_encryption
node_aes_encryption -->|"writes ciphertext"| node_encrypted_files
node_system_update_exe -->|"registers persistence"| node_persistence_run_key
node_system_update_exe -->|"runs delay command"| node_cmd_delay
node_system_update_exe -->|"writes UI script"| node_lock_ps1
node_system_update_exe -->|"launches via CreateProcessW"| node_powershell_launch
node_powershell_launch -->|"runs hidden script"| node_lock_ps1
node_lock_ps1 -->|"displays ransom screen"| node_victim_user
node_analyst -->|"runs Frida hook"| node_frida_hook
node_frida_hook -->|"extracts key IV"| node_aes_encryption
node_frida_hook -->|"produces console log"| node_frida_output
node_analyst -->|"reads log evidence"| node_frida_output
node_frida_output -->|"documents analysis findings"| node_analysis_report
node_yara_rule -.->|"detects sample behavior"| node_system_update_exe
node_python_variant -.->|"mirrors campaign variant"| node_system_update_exe
node_aes_encryption -.->|"produces test samples"| node_encrypted_samples


classDef toneNeutral fill:#f8fafc,stroke:#334155,stroke-width:1.5px,color:#0f172a
classDef toneBlue fill:#dbeafe,stroke:#2563eb,stroke-width:1.5px,color:#172554
classDef toneAmber fill:#fef3c7,stroke:#d97706,stroke-width:1.5px,color:#78350f
classDef toneMint fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#14532d
classDef toneRose fill:#ffe4e6,stroke:#e11d48,stroke-width:1.5px,color:#881337
classDef toneIndigo fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px,color:#312e81
classDef toneTeal fill:#ccfbf1,stroke:#0f766e,stroke-width:1.5px,color:#134e4a
class node_system_update_exe,node_target_folders,node_python_variant,node_victim_user toneBlue
class node_key_lifecycle,node_aes_encryption,node_encrypted_files,node_persistence_run_key toneAmber
class node_cmd_delay,node_lock_ps1,node_powershell_launch toneMint
class node_frida_hook,node_frida_output,node_analysis_report,node_yara_rule,node_encrypted_samples toneRose
class node_analyst toneIndigo
```

## 8. Components and execution chain

1. `system_update.exe` — the engine. It enumerates files, generates the key and the IV, encrypts, and writes the UI script.
2. `lock.ps1` — the ransom screen only (I observed it on the test machine; it is not in the repo). No encryption code, no key generation. It's written to the Temp folder and run hidden:

   ```text
   powershell -ExecutionPolicy Bypass -WindowStyle Hidden -File "%TEMP%\lock.ps1"
   ```

3. Before that it runs a small delay command through `cmd.exe`, pure noise:

   ```text
   cmd /c echo K404T > %TEMP%\k404t.txt && timeout /t 2 >nul && del %TEMP%\k404t.txt
   ```

The Frida trace below (screenshot) shows the chain end to end: the `cmd.exe` call, then `CreateProcessW` launching `lock.ps1` out of `%LOCALAPPDATA%\Temp`.

![Execution chain under Frida](photo/c.jpeg)

## 9. Targeted folders

`Desktop` — `Documents` — `Downloads` — `Pictures` — `Videos` — `Music`

## 10. Encryption in detail

The first thing I noticed is that `CryptEncrypt` is never called. The reason is that the program uses the modern crypto library (`bcrypt.dll`), not the old CryptoAPI.

### The parameters

| Field | Value |
| :-- | :-- |
| Library | `bcrypt.dll` (CNG) |
| Algorithm | AES |
| Key length | 256-bit (32 bytes) |
| Mode | `ChainingModeCFB` — 8-bit CFB |
| Padding | PKCS7 |
| Key | random, once per run, constant for every file in that run |
| IV | 16 bytes, fresh per file |

### The method

`BCryptGenerateSymmetricKey` to generate the key, then `BCryptSetProperty` to set the mode and the IV, then `BCryptEncrypt` per file.

### The feedback size

The feedback size is 8 bits, which is not the CNG default of 128: the samples only decrypt as `AES-256-CFB8`, and anything else comes out as garbage. I didn't isolate the call that sets the feedback size, so that value is measured from the output rather than read out of the code.

## 11. Key lifecycle

### Where the key lives

- The key isn't in the encrypted files, not in `lock.ps1`, and not in the registry.
- It lives in process memory only. The log covers one run: one key, reused for all three encryptions, each with its own IV. A fresh key on every run is what I expect from the code path, but I only logged one run.
- Once the process exits, the key is gone for good, so the author cannot recover it either.
- There's no call to `BCryptGenRandom` or `CryptGenRandom`, so the source of the randomness is still unknown.

### How the IV sits in the file

Every `.k404` file carries 16 bytes more than the padded plaintext. A 48-byte file would be 16 bytes of IV followed by 32 bytes of ciphertext, two AES blocks. The logged runs show the same layout (a 59-byte plaintext gave an 80-byte file), which points to the IV being written in front of the data in the clear.

## 12. Behaviour on restart

Each run generates its own key from scratch. In my observation the program skips files that already carry the `.k404` extension, so it doesn't re-encrypt them. The log doesn't show this.

The result: files encrypted in an older run keep their old key, which is lost. The damage is cumulative and there's no way back.

## 13. What I proved in practice

I hooked the crypto functions with Frida 17.31.0 on a test machine and pulled:

- the raw key from `BCryptGenerateSymmetricKey`
- the IV from `BCryptSetProperty`
- the plaintext and the ciphertext from `BCryptEncrypt`

The log shows one run with three encryptions: 59, 40 and 520 bytes of plaintext (two test strings and a `desktop.ini`). All three use the same key, `b6ee99...8662`, with three different IVs.

### The log excerpt

The raw console output is in [`frida-output.txt`](frida-output.txt). A short excerpt:

```text
[K404] hooked bcrypt.dll!BCryptGenerateSymmetricKey
[K404] hooked bcrypt.dll!BCryptSetProperty
[K404] hooked bcrypt.dll!BCryptEncrypt
[Local::system_update.exe ]-> [K404] ==== NEW KEY ====
[K404] KEYHEX b6ee997f70935d45b3496d245daba9adb3402f440761f2a59aafa67d1f7b8662
[K404] SETPROP ChainingMode = 43006800610069006e0069006e0067004d006f00640065004300460042000000
[K404] SETPROP IV = 11cc2efa774054a9755d6c915d9dc804
[K404] ---- ENCRYPT inlen=59
[K404] CIPHERLEN 64 ret=0x0
```

### Reading the log

`inlen=59` coming back as `CIPHERLEN 64` is the PKCS7 padding showing up in the log: 59 rounds up to the next 16-byte block. The `ChainingMode` value decodes as UTF-16 for `ChainingModeCFB`, the mode name the program sets on the key handle.

In my own testing I decrypted the encrypted samples from that run with `AES-256-CFB8` and `PKCS7`, using the logged key and IVs. The plaintext came out complete, including the test strings and the `desktop.ini` file. The decryption itself is not in the log.

### What it proves

That proves the encryption is fully hookable with ordinary dynamic analysis tooling, and the key can be pulled out of memory as long as the process is running.

## 14. The ransom screen

![Ransom screen](photo/1796613497580.jpg)

In my observation the screen is in Turkish, titled `K404T`. The lines read:

| Turkish | English |
| :-- | :-- |
| `SISTEMINIZ ELE GEÇIRILDI` | Your system has been taken over |
| `Tüm dosyalariniz AES-256 ile şifrelendi. Anahtar yalnizca ödeme sonrasi teslim edilir.` | All your files were encrypted with AES-256. The key is handed over only after payment. |
| `CUZDANI KOPYALA` | Copy wallet |
| `Kalan süre: 71 saat` | Time remaining: 71 hours |

It shows fixed payment details with a copy button, and an external contact channel.

I also saw a countdown that starts at 72 hours and resets to 72 when it hits zero, so the deadline isn't real. That comes from watching the screen, not from the log.

## 15. Weaknesses

> [!CAUTION]
> **Nothing stores the key.** It's only useful if you capture it from memory before the process exits. After that the files stay encrypted. This is theft, not ransom.

- The ransom screen is display only: the payment details are fixed and the countdown resets itself.
- I found no decryption function anywhere in the program.
- The encryption is fully hookable, and the key is exposed in memory while it runs ([section 13](#13-what-i-proved-in-practice)).

## 16. Recommendations

> [!TIP]
> If the machine is still live, treat it as an incident in progress: the key exists only while the process is running.

- **Don't pay the ransom.** There's no guarantee of getting any file back.
- If the process is still running, pull the key out of memory immediately before killing it, then decrypt the files.
- Restore from a clean backup.
- Remove the `HKCU Run` value and delete the `WindowsSystemUpdate` folder.

## 17. Indicators of compromise (IOCs)

| Type | Value |
| :-- | :-- |
| Executable | `%APPDATA%\WindowsSystemUpdate\system_update.exe` |
| Script | `%TEMP%\lock.ps1` |
| Persistence key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| Encryption extension | `.k404` |

## 18. Open questions

- What's the source of the random key? No known RNG call showed up.
- Is there a version that sends the key to a C2? No network connection showed up in the analysis.

## 19. Detection: YARA

```yara
rule K404T_Destructive_Encryptor
{
    meta:
        description = "K404T destructive encryptor, AES-256-CFB8, no stored key"
        author      = "q-Maher-p (Man.X)"
        reference   = "https://github.com/q-Maher-p/K404T-Ransomware-Analysis"
        date        = "2026-12-07"

    strings:
        $mz       = { 4D 5A }
        $ext      = ".k404" ascii wide
        $name     = "K404T" ascii wide
        $folder   = "WindowsSystemUpdate" ascii wide
        $ps1      = "lock.ps1" ascii wide
        $bcrypt   = "bcrypt.dll" ascii wide nocase
        $genkey   = "BCryptGenerateSymmetricKey" ascii wide
        $encrypt  = "BCryptEncrypt" ascii wide
        $runkey   = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase

    condition:
        $mz at 0 and filesize < 2MB and
        ($ext or $name) and
        3 of ($folder, $ps1, $bcrypt, $genkey, $encrypt, $runkey)
}
```

The rule leans on the things the sample cannot easily change without breaking itself: the `.k404` extension, the `K404T` banner string, the `WindowsSystemUpdate` folder, the PowerShell screen it drops, and the CNG calls it needs to encrypt anything.

## 20. Disclaimer

This repo is for education and defensive research only.

I'm not the author of this malware and I don't own it. I got the sample from a public sandbox report and I'm sharing it here so other analysts can check the analysis and build detections from it.

Don't run it on a machine you care about. If you want to reproduce anything here, use an isolated VM with no network.

Nothing in this repo is an invitation to use this malware against anyone.
