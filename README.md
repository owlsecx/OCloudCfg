<h1 align="center">🦉 OCloudCfg</h1>

<p align="center"><b>Cloud IaC & Config Security Auditor</b><br/>
Terraform · CloudFormation · Kubernetes · Dockerfile · CIS rule packs · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCloudCfg/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only code and configuration you own or are authorised to assess. OCloudCfg is offline and read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCloudCfg is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCloudCfg audits infrastructure-as-code **offline** for cloud misconfigurations
before they ship. It ships its own tolerant HCL-subset parser for Terraform (plus
native `.tf.json`), a YAML-subset parser for CloudFormation and Kubernetes, and a
Dockerfile quick-check — no `terraform`, no cloud SDK, no network. Findings are
mapped to **CIS rule packs**, scored, and come with remediation; output includes
**SARIF** for code-scanning dashboards.

---

## 💭 Why I built this

Misconfigured infrastructure-as-code is where a huge share of cloud breaches actually
start — a bucket set public in a `.tf` file, a security group open to `0.0.0.0/0`, a
secret pasted into a variable default. The good scanners for this tend to assume a CI
pipeline with network access and a pile of dependencies, and I kept hitting walls on
locked-down review boxes. So OCloudCfg parses Terraform, CloudFormation and Kubernetes
with its own parsers and runs the CIS-mapped checks entirely offline, with nothing to
install. The SARIF output is what makes it useful beyond me — it drops straight into a
code-scanning dashboard — and the `--demo` insecure samples are how I show people what
each rule is actually catching without pointing the tool at someone's real infra.

---

## ✨ Features

- **Terraform auditor** (AWS / GCP / Azure) — public buckets & ACLs, open security
  groups / NSGs / firewalls, unencrypted volumes/buckets/databases, public RDS / SQL,
  IAM wildcards, missing logging, plaintext secrets in variables / locals / providers.
- **CloudFormation auditor** — template misconfigurations.
- **Kubernetes manifest auditor** — insecure workload / RBAC settings.
- **Dockerfile quick check**.
- **Secrets scanner** across IaC files.
- **Own parsers** — tolerant HCL subset (blocks, labels, attributes, lists, objects,
  heredocs, function calls) and YAML subset (block + flow, multi-document, block
  scalars, CloudFormation short-form `!Tags`).
- **CIS-mapped rule packs**, severity scoring and remediation guidance.
- **Reports** — TXT, Markdown, JSON, CSV, SARIF.
- **CI gates** — `--fail-on` / `--min-severity`, rule `--ignore` and `--pack` selection.
- **`--list-rules`** and a `--demo DIR` that writes deliberately insecure samples for
  training / self-test.

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCloudCfg` from the
[v1.0 release](https://github.com/owlsecx/OCloudCfg/releases/tag/v1.0):

```bash
chmod +x OCloudCfg
./OCloudCfg --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCloudCfg.git
cd OCloudCfg
python3 -m ocloudcfg --help        # run in place
pip install .                  # or install the `ocloudcfg` command
```

---

## 🚀 Usage

```bash
OCloudCfg                                   # interactive menu
OCloudCfg --path ./infra                    # scan a directory of IaC
OCloudCfg --path ./infra --tf --fail-on high
OCloudCfg --path ./infra -f sarif -o iac.sarif
OCloudCfg --list-rules
OCloudCfg --demo ./samples                  # write insecure samples (training / self-test)
OCloudCfg --path ./samples                  # ...and scan them
OCloudCfg --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ocloudcfg/`), standard library only:

```
LICENSE
README.md
pyproject.toml
.gitignore
OCloudCfg.desktop
ocloudcfg/
ocloudcfg/__init__.py
ocloudcfg/__main__.py
ocloudcfg/ansi_colour_system.py
ocloudcfg/app.py
ocloudcfg/aws.py
ocloudcfg/azure.py
ocloudcfg/cli_mode.py
ocloudcfg/configuration.py
ocloudcfg/finding_model.py
ocloudcfg/gcp.py
ocloudcfg/generic_value_helpers.py
ocloudcfg/grammar.py
ocloudcfg/iam_policy_normalisation.py
ocloudcfg/interactive_modules.py
ocloudcfg/menu.py
ocloudcfg/parser_meta.py
ocloudcfg/rendering.py
ocloudcfg/save_export_clipboard.py
ocloudcfg/scalars_flow.py
ocloudcfg/ui_primitives.py
```

---

## 🔍 Transparency

OCloudCfg is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OCloudCfg/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OCloudCfg is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
