from __future__ import annotations

import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .ansi_colour_system import C, color
from .configuration import CONFIG, _APP_DIR
from .rendering import FORMATS
from .ui_primitives import err, info, ok, warn

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)


def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False


def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")


def _safe_name(target: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(target).name or "scan")[:60]


def offer_export(rep: Dict[str, Any]) -> None:
    """Format picker → save chooser → optional clipboard."""
    if not rep:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    keys = list(FORMATS.keys())
    for i, k in enumerate(keys, 1):
        print(f"  {color('['+str(i)+']', C.GREEN)}  {k.upper()}")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    try:
        key = keys[int(fmt) - 1]
    except (ValueError, IndexError):
        key = "txt"
    fn, ext = FORMATS[key]
    data = fn(rep)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    offer_save(data, f"ocloudcfg-{_safe_name(rep.get('target', 'scan'))}-{ts}{ext}", ask_first=False)
    offer_clipboard(data)


SAMPLE_TF = '''# OCloudCfg demo — deliberately insecure Terraform
provider "aws" {
  region = "us-east-1"
}

variable "db_password" {
  default = "SuperSecret123!"
}

resource "aws_s3_bucket" "public" {
  bucket = "demo-public-bucket"
  acl    = "public-read"
}

resource "aws_security_group" "ssh_open" {
  name = "ssh-open"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "admin" {
  name   = "everything"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_db_instance" "db" {
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  publicly_accessible = true
  password            = var.db_password
}
'''


SAMPLE_K8S = '''apiVersion: v1
kind: Pod
metadata:
  name: root-pod
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        privileged: true
        runAsUser: 0
      env:
        - name: API_TOKEN
          value: "tok-12345-abcdef"
  volumes:
    - name: sock
      hostPath:
        path: /var/run/docker.sock
'''


SAMPLE_CFN = '''AWSTemplateFormatVersion: "2010-09-09"
Description: OCloudCfg demo — deliberately insecure template
Resources:
  OpenSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: rdp open
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 3389
          ToPort: 3389
          CidrIp: 0.0.0.0/0
  Data:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicReadWrite
  Vol:
    Type: AWS::EC2::Volume
    Properties:
      Size: 10
      AvailabilityZone: !Select [0, !GetAZs ""]
'''


def write_samples(dest: Path) -> List[Path]:
    dest.mkdir(parents=True, exist_ok=True)
    out = []
    for name, body in (("main.tf", SAMPLE_TF), ("pod.yaml", SAMPLE_K8S), ("stack.yaml", SAMPLE_CFN)):
        p = dest / name
        p.write_text(body, encoding="utf-8")
        out.append(p)
    return out
