"""standards.toml [terraform]: exact Terraform and provider pins, checked by standards.py drift."""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import standards as st  # noqa: E402

STD = st.Standards(
    python="3.14", uv_minimum="0.13.4", floors=(), exceptions=(), discovery={},
    terraform="1.17.1",
    terraform_providers=(("hashicorp/aws", ("6.71.0", "6.73.0")), ("hashicorp/archive", ("2.8.1",))),
    terraform_reason="HCSEC-2026-64 freeze",
)

VERSIONS_TF = """terraform {
  required_version = "1.17.1"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "2.8.1"
    }
  }

  backend "s3" {
    bucket = "state"
  }
}
"""
LOCK = """provider "registry.terraform.io/hashicorp/archive" {
  version     = "2.8.1"
  constraints = "2.8.1"
}

provider "registry.terraform.io/hashicorp/aws" {
  version     = "6.73.0"
  constraints = "6.73.0"
}
"""
CI = """jobs:
  terraform:
    steps:
      - uses: hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e # v4
        with:
          terraform_version: "1.17.1"
"""
DEPENDABOT = """version: 2
updates:
  - package-ecosystem: uv
    directory: /
  - package-ecosystem: github-actions
    directory: /
    ignore:
      - dependency-name: "hashicorp/setup-terraform"
"""
GOOD = {
    "aws/terraform/x/versions.tf": VERSIONS_TF,
    "aws/terraform/x/.terraform.lock.hcl": LOCK,
    ".github/workflows/ci.yml": CI,
    ".github/dependabot.yml": DEPENDABOT,
}


def findings(files, std=STD):
    return [(f.path, f.what, f.found) for f in st.drift(files, std, "demo")]


def test_exactly_pinned_module_has_no_findings():
    assert findings(GOOD) == []


def test_loose_terraform_and_provider_constraints_are_drift():
    loose = VERSIONS_TF.replace('"1.17.1"', '">= 1.10"').replace('"6.73.0"', '"~> 6.71"')
    assert findings({**GOOD, "aws/terraform/x/versions.tf": loose}) == [
        ("aws/terraform/x/versions.tf", "Terraform required_version", ">= 1.10"),
        ("aws/terraform/x/versions.tf", "provider hashicorp/aws version", "~> 6.71"),
    ]


def test_a_provider_version_outside_the_freeze_is_drift_even_when_locked():
    """A PR that bumps the pin and the lock together still fails: the freeze lives here."""
    files = {**GOOD,
             "aws/terraform/x/versions.tf": VERSIONS_TF.replace('"6.73.0"', '"6.80.0"'),
             "aws/terraform/x/.terraform.lock.hcl": LOCK.replace('"6.73.0"', '"6.80.0"')}
    assert findings(files) == [("aws/terraform/x/versions.tf", "provider hashicorp/aws version", "6.80.0")]


def test_unlisted_provider_is_drift_while_a_list_is_set():
    tf = VERSIONS_TF.replace("hashicorp/archive", "hashicorp/random")
    lock = LOCK.replace("hashicorp/archive", "hashicorp/random")
    files = {**GOOD, "aws/terraform/x/versions.tf": tf, "aws/terraform/x/.terraform.lock.hcl": lock}
    assert findings(files) == [("aws/terraform/x/versions.tf", "provider hashicorp/random", "not in standards.toml")]
    # With no providers table, any exact version that agrees with the lock is fine.
    assert findings(files, dataclasses.replace(STD, terraform_providers=())) == []


def test_pin_must_agree_with_the_lock_file():
    files = {**GOOD, "aws/terraform/x/.terraform.lock.hcl": LOCK.replace('"6.73.0"', '"6.71.0"')}
    assert findings(files) == [("aws/terraform/x/versions.tf", "provider hashicorp/aws lock", "6.71.0")]
    no_lock = {k: v for k, v in GOOD.items() if not k.endswith(".hcl")}
    assert ("aws/terraform/x/versions.tf", "provider hashicorp/aws lock", "no .terraform.lock.hcl") in findings(no_lock)


def test_ci_must_install_the_standard_from_a_sha_pinned_action():
    ci = CI.replace("@dfe3c3f87815947d99a8997f908cb6525fc44e9e # v4", "@v4").replace('"1.17.1"', '"1.18.0"')
    assert findings({**GOOD, ".github/workflows/ci.yml": ci}) == [
        (".github/workflows/ci.yml", "hashicorp/setup-terraform ref", "v4"),
        (".github/workflows/ci.yml", "setup-terraform terraform_version", "1.18.0"),
    ]
    # A version read from a file is checked through that file instead.
    from_file = CI.replace('"1.17.1"', "${{ steps.tf.outputs.version }}")
    files = {**GOOD, ".github/workflows/ci.yml": from_file, "aws/terraform/.terraform-version": "1.18.0\n"}
    assert findings(files) == [("aws/terraform/.terraform-version", "Terraform version file", "1.18.0")]


def test_dependabot_must_ignore_setup_terraform_where_it_is_used():
    dep = DEPENDABOT.split("    ignore:")[0]
    assert findings({**GOOD, ".github/dependabot.yml": dep}) == [
        (".github/dependabot.yml", "dependabot github-actions ignore", "missing hashicorp/setup-terraform")
    ]
    # A repository without setup-terraform has nothing to ignore.
    no_tf = {".github/dependabot.yml": dep, ".github/workflows/ci.yml": "jobs: {}\n"}
    assert findings(no_tf) == []


def test_no_terraform_standard_means_no_terraform_findings():
    loose = VERSIONS_TF.replace('"1.17.1"', '">= 1.10"')
    std = dataclasses.replace(STD, terraform="", terraform_providers=())
    assert findings({**GOOD, "aws/terraform/x/versions.tf": loose}, std) == []


def test_terraform_files_are_read_for_drift_and_report():
    assert st.relevant("aws/terraform/x/versions.tf")
    assert st.relevant("aws/terraform/x/.terraform.lock.hcl")
    assert st.relevant("aws/terraform/.terraform-version")


def test_shipped_standard_freezes_terraform():
    shipped = st.load(ROOT / "standards.toml")
    assert shipped.terraform == "1.17.1"
    assert dict(shipped.terraform_providers)["hashicorp/aws"] == ("6.71.0", "6.73.0")
    assert "HCSEC-2026-64" in shipped.terraform_reason
