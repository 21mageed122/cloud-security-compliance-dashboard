# Cloud Security Compliance Dashboard

Compare two inventories of Amazon S3 buckets and Azure Storage accounts. Identify weakened controls, verify remediation and keep incomplete evidence visible. Generate a filterable offline HTML dashboard and a machine-readable finding for every control.

![Dashboard overview showing five passes, one failure and one unknown](docs/images/overview.png)

**Start with the changed control.** In the example, six of seven settings have a known current value. The AWS bucket lost one protection, the Azure account gained one, and a previously recorded TLS setting disappeared from the export. The dashboard keeps all three outcomes separate.

## Walk through the dashboard

### 1. Find the regression in AWS

Select **fail**. The reports bucket had BlockPublicPolicy enabled in the baseline and disabled in the current snapshot. Its other three bucket-level settings still pass. Review the change with the bucket owner and restore the setting if the change was unintended. Confirm effective access separately before describing the bucket as public.

![Failure view isolating the S3 bucket and its remediation](docs/images/s3-regression.png)

### 2. Verify remediation in Azure

Select **pass** and read the **Change** column. The archive account now disallows anonymous blob access. Its row says **remediated** because the earlier evidence failed the same control. The remaining green-state rows stayed compliant across both captures. The cards at the top continue to show totals for the whole assessment.

![Passing controls with the remediated Azure setting alongside unchanged settings](docs/images/passing-controls.png)

### 3. Investigate missing evidence

Select **unknown**. The baseline included a TLS minimum but the new export omitted it. Request a fresh export before opening a configuration ticket. The JSON row retains the earlier observed value and the current null, so another reviewer can reproduce that decision.

![Unknown-state view showing the missing Azure minimum TLS value](docs/images/missing-evidence.png)

## Demo investigation

| Current evidence | AWS reports bucket | Azure archive account |
|---|---|---|
| Regression | BlockPublicPolicy changed from true to false | — |
| Remediation | — | Anonymous blob access changed from allowed to disabled |
| Evidence gap | — | The current export omits the minimum TLS version |

```mermaid
flowchart TD
 A["AWS CLI JSON"] --> I["Normalize storage settings"]
 B["Azure CLI JSON"] --> I
 I --> C["Compare with baseline by resource and control"]
 C --> H["Filterable HTML evidence table"]
 C --> J["JSON findings and CI exit status"]
```

## Run locally

Requires Python 3.9+ and its standard library. From the repository root:

```powershell
python import_evidence.py exports/manifest.json --out imported.json
python audit.py baseline.json imported.json --out report
start report/index.html
python -m unittest -v
```

The included exports are synthetic. The example directory contains the generated dashboard and evidence for the same case. Select **fail** to see the affected bucket, the observed value and the remediation. Select **unknown** to see what needs recollection.

## Bring your own evidence

Save the JSON response from AWS CLI s3api get-public-access-block for each bucket, or Azure CLI az storage account show for each storage account. Use JSON output. Copy the example manifest and point each entry at a saved file, relative to the manifest. Supply the same stable scope and bucket ID across runs. Azure account IDs come from the export. Keep separate manifests for each collection time. Run the importer on each, then pass the earlier snapshot first to the assessor.

A normalized snapshot declares schema cloud-evidence/v1 and contains a resources array. Each record includes kind, scope, id and settings. Duplicate identities and unsupported service types stop assessment. Missing or incorrectly typed policy values yield unknown. Keep an inventory entry with empty settings when collection fails and the resource is known to exist.

## Policy scope

| Service | Local policy targets |
|---|---|
| AWS S3 | All four bucket-level public-access-block settings enabled |
| Azure Storage | Anonymous blob access disabled, HTTPS required, minimum TLS set to TLS1_2 |

A failed setting warrants investigation. Effective access also depends on account-level controls, IAM, resource policies and network configuration. These seven checks form a scoped posture review. Certification against CIS, SOC 2 or HIPAA requires broader evidence.

## Drift and CI behavior

The engine joins on service, scope, resource ID and control. Pass to fail is a regression. Fail to pass is remediation. A transition involving unknown is an evidence change. Removed means absent from the supplied inventory; verify deletion independently. Newly observed failing controls remain visible as added.

```powershell
python audit.py baseline.json current.json --out report --fail-on-regression
```

Exit 0 means the assessment completed and the selected gate passed. Exit 1 identifies a confirmed regression with the gate enabled. Exit 2 indicates input or argument failure. The gate allows existing failures and newly observed failures. Inspect findings.json for broader enforcement. Each row includes before and after evidence, expected values, severity, drift and remediation.

## Reproduction and origin

The demo compares two resources and seven controls. Expect five passes, one failure and one unknown in the current snapshot. Four tests cover native-format conversion, the command-line gate and output files, inventory changes and mis-typed evidence.

Independent implementation of **Cloud Security Compliance Dashboard**, the seventh Advanced entry in the [Cybersecurity Projects catalog](https://github.com/CarterPerez-dev/Cybersecurity-Projects#advanced-projects).
