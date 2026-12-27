# Project
[Azure VMware Solution](https://azure.microsoft.com/en-us/services/azure-vmware/) - Powershell Functions for Administration of private VMware datacenters on Azure.

## VM file lock diagnostics

`Get-VmFileLock -VmName 'application-vm'` reports lock evidence for a VM's registered VMX, disk descriptors, API-exposed snapshot/parent chain, and descriptor backing extents. On vSAN it inspects the actual object `.lck` files, not just descriptors. It uses AVS platform-provided vCenter and registered-host ESXi SSH sessions; customers do not supply ESXi credentials. VMFS/vSAN owner MACs are mapped using both physical and VMkernel NICs. Results identify lock modes and owner hosts, not the lock-holding VM. Duplicate host mappings remain explicitly ambiguous.

The command is read-only: it does not power off VMs, detach disks, delete files, restart services, or reboot hosts. Locks on running VMs can be normal. Missing files, unsupported extents, incomplete discovery, failed commands and tool crashes are **Unknown**, not unlocked. NFS 3 and NFS 4.1 use a preliminary candidate and open-file lookup described below; other non-VMFS/vSAN datastore types are unsupported. Empty results do not prove that no lock exists.

For VMFS/vSAN-only VMs, each file is checked with `vmfsfilelockinfo -p` first. If it fails, times out, crashes (including the documented U3m firewall/output issue), or returns unrecognized or incomplete evidence, the command tries `vmkfstools -D` on the same file. `vmfsfilelockinfo` itself uses `vmkfstools`; the direct fallback can handle wrapper failures but does not remove that underlying tool dependency. Partial crash output is not accepted as a completed inspection. A free fallback result that contradicts partial primary lock evidence remains **Unknown**. Both tools run with standard input closed; the diagnostic supplies no credentials or firewall workaround.

Run Command returns JSON in `NamedOutputs.Locks` and `NamedOutputs.Inspections`, with `InspectedFileCount` and `FailedFileCount`. Each inspection reports its file kind, status, evidence source and a concise explanation, without raw native-tool output, exception details or session objects. `ReportStatus`, `Summary` and `NextStep` provide a readable overall result and safe guidance; the summary and guidance are also written to the information stream. Unresolved or ambiguous ownership is not evidence that a file is unlocked. VMFS/vSAN all-failed inspections or any results exceeding the 32 KB output limit terminate with an error and do not return a partial report.

### Reading the customer report

Use the VM name from the **vCenter inventory**, not the name of an Azure jumpbox VM. Read `Summary` and `NextStep` first, then examine the file inspections and owner records:

| ReportStatus | Meaning |
|---|---|
| `NoLocksObserved` | No locks were observed on the inspected targets, with no reported discovery, inspection or owner-identification gaps. This does not prove that no lock exists. |
| `LocksObserved` | Locks were observed and their hosts were resolved. Locks on a running VM can be normal; the report does not determine whether they are stale or identify the holding VM/process. |
| `Incomplete` | Discovery or inspection was incomplete, or a reported owner was unresolved/ambiguous. Even with `FailedFileCount` equal to zero, host ownership can remain unresolved. Unknown is not Free. |

`Locks` contains only the VM name and power state, registered host, inspected file path/kind, lock mode, owner MAC and owner host. `Inspections` contains only the file path/kind, status, evidence source and concise detail. Counts describe completed file inspections and incomplete checks; multiple owner records can refer to the same locked file. A successful fallback does not make an otherwise complete report incomplete merely because the primary tool was unavailable.

If a VM operation remains blocked or the report is incomplete, contact Microsoft support with the Run Command execution ID and report. Do not clear locks, delete disk files, detach disks or restart services based only on this report. The diagnostic performs no remediation.

Customer-output regression tests use synthetic failures and private-data markers to check the returned fields and success, warning, error, verbose, debug and information streams. These automated checks do not replace a human readability review or validation of the actual non-production AVS Run Command presentation.

### Preliminary NFS candidate lookup

When any related datastore is NFS 3 or NFS 4.1, the command compares the target's API-exposed disk backing paths with virtual-disk backing chains of other VMs visible to the vCenter session. Matching paths are returned in `NamedOutputs.PotentialHolders` with the VM name, resolved host when available, and the target file path. Matches are case-sensitive and exact; path aliases, inaccessible VMs, unreported backing parents, and non-VM holders can be missed.

The preliminary open-file lookup uses existing platform-provided lazy SSH entries for visible ESXi hosts associated with the target's datastores, initializing them on demand. It reads supported target descriptors on the registered host to discover extents, then runs bounded, noninteractive `lsof` lookups on available hosts. `NamedOutputs.OpenFiles` contains sanitized possible matches and `OpenFileChecks` reports per-host coverage and discovery gaps. `ExactPath` matches use the same path; `RelativePathOnly` matches may be different datastores with the same relative path because datastore alias identity is not verified. Attachments and open files do not prove a lock or identify its owner; no NFS lock-file or server-side lock check is performed. No raw `lsof` output is returned.

The NFS path always returns `ReportStatus = Incomplete`, `InspectedFileCount = 0`, an empty `Locks` array, and Unknown inspections; `FailedFileCount` counts these incomplete entries. No match does not mean free. The lookup is limited to 128 target paths, 32 backing levels, 128 attachment candidates, 32 hosts, 257 open-file paths, 128 open-file candidates and 256 KB of filtered `lsof` output per host. A five-minute budget is checked between open-file operations; an ongoing SSH connection or command may extend it. It retrieves visible VMs before refusing to scan an inventory larger than 4096 VMs; an inventory lookup failure or limit overflow cannot establish absence. If a VM uses both NFS and VMFS/vSAN, this preliminary lookup is used for the whole VM and native VMFS/vSAN inspection is not performed. Production permission-boundary validation and AVS Run Command integration are pending.

For VMFS/vSAN, the diagnostic reads at most 256 KB per descriptor, follows at most 32 backing levels per disk, and inspects at most 128 unique files. Native tools run noninteractively through the existing SSH session with ESXi `timeout -t` and SSH command timeouts.

### Validation scope

The `vmfsfilelockinfo`-first diagnostic at source commit `ab38fd364529372c89a89889126c54a66aafe4ee` has live nested-lab validation on vSAN and VMFS. vSAN checks covered powered-off/on baselines, a real native-tool crash with successful same-file fallback, foreign-holder detection, an explicit lock-blocked consolidation, release and recovery.

Shared VMFS6 checks covered powered-off/on baselines, foreign read-only ownership, an explicit consolidation failure with `FileLocked` while the foreign holder remained attached, removal of that ownership, and successful recovery consolidation. Snapshot removal itself succeeded but left consolidation required; the separate consolidation attempt established the lock failure. All VMFS baseline and held/released diagnostic inspections completed through `vmfsfilelockinfo` without failed inspections.

A separate powered-on VMFS baseline used a lab CloudAdmin vCenter account with separately authorised privileged ESXi SSH: three file inspections, zero failures, and resolved configuration/backing-extent lock owners. CloudAdmin VMFS foreign-holder testing was not performed.

A CloudAdmin vSAN sequence using the current tool order completed the powered-on baseline (three inspections, zero failures), foreign-holder detection (five inspections, zero failures), and an explicit consolidation failure with `FileLocked` while the foreign attachment remained. Snapshot removal itself succeeded but left consolidation required. After a separately approved test-attachment detach, the diagnostic successfully inspected the exact same previously held vSAN object, no longer reported the foreign host, and completed five inspections with zero failures. Recovery consolidation succeeded; both VMs retained their original disks, with zero snapshots and no consolidation pending. The final post-recovery diagnostic completed three inspections with zero failures and only normal exclusive locks owned by the registered host.

Both CloudAdmin scenarios used the lab account for vCenter and separately authorised privileged ESXi SSH. They do not establish CloudAdmin-only ESXi access or production AVS CloudAdmin role equivalence. The tests loaded the script module directly; full manifest dependency loading and actual AVS Run Command integration remain unverified.

### NFS hot-add harness validation

On 2026-12-14, the Pod 4 lab harness completed hot-add scenarios A and B on NFS 3 and NFS 4.1 using a dedicated target and proxy. In scenario A, powering on the target while the proxy held its base disk failed; power-on succeeded after release. In scenario B, snapshot removal completed while held, but consolidation failed; after release, consolidation succeeded and the target finished with zero snapshots and no consolidation pending.

The NFS 3 blocked operations reported `FileLocked`; NFS 4.1 reported `110 (Connection timed out)`, which is not by itself proof of a lock fault. The NFS 3 inspection showed a `.lck` file and an open target VMDK on the proxy host, which are holder indicators rather than definitive lock ownership. NFS 4.1 uses share reservations instead of the NFS 3 `.lck` mechanism. `vmfsfilelockinfo`/`vmkfstools -D` returned `Inappropriate ioctl for device` on the NFS files. These runs validate the lab harness scenarios only; they do not validate the diagnostic's open-file checks or AVS Run Command behavior. A later Pod 4 diagnostic test observed the expected attachment candidate before, during and after a proxy attachment on each NFS version, using a temporary SSH placeholder; it did not validate SSH or open-file checks.

On 2026-12-14, a separate Pod 4 diagnostic test on both NFS 3 and NFS 4.1 observed no candidate or open-file match before attachment, the proxy attachment and a `RelativePathOnly` open-file match on its ESXi host while attached, and no matches after release. The diagnostic ran through a lab SSH adapter using separately authorized root SSH and trusted host keys, not AVS-provided SSH sessions. The target was restored to NFS 4.1 and the proxy retained only its original disk. These observations do not establish lock ownership or validate production SSH integration.

Lab lock creation, test-attachment release and consolidation were performed by lab harnesses or separately approved operations, never by `Get-VmFileLock`. Further NFS evidence work, production privilege-boundary review, human readability review and actual non-production AVS Run Command presentation remain pending. Test infrastructure teardown is not complete. These observations are not exhaustive datastore coverage or platform end-to-end certification. Contact Microsoft support for Unknown results, unresolved holders or supported corrective action; do not delete VMDKs or clear locks based only on this report.

## Contributing

Before submitting a new function, ensure it follows the guidelines as defined in: [Scripting Guidelines](https://github.com/Azure/Microsoft.AVS.Management/blob/main/docs/README.md)

This project welcomes contributions and suggestions.  Most contributions require you to agree to a
Contributor License Agreement (CLA) declaring that you have the right to, and actually do, grant us
the rights to use your contribution. For details, visit https://cla.opensource.microsoft.com.

When you submit a pull request, a CLA bot will automatically determine whether you need to provide
a CLA and decorate the PR appropriately (e.g., status check, comment). Simply follow the instructions
provided by the bot. You will only need to do this once across all repos using our CLA.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.

## Trademarks

This project may contain trademarks or logos for projects, products, or services. Authorized use of Microsoft 
trademarks or logos is subject to and must follow 
[Microsoft's Trademark & Brand Guidelines](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general).
Use of Microsoft trademarks or logos in modified versions of this project must not cause confusion or imply Microsoft sponsorship.
Any use of third-party trademarks or logos are subject to those third-party's policies.
