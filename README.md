# Project
[Azure VMware Solution](https://azure.microsoft.com/en-us/services/azure-vmware/) - Powershell Functions for Administration of private VMware datacenters on Azure.

## VM file lock diagnostics

`Get-VmFileLock -VmName 'application-vm'` reports lock evidence for a VM's registered VMX, disk descriptors, API-exposed snapshot/parent chain, and descriptor backing extents. On vSAN it inspects the actual object `.lck` files, not just descriptors. It uses AVS platform-provided vCenter and registered-host ESXi SSH sessions; customers do not supply ESXi credentials. Owner MACs are mapped using both physical and VMkernel NICs. Results identify lock modes and owner hosts, not the lock-holding VM. Duplicate host mappings remain explicitly ambiguous.

The command is read-only: it does not power off VMs, detach disks, delete files, restart services, or reboot hosts. Locks on running VMs can be normal. Missing files, unsupported extents, incomplete discovery, failed commands and tool crashes are **Unknown**, not unlocked. NFS and other non-VMFS/vSAN datastores are unsupported. Empty results do not prove that no lock exists.

Run Command returns JSON in `NamedOutputs.Locks` and `NamedOutputs.Inspections`, with `InspectedFileCount` and `FailedFileCount`. Each inspection reports its file kind, status, evidence source and diagnostic details. Inspect these counts and details before interpreting an empty lock list. Unresolved or ambiguous ownership is not evidence that a file is unlocked. All-failed inspections or results exceeding the 32 KB output limit terminate with an error.

The diagnostic reads at most 256 KB per descriptor, follows at most 32 backing levels per disk, and inspects at most 128 unique files. Native tools run noninteractively through the existing SSH session with ESXi `timeout -t` and SSH command timeouts. VMFS extent parsing has automated fixture coverage; nested-vSAN lab validation covered a powered-off baseline, foreign hot-add ownership, removal of that ownership, snapshot consolidation blocked by the foreign holder, and successful recovery after detach. This is not exhaustive datastore coverage or platform end-to-end certification. Contact Microsoft support for Unknown results, unresolved holders or supported corrective action; do not delete VMDKs or clear locks based only on this report.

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
