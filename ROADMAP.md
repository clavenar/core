# Roadmap

Section 23 of the architecture document defines the native release gates.
RV64 on QEMU `virt` is the reference platform. The planned AMD64 port targets
KVM Goal Machines. The kernel package version identifies an individual build.
[Development roadmap](https://github.com/clavenar/specifications/blob/main/architecture/architecture-and-vision.md#23-development-roadmap)

| Roadmap area | Evidence in the RV64 prototype |
| --- | --- |
| Agentic MVP, phases 9–10 | A worker stages up to two renames, a separate supervisor reviews the batch, and a monitor observes publication. A pinned goal can also call Ollama, run MCP over guest stdio and invoke a read-only MCP tool through the host broker. [Reviewed publication](docs/qemu-walkthroughs.md#observe-a-reviewed-publication) · [Combined model and MCP run](docs/qemu-walkthroughs.md#run-ollama-and-both-mcp-searches-in-one-goal) |
| Replay and recovery, phases 11–14 | A recorded model and tool decision can be replayed offline. A read-denial watch has a bounded response, a durable rename journal restores committed files, and checkpointed searches can recover after reboot. [Replay](docs/qemu-walkthroughs.md#replay-a-combined-goal-offline) · [Read-denial watch](docs/qemu-walkthroughs.md#watch-for-a-read-scope-denial) · [Durable batch](docs/qemu-walkthroughs.md#persist-two-renames-in-one-commit) · [Checkpoint recovery](docs/qemu-walkthroughs.md#recover-a-host-mcp-search-checkpoint) |
| Standalone networking, phase 15 | Separate goal grants admit native HTTPS GET and stateless MCP initialization, discovery, and invocation of the pinned `text.search` tool. A build-time profile sets the route, resolver, and up to two HTTPS peers with separate CAs. The owner selects one peer and can cap its goal's HTTPS transmit bytes. The QEMU fixtures check those charges. A TAP walkthrough calls the same tool over a Linux route to dnsmasq and Uvicorn and captures the DNS, CA and budget denials. [Select an HTTPS peer per goal](docs/qemu-walkthroughs.md#select-an-https-peer-per-goal) · [Call MCP across a Linux route](docs/qemu-walkthroughs.md#call-mcp-across-a-linux-route) |
| Restricted egress, phase 16 | A guest-only goal blocks native HTTPS, host-broker requests and direct serial writes from members. Automatic exit and fault logs omit member-supplied values. The kernel denies rename staging and publication under the policy. Local checkpoint recovery preserves the policy. RamFS requires it when granting or reading the protected fixture in a goal, and the local MCP tool can search that file. [Use a guest-only goal](docs/qemu-walkthroughs.md#use-a-guest-only-goal) · [Restrict direct serial output](docs/qemu-walkthroughs.md#restrict-direct-serial-output) · [Block rename publication](docs/qemu-walkthroughs.md#block-guest-only-rename-publication) · [Read a protected RamFS input](docs/qemu-walkthroughs.md#read-a-protected-ramfs-input) |

Section 24 maps the file-organizer scenarios to their QEMU walkthroughs and
records the scope of each demonstration. [MVP scenario status](https://github.com/clavenar/specifications/blob/main/architecture/architecture-and-vision.md#241-demonstration-scenario)
