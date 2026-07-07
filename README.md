# wxtrace-frida

Userspace Frida-based trace tool for the wxtrace ecosystem.

## Status

This repository is a placeholder for the upcoming Frida-based trace collector.
The goal is to produce `.trace` files compatible with
[wxtrace-analyzer](https://github.com/u33pk/wxtrace-analyzer),
without requiring a kernel module or root privileges.

## Planned Architecture

- Frida agent (JS/TypeScript) injected into the target process
- Collect BB_ENTER / JNI_CALL / JNI_RET equivalents from userland
- CLI tool to configure the trace, trigger workload, and dump raw data
- Output format: 288-byte fixed-slot binary ring buffer, matching wxtrace KPM output

## License

TBD
