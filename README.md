# cgroup-auditor

Read-only Linux cgroup v2 inspection and resource observability. Standard library only. Target: Go 1.27.

## Build

```sh
go build -o cgroup-auditor .
go test ./...
```

## Examples

```sh
./cgroup-auditor --format dashboard --sort memory --top 20
./cgroup-auditor --path /system.slice --format tree
./cgroup-auditor --format json --save-baseline baseline.json
./cgroup-auditor --compare baseline.json --format dashboard
./cgroup-auditor --catalog
```

The dashboard is a single snapshot. PSI columns show the kernel's recent 10-second some-pressure averages. OOM counters are cumulative, not proof of a recent incident. Workload labels are inferred from systemd naming conventions. Hierarchical resource counters can overlap. Configuration fingerprints cover collected settings only; compare equivalent scan scopes. Reports can contain host and process information.

Validation: Go 1.23.2 in module-disabled mode; Go 1.27 and Fedora deployment remain to be verified.

See LICENSE for GPL terms.
