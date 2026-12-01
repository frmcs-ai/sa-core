# 5G standalone core

The [network functions](nf/) and [service entry points](cmd/) implement the standalone core. The [deployment guide](deploy/README.md) covers the container and Kubernetes layouts.

## Run a focused test

```sh
go test ./infra/timers ./infra/nrfreg
```

For DPDK builds, run `git submodule update --init` from the repository root to fetch upstream DPDK 25.11.

## License

Copyright MakeMyTechnology. Original project code is licensed under [GNU GPL version 3 only](LICENSE) (`GPL-3.0-only`). Third-party software, schemas, and protocol definitions retain their respective copyright notices and terms. Component revisions are recorded in [SOURCE-REVISIONS.json](SOURCE-REVISIONS.json).
