# 3GPP SBI OpenAPI YAMLs (Rel-19)

Vendored from the 3GPP API forge so builds are hermetic and pinned. The
version recorded in `VERSION` is the upstream tag.

**Source:** https://forge.3gpp.org/rep/all/5G_APIs branch `REL-19`

**Refresh:**
```sh
bash tools/spec-fetch/fetch-sbi.sh
```

The fetcher pulls the YAMLs that match the NF inventory in `cmd/`. Add
or remove entries in `tools/spec-fetch/sbi-manifest.txt` to change the set.

After refresh, regenerate the Go bindings:
```sh
make gen
git diff --exit-code gen/   # CI gate
```

## Files expected here (Phase 1 set)

```
TS29503_Nudm_SDM.yaml
TS29503_Nudm_UEAU.yaml
TS29503_Nudm_UECM.yaml
TS29504_Nudr_DataRepository.yaml
TS29509_Nausf_UEAuthentication.yaml
TS29510_Nnrf_NFManagement.yaml
TS29510_Nnrf_NFDiscovery.yaml
TS29510_Nnrf_AccessToken.yaml
```

Phase 2 / 3 sets are added when the corresponding NF cmd/ binaries are wired.
