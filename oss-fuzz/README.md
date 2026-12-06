# OSS-Fuzz

Files for applying pquantproxy to [OSS-Fuzz](https://google.github.io/oss-fuzz/)
once the repository is public. Nothing here has been submitted.

| File | Purpose |
| --- | --- |
| `project.yaml` | Project details. Set `primary_contact` to the security address first. |
| `Dockerfile` | Build image: the OSS-Fuzz Go base image (pinned by digest) plus a clone of this repo. |
| `build.sh` | Compiles every `Fuzz*` function under `internal/` and `pkg/` with `compile_native_go_fuzzer`. |

To try it locally with an OSS-Fuzz checkout:

```sh
cp -r oss-fuzz ../oss-fuzz/projects/pquantproxy
cd ../oss-fuzz
python3 infra/helper.py build_fuzzers pquantproxy
python3 infra/helper.py run_fuzzer pquantproxy FuzzVerify
```

The nightly `fuzz.yml` workflow runs the same targets for 10 minutes each
until OSS-Fuzz takes over.
