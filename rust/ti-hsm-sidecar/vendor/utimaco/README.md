# ti-hsm-sidecar against Utimaco's CryptoServer simulator

`ti-hsm-pkcs11-sidecar` and the suites against a token (`tests/*_pkcs11.rs`) run here against Utimaco's
CryptoServer simulator through its PKCS#11 library, the same binary path a Utimaco HSM gets in
production (TASK-389 #2, #8). What was found is in [docs/utimaco.md](../../docs/utimaco.md).

```
one container, --network none
├─ bl_sim5           the simulator, port 3001 on the container's loopback, never exposed
├─ hsm-provision → ti-hsm-pkcs11-sidecar   on unix:///run/ti-hsm-pkcs11-sidecar/proxy.sock (tmpfs)
└─ the suites        run with docker exec, in process
/opt/hsm  (a volume, read-only)
   libcs_pkcs11_R3.so  cs_pkcs11_R3.cfg  keys.json  bin/{ti-hsm-pkcs11-sidecar, hsm-provision, *_pkcs11}
```

The image holds the simulator and `csadm` only. The library is mounted read-only and loaded
by its SHA-256, as an operator mounts a vendor's module ([operating](../../docs/operating.md));
nothing of the vendor is in an image of ours.

## Terms

Utimaco gives the SDK, simulator included, to registered developers free of charge. Its EULA
allows test and evaluation only, forbids making the software available to third parties and
asks to keep it confidential (sources in TASK-389). So:

- the SDK is in no repository, image registry or public CI; each developer downloads it;
- the image `hsm-sidecar-utimaco:local` is built on the developer's machine and never pushed;
- what is committed is this harness and the findings, written in our own words.

## Running

```console
UTIMACO_SDK_ZIP=~/Downloads/CryptoServer-SDK-V4.40.0.2.zip just hsm-sidecar-utimaco
```

The recipe checks the archive's SHA-256 (it was made for SDK V4.40.0.2), extracts the
simulator, `csadm` and the PKCS#11 library, builds the image, builds `ti-hsm-pkcs11-sidecar`,
`hsm-provision` and the suites for linux/amd64, fills a fresh volume with them, the library,
[`cs_pkcs11_R3.cfg`](cs_pkcs11_R3.cfg) and the keys file, and starts the container.
[`start.sh`](start.sh) starts the simulator and creates the administrator `AD` that the library
logs in by itself when a token is initialised; `hsm-provision` puts the keys on a token and runs
`ti-hsm-pkcs11-sidecar`, which loads the mounted library by its SHA-256. Once `ti-hsm-pkcs11-sidecar health ready`
passes, the suites run in the same container. Container and volume go at the end.

The simulator (`bl_sim5`) is a 32-bit x86 Linux program, the library x86_64:

| Host | How |
|---|---|
| Linux x86_64 | as is; Docker runs the image natively |
| macOS on Apple Silicon | an emulated x86_64 VM for the image, since Rosetta does not run 32-bit code; the suites are built on the local Docker under Rosetta, which is much faster |

On Apple Silicon, once:

```console
brew install colima qemu lima-additional-guestagents
colima start --profile utimaco --arch x86_64 --vm-type qemu --cpu 6 --memory 8 --disk 40
docker context use <your previous context>   # colima switches the current context
```

then:

```console
UTIMACO_SDK_ZIP=… UTIMACO_DOCKER_CONTEXT=colima-utimaco HSM_SIDECAR_AMD64_DOCKER_CONTEXT=<a context that runs linux/amd64> just hsm-sidecar-utimaco
```

Under qemu's user-mode emulation (`qemu-i386` in an amd64 container on Rosetta) the simulator
starts, loads its firmware and listens on port 3001, but answers no request; only a whole
x86_64 VM runs it.
