# OCP recovery Device image

The Device image serves the OCP Secure Firmware Recovery interface over I3C on the AST1060 and stages the image a Recovery Agent pushes. The image holds no verify or boot path. After the whole image is staged it reports recovery pending, and after the activation it reports running with recovery successful, so an agent that waits for these states finishes.

## Test with the OpenBMC tool on QEMU

`openbmc_recovery_test` runs the image on QEMU and pushes an image to it with the `ocp-recovery-tool` of OpenBMC, as a Recovery Agent on a BMC does. The test needs three pinned sources:

| Source | Pin |
|---|---|
| QEMU with an I3C target mode | `EnmanuelParache/qemu`, branch `i3c-target-mode`, commit in `third_party/qemu/arm_i3c.bzl` |
| `ocp-recovery-tool` | `swenson/openbmc`, branch `caliptra-ocp-recovery`, commit in `third_party/openbmc/extensions.bzl` |
| The Device image | this directory |

QEMU gets an `i3c-socket` device that plays the I3C controller of the Device. The device takes the frames of the I3C socket of the Caliptra MCU emulator, which the tool speaks, and it assigns the Device the dynamic address 0x20. The test starts the image under `qemu_runner` with `AST10X0_QEMU` and `AST10X0_QEMU_ARGS`, waits for the dynamic address, and runs the tool:

1. `GetDeviceStatus`, `GetRecoveryStatus` and `GetDeviceID` before the push.
2. `PerformOCPRecovery` with a 4096-byte image, which pushes the image through the FIFO, waits for recovery pending, activates the image and waits for recovery successful.
3. `GetDeviceStatus` after the push, which reports the running image.

The test then checks the log of the Device for `Activation: N bytes staged` with N of at least 4096.

The tool writes FIFO chunks of 64 bytes, which are private writes of 68 bytes. The I3C driver of the AST1060 captures 68 bytes of a private write (`IBI_MWR_DATA_MAX`), so the test needs that capture.

### Run

The first run builds QEMU from source, which takes 10 to 15 minutes and needs these host packages:

```
sudo apt install ninja-build pkgconf libglib2.0-dev libpixman-1-dev libslirp-dev flex bison
```

```
bazel test --test_output=all //product/ast1060/tests/ocp_recovery_device:openbmc_recovery_test
```

The test is `manual`, so `//...` and CI skip it. The test builds the QEMU image of the Device itself, so it needs no `--config`. Do not use `--config=ast1060_qemu`: that config runs every test under `qemu_runner`, which would run the test script as a firmware image.

### Limits

- QEMU is a model. It does not reproduce the timing of the I3C target engine of the AST1060, such as the cancel of a pending read.
- The QEMU project limits AI-generated content in contributions (`docs/devel/llm-usage.rst` in its tree), and AI assistance wrote parts of the fork, so the fork is not ready to send to QEMU.
- The reports of recovery pending and recovery successful also run on the Test Harness.
