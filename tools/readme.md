# Tools

- `kernel_profile.py` derives kernel addresses from one decompressed fileset
  kernelcache. Pass `--reference device_profiles/<profile>.json` to require an
  exact match with a confirmed device.
- `hwx_profile.py resources --reference device_profiles/hwx-layouts.json`
  derives every model patch location from symbols, relocations and graph
  structure. It fails if the result differs from the confirmed template
  fixture.
- `target_profile.py` keeps the old kernel-profile command name working.
- `model_building/` contains the retained HWX carrier builders and inspector.
- `remotecall_layout/` contains the XNU layout probes used for RemoteCall.
- `duo_write_debug/` contains the Duo model-value inspector.
