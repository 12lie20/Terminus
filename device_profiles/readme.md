# Device profiles

Exact machine/build records used while deriving Terminus target profiles.
They are evidence for bring-up, not runtime-loaded configuration; the active
table lives in [target_profile.m](../sources/krw/target_profile.m).

`kernel_profile.py` derives addresses without reading these files, then uses a
selected record only as an exact-result check. `hwx-layouts.json` performs the
same check for the sealed model templates. Kernel addresses, ANE geometry and
build metadata are never transferred between profile rows.
