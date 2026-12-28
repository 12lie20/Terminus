# Device profiles

Exact machine/build records retained as regression evidence. Terminus does not
load these files and has no runtime device/build table.

`kernel_layout.py` derives addresses without reading these files, then uses a
selected record only as an exact-result check. `hwx-layouts.json` performs the
same check for the sealed model templates. The app never copies kernel
addresses, ANE geometry, or build metadata from these reference records.
