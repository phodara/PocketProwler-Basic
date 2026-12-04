<!-- Copyright (c) 2026 Paul Hodara. All rights reserved. -->

# Changelog

## v2.4.1 - 2026-11-24

- Renamed the on-device Pen Test menu to **WiFi Security Audit**. A quick tap of both buttons opens the menu from either scanner.
- Updated the README, button command reference, instruction manual, and splash screen graphic for v2.4.1.

## v2.4.0 - 2026-11-24

### Firmware

- Added Hidden SSID reveal to Pen Test mode. It lists the hidden access points from the last WiFi scan and passively recovers their names from probe responses, association and reassociation requests, and directed probe requests. It only listens: it never transmits and never disconnects clients to force a reconnect.
- Hidden SSID reveal sweeps the channels that still have an unnamed hidden AP at about 2 seconds per channel. Once every AP is named, or when none are known, it runs a discovery sweep of all channels at about 250 ms per channel and adds newly heard hidden APs.
- Added Hidden SSID reveal controls: tap upper to select the next hidden AP, and hold upper for about 700 ms to toggle Sweep and Locked on the selected AP's channel.
- Revealed names are kept until restart and appear in the WiFi list in brackets, for example `[MyNetwork]`. Each new name is printed on the serial monitor with its full BSSID and the kind of frame that revealed it.
- Tightened the Pen Test menu row spacing so all five tools fit above the controls line.
- Updated the splash screen to show version 2.4.0.

### Documentation

- Added Hidden SSID reveal to the button command reference, the instruction manual, and the README feature list.
- Updated the splash screen release graphic to show version 2.4.0.

## v2.3.0 - 2026-11-22

### Firmware

- Added Pen Test mode, opened with a quick tap of both buttons from the WiFi or Bluetooth scanner. A second both-button tap or hold returns to the previous scanner.
- Added a WiFi security summary that sorts scanned access points into open, weak (WEP or WPA/TKIP), WPA2 without Protected Management Frames, and WPA3/PMF groups.
- Added a WiFi channel survey that shows the busiest channel by access point count in each band.
- Added a passive Deauth monitor that counts 802.11 deauthentication and disassociation frames, shows the rate per second, and lists the loudest source MAC addresses. It only listens and never transmits.
- The Deauth monitor hops across the 2.4 GHz and 5 GHz channels the driver accepts for the current country settings, including eligible DFS channels, at about 250 ms per channel. The normal WiFi scan pauses while it is open.
- Added Deauth monitor channel controls: tap upper to step to the next channel, and hold upper for about 700 ms to toggle Sweep and Locked.
- Added a Rogue AP check that flags SSIDs advertised by more than one BSSID and highlights security mismatches, marking an open BSSID beside a secured one for the same name as `OPEN!`.
- Moved the passive/active BLE scan toggle from a both-button tap to holding and releasing the lower button.
- Single-button actions now register on release, and staggered two-button presses up to three seconds apart are recognized as a chord.
- Pinned the pioarduino platform to Arduino 3.3.11 because Arduino 4.0.0 crashes at BLE startup.
- Updated the splash screen to show version 2.3.0.

### Documentation

- Added Pen Test mode, Deauth monitor controls, and the updated button map to the button command reference and instruction manual.
- Replaced the README button graphic with a link to the button command reference and added Pen Test mode to the feature list.

## v2.2.1 - 2026-10-06

### Firmware

- Fixed slow button response by replacing the global 220 ms button lockout with a 25 ms per-button stability debounce.
- Removed the per-loop button pin reconfiguration and added a short 5 ms loop delay.
- Buttons now arm about 100 ms after boot once both are released and stable, instead of after a fixed 2 second wait.
- Prevented a two-button gesture from also triggering a single-button action when the buttons are released.
- Set the Serial transmit timeout to zero so debug output cannot stall navigation when the USB host stops reading.
- Shortened the splash screen from 3 seconds to 1 second.
- Set the WiFi scan dwell time to 200 ms per channel.

### Documentation

- Updated button timing notes for the new debounce and boot arming behavior.

## v2.2.0 - 2026-08-28

### Firmware

- Improved battery percentage monitoring with sampled PMU reads, median SOC selection, averaged voltage/current, charge-current hysteresis, near-full correction, and reboot reuse of the last stable percentage.
- Updated the top header layout to show cleaner WiFi/BLE item counts and battery voltage alongside battery percentage.
- Added BLE advertisement details, including address type, manufacturer data length, manufacturer company hints, first service UUID, and service UUID count.
- Added a BLE manufacturer-data detail panel with wrapped hexadecimal advertisement bytes.
- Changed the Bluetooth header label to the shorter `BLE` form.
- Updated WiFi detail security labels so WPA and WPA2 personal modes can show as `WPA-PSK` and `WPA2-PSK`.
- Moved battery voltage out of lower detail panels because it now appears in the header.

### Documentation

- Added v2.2.0 WiFi and BLE screen photos for the project hero.
- Added battery recommendations, WiFi security label notes, and WiFi vendor lookup notes.
- Updated Bluetooth scanner and button-control docs for the new manufacturer-data detail view.

## v2.1.0 - 2026-08-23

### Firmware

- Added three-state lower-button view cycles for WiFi and Bluetooth:
  - WiFi cycles RSSI history, BSSID detail, and full AP list views.
  - Bluetooth cycles RSSI history, address detail, and full BLE device list views.
- Kept selected WiFi/BLE items highlighted across full-list and detail/history views, and preserved RSSI history when cycling between views.
- Allowed lower-button view cycling to continue while a scan has no current WiFi or BLE results, so the user can leave list mode from the empty-state screen.
- Adjusted the WiFi header so the battery/charge indicator stays in the same fixed position when the yellow `Scan` label appears.
- Clarified WiFi BSSID labeling, including same-channel `BSSIDs` count, a BSSID suffix on the RSSI history panel, and removal of duplicate-looking detail mode labels.
- Added BSSID values to WiFi scan serial output.
- Changed WiFi scan pacing so the next scan waits 10 seconds after results are processed and redrawn, and failed scans exit the scanning state cleanly before retrying later.
- Fixed BLE scan duration to 3000 ms and updated the Bluetooth header to show a yellow `Scan` activity label while keeping the green `Active`/`Passive` mode label visible.

## v2.0.0

### Firmware

- Added Bluetooth Low Energy scanner mode alongside the WiFi analyzer.
- Added passive and active BLE scan modes.
- Added a Bluetooth-mode control for scan mode:
  - Tap both buttons together to toggle passive/active BLE scanning.
  - Hold both buttons to switch between WiFi and Bluetooth modes.
- Added BLE scan mode text to the Bluetooth detail screen.
- Increased BLE device retention to 60 seconds so intermittent devices do not disappear immediately between advertisements.
- Preserved a previously seen BLE name when later packets from the same device omit the name.
- Added name-based BLE de-duplication for named devices that advertise with changing private addresses.
- Reduced display flicker by removing full-screen clears and redrawing only the header, body, or detail regions that changed.
- Reduced unnecessary display redraws for battery updates, scan status changes, and detail-view toggles.

### Workspace

- Cleared VS Code workspace extension recommendations.
- Added a workspace setting to ignore extension recommendation popups.

## v1.0.0

- Initial LilyGO T-Display C5 WiFi analyzer release.
