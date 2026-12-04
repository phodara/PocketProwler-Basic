<!-- Copyright (c) 2026 Paul Hodara. All rights reserved. -->

# Button Commands

The LilyGO T-Display C5 has two top buttons used by the firmware:

| Button | GPIO | Firmware name | Main action |
| --- | ---: | --- | --- |
| Upper button | 28 | `upper GPIO28` | Select the next item |
| Lower button | 0 | `lower GPIO0` | Cycle the current screen view |

Buttons are active-low: a pressed button reads `LOW`. After boot, the firmware
accepts input once both buttons are released and stable so a held boot/programming
button does not immediately trigger app navigation.

## Quick Reference

| Control | WiFi mode | Bluetooth mode | WiFi Security Audit |
| --- | --- | --- | --- |
| Tap upper | Select next access point | Select next BLE device | Select next menu item, advance to the next Deauth channel, or select the next hidden AP |
| Hold upper | Select next access point on release | Select next BLE device on release | Toggle Sweep and Locked after 700 ms in the Deauth monitor and Hidden SSID reveal |
| Tap lower | Cycle RSSI history, BSSID detail, full AP list | Cycle RSSI history, address detail, manufacturer data, full BLE list | Open the selection or return to the menu |
| Hold and release lower | Cycle current view | Toggle passive/active BLE scan | Open the selection or return to the menu |
| Tap both together | Open WiFi Security Audit | Open WiFi Security Audit | Return to the previous scanner |
| Hold both together | Switch to Bluetooth mode | Switch to WiFi mode | Return to the previous scanner |

The selected item wraps to the first row after reaching the end of the list.

## WiFi Mode

WiFi mode is the default startup mode. The header says `Wifi`.

### Select Access Points

Tap the upper button to move the highlight to the next access point.

If the selected access point is near the bottom of the visible table, the list
scrolls to keep the selected row visible. When the selection reaches the last
scanned access point, the next upper-button tap wraps back to the first access
point.

Changing the selected access point clears the RSSI history graph for the previous
selection so the graph can refill for the newly selected BSSID.

### Cycle WiFi Views

Tap the lower button to cycle through the WiFi detail views:

| Step | View | What it shows |
| ---: | --- | --- |
| 1 | RSSI history | Short AP list plus RSSI graph for the selected access point |
| 2 | BSSID detail | Selected SSID, full BSSID/MAC, vendor/OUI hint, detailed security, hidden flag, band, channel, same-channel BSSID count, RSSI, and signal percentage. See `docs/wifi-security-labels.md` and `docs/wifi-vendor-lookup.md` for label meanings. |
| 3 | Full AP list | Full-screen list of scanned access points |

After the full AP list, the next lower-button tap returns to RSSI history.

### Switch To Bluetooth Mode

Hold both buttons together for about 700 ms. The firmware stops the current WiFi
scan state if needed, switches to Bluetooth mode, redraws the screen, and starts
a BLE scan if one is not already running.

## Bluetooth Mode

Bluetooth mode scans nearby BLE advertisements. The header says `BLE` and
shows the BLE scan mode as `Passive` or `Active`.

### Select BLE Devices

Tap the upper button to move the highlight to the next detected BLE device.

The selected device wraps back to the first device after the last detected device.
Changing the selected BLE device clears the BLE RSSI history graph so it can
refill for the new selection.

### Cycle Bluetooth Views

Tap the lower button to cycle through the Bluetooth detail views:

| Step | View | What it shows |
| ---: | --- | --- |
| 1 | RSSI history | Short BLE list plus RSSI graph for the selected device |
| 2 | Address detail | Selected BLE name, address type, full address, RSSI, signal percentage, last-seen age, connectable/beacon status, manufacturer/company hint, and service UUID hint |
| 3 | Manufacturer data | Selected BLE name, manufacturer/company hint, service UUID hint, and manufacturer data as wrapped hexadecimal text |
| 4 | Full BLE list | Full-screen list of detected BLE devices |

After the full BLE list, the next lower-button tap returns to RSSI history.

### Toggle Passive And Active BLE Scanning

Hold the lower button for at least 700 ms, then release it to toggle the BLE
scan mode.

- Passive mode listens for normal BLE advertisements.
- Active mode requests scan-response data, which can reveal names for some BLE
  devices.

When the scan mode changes, the firmware stops any scan in progress, redraws the
screen, and starts a new BLE scan using the selected mode.

### Switch Back To WiFi Mode

Hold both buttons together for about 700 ms. The firmware stops any BLE scan in
progress, switches back to WiFi mode, redraws the screen, and starts a WiFi scan
if there are no results yet or if the next scheduled WiFi scan is due.

## WiFi Security Audit

Press both buttons together and release one before they have been held together
for 700 ms. You can stagger the presses by up to three seconds if the first
button stays down until the second is pressed.

- **WiFi security** sorts the access points in the latest scan into four groups:
  open, weak, WPA2, and WPA3/PMF. These groups use the reported authentication
  mode. The firmware does not verify PMF on individual client connections.
- **WiFi channel survey** shows the channel with the most observed access points
  in each band. This is a count of access points, not a measure of traffic.
- **Deauth monitor** is a passive detector. When opened, it listens for 802.11
  deauthentication and disassociation management frames and reports how many it
  hears, the rate per second, and the loudest source MACs. Each listed source
  also shows three clues for interpreting the activity:
    - `r<n>` — the 802.11 reason code from the latest frame. Codes like 4
      (inactivity) are routine; a flood often uses 7 or 1.
    - `B` or `u` indicates a broadcast or unicast destination, respectively.
    - The signal comparison shows `REAL` when the signal is within 15 dB of the
      scanned AP, `SPOOF` when it differs by more than 15 dB, `NEW` when the
      source is absent from the latest scan, or `?` when no scan is available.
      Signal strength alone cannot identify a transmitter.
- **Rogue AP check** flags SSIDs that are advertised by more than one BSSID and,
  within those, the ones whose BSSIDs disagree on security. A duplicate SSID on
  its own is often legitimate (mesh or band steering), so it is only counted. A
  security mismatch is the stronger evil-twin signal, and an open BSSID sitting
  alongside a secured one for the same name is flagged `OPEN!`. It uses the last
  scan only and never transmits.
- **Hidden SSID reveal** lists the hidden access points from the last scan and
  passively listens for their real names. A hidden AP leaves the name out of its
  beacons, but the name is still sent when a client joins the network
  (association or reassociation request), when the AP answers a client that
  asks for it by name (probe response), or when a client probes that BSSID
  directly. The tool never transmits and never disconnects clients to force a
  reconnect, so a name only appears when a client connects or probes while it
  is listening. Revealed names also show in the WiFi list in brackets, for
  example `[MyNetwork]`.

The WiFi security, channel survey, and rogue AP tools reuse results already
collected by the WiFi scanner, and a scan in progress can finish while the menu
is open. The deauth monitor instead
takes over the radio. While it is open, the normal WiFi scan pauses and the
monitor hops across the 2.4 and 5 GHz channels the driver accepts for the current
country settings, including eligible DFS channels. Each channel gets about
250 ms of listening time. The header shows the current band and channel. Press
both buttons again to return to the scanner you were using.

Because a single radio can only sit on one channel at a time, covering both
bands means a longer sweep, so a very short burst on a channel it is not
currently parked on can be missed. A 36-channel sweep takes about nine seconds.
On WPA3 / 802.11w (Protected Management Frames) networks,
spoofed deauth frames are rejected by clients; the monitor still shows them in
the air, but they will not actually disconnect anyone.

### Deauth Monitor Controls

- **Tap upper** to select the next available channel in the current mode.
  **Sweep** resumes automatic hopping one second after the most recent tap.
  **Locked** listens continuously on the new channel. The list wraps at the end.
- **Hold upper for about 700 ms** to toggle **Sweep** and **Locked** while the
  button is still down. Pressing upper pauses the sweep on the channel shown
  when you pressed it. Opening the monitor starts a new sweep.
- **Tap lower** opens the highlighted tool, or returns to the menu (which stops
  the monitor and resumes normal scanning).
- Counts and the top source list cover the current session and update about
  twice a second. The counts turn red when the monitor sees a deauthentication
  or disassociation frame.
- The channel beside each source MAC is where that source's latest frame was
  heard. The line above the counts shows the radio's current listening channel.

### Hidden SSID Reveal Controls

- Opening the tool waits for any WiFi scan in progress to finish, then targets
  that scan's hidden access points.
- Each row shows the last three bytes of the BSSID, the channel, the signal
  strength in dBm (for example `-69`), and the name. The signal starts at the
  value from the last scan and updates whenever the AP is heard. See
  `docs/rssi-reference.md` for what the numbers mean. An unnamed AP shows `?`,
  or `? len N` when its beacon gives away the name's length (N characters).
  When a name is found, it replaces the `?` and the row turns green. Unnamed
  rows on the channel the radio is listening to are yellow.
- The status line shows the mode, the band and channel, and how many APs are
  named, for example `Sweep 2G ch 11   named 0/4`. **Sweep** does not visit
  every channel. It only visits the channels that still have an unnamed AP,
  about 2 seconds each. For example, hidden APs on channels 11, 149, and 104
  are visited in turn, about every 6 seconds. **Discover** appears when every listed AP is named or none are
  known: the radio then sweeps every channel about every 250 ms, looking for
  hidden beacons, and adds any new hidden APs it hears. **Locked** stays on the
  selected AP's channel, which gives the best chance of catching a client
  joining.
- **Tap upper** to select the next hidden AP. When Locked, the radio moves to
  that AP's channel.
- **Hold upper for about 700 ms** to toggle **Sweep** and **Locked** on the
  selected AP's channel.
- **Tap lower** to return to the menu. This stops listening and resumes normal
  scanning. Names learned so far are kept until the device restarts.
- Names come from clients joining or probing, and you need to hear those
  clients too. Weak (low RSSI) APs are therefore the slowest to reveal, and
  moving closer helps.

### Hidden SSID Reveal Serial Output

Run `pio device monitor` from the project folder (115200 baud). The board may
restart when the monitor connects, which clears learned names, so start the
monitor before opening the tool. Close the monitor before uploading firmware.

- Opening the tool prints `Hidden SSID reveal started (passive): N hidden APs
  from last scan`, or `Hidden SSID reveal failed to start` if the radio could
  not enter listening mode.
- Nothing is printed while it listens. Channel changes and hidden APs found
  from beacons only show on the screen, so a quiet monitor is normal.
- Each new name prints a line like
  `Hidden SSID revealed: 3E:AA:8E:AF:7C:C2 ch 11 "MyNetwork" via probe response`.
- Leaving the tool prints `Hidden SSID reveal stopped`.
- The normal scan table stops printing while you are in WiFi Security Audit and
  returns once you are back in WiFi mode.

## Timing Notes

- Each button must be stable for about 25 ms to register a press or release.
- A both-button hold is detected after about 700 ms.
- Single-button actions register on release. After a two-button gesture, release
  both buttons before starting the next gesture.
