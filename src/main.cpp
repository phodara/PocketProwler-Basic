// Copyright (c) 2026 Paul Hodara. All rights reserved.

#include <Arduino.h>
#include <LovyanGFX.hpp>
#include <NimBLEDevice.h>
#include <Preferences.h>
#include <WiFi.h>
#include <Wire.h>
#include <driver/gpio.h>
#include <esp_wifi.h>

#include "axp2602.h"
#include "pin_config.h"

class TDisplayC5 : public lgfx::LGFX_Device {
  lgfx::Panel_ST7789 panel;
  lgfx::Bus_SPI bus;

public:
  TDisplayC5()
  {
    {
      auto cfg = bus.config();
      cfg.spi_host = SPI2_HOST;
      cfg.spi_mode = 0;
      cfg.freq_write = 40000000;
      cfg.freq_read = 16000000;
      cfg.spi_3wire = false;
      cfg.use_lock = true;
      cfg.dma_channel = SPI_DMA_CH_AUTO;
      cfg.pin_sclk = LCD_SCK;
      cfg.pin_mosi = LCD_MOSI;
      cfg.pin_miso = -1;
      cfg.pin_dc = LCD_DC;
      bus.config(cfg);
      panel.setBus(&bus);
    }

    {
      auto cfg = panel.config();
      cfg.pin_cs = LCD_CS;
      cfg.pin_rst = LCD_RST;
      cfg.pin_busy = -1;
      cfg.panel_width = LCD_WIDTH;
      cfg.panel_height = LCD_HEIGHT;
      cfg.memory_width = 240;
      cfg.memory_height = 320;
      cfg.offset_x = 35;
      cfg.offset_y = 0;
      cfg.offset_rotation = 0;
      cfg.dummy_read_pixel = 8;
      cfg.dummy_read_bits = 1;
      cfg.readable = false;
      cfg.invert = true;
      cfg.rgb_order = false;
      cfg.dlen_16bit = false;
      cfg.bus_shared = false;
      panel.config(cfg);
    }

    setPanel(&panel);
  }
};

struct NetworkInfo {
  String ssid;
  String bssid;
  int32_t rssi = -127;
  int32_t channel = 0;
  wifi_auth_mode_t auth = WIFI_AUTH_OPEN;
  bool hidden = false;
  uint8_t mac[6] = {0};
  String revealedSsid;  // learned by the Hidden SSID reveal tool, empty if unknown
};

struct ButtonState {
  uint8_t pin = 0;
  const char *label = "";
  bool rawPressed = false;
  bool stablePressed = false;
  uint32_t changedAtMs = 0;
  uint32_t pressedAtMs = 0;
};

struct BleDeviceInfo {
  String name;
  String address;
  String manufacturerDataHex;
  String serviceUuid;
  int32_t rssi = -127;
  uint32_t lastSeenMs = 0;
  uint16_t manufacturerCompanyId = 0;
  uint16_t manufacturerDataBytes = 0;
  uint8_t serviceUuidCount = 0;
  uint8_t addressType = 0;
  bool hasManufacturerCompanyId = false;
  bool connectable = false;
};

struct BleCompanyName {
  uint16_t id;
  const char *name;
};

enum class AppMode {
  Wifi,
  Bluetooth,
  WifiAudit,
};

enum class ButtonChord {
  Idle,
  Together,
  WaitForRelease,
};

// A source MAC seen transmitting deauth or disassociation frames. The deauth
// monitor is a passive detector: it only listens and counts.
struct DeauthOffender {
  uint8_t mac[6] = {0};
  uint32_t count = 0;
  int8_t rssi = 0;
  uint8_t channel = 0;
  bool disassoc = false;
  uint16_t lastReason = 0;   // 802.11 reason code from the most recent frame
  bool sawBroadcast = false; // true if any frame from this source targeted FF:FF:FF:FF:FF:FF
};

// Which kind of frame revealed a hidden SSID. Higher values are more
// trustworthy and replace a name learned from a lower one.
enum HiddenSource : uint8_t {
  HIDDEN_SOURCE_NONE = 0,
  HIDDEN_SOURCE_PROBE_REQ = 1,   // a client asked this BSSID for the name
  HIDDEN_SOURCE_ASSOC_REQ = 2,   // a client joined (or rejoined) this BSSID by name
  HIDDEN_SOURCE_PROBE_RESP = 3,  // the AP itself answered with the name
};

// An access point that beacons with a blank SSID. The Hidden SSID reveal tool
// fills in the name when the AP or one of its clients sends it in another
// management frame. It only listens; it never transmits.
struct HiddenTarget {
  uint8_t bssid[6] = {0};
  uint8_t channel = 0;
  int8_t rssi = -127;
  uint8_t ssidLen = 0;      // revealed SSID length, 0 until a frame carries the name
  uint8_t lengthHint = 0;   // SSID length from a zero-filled beacon, 0 if the beacon SSID is empty
  uint8_t source = HIDDEN_SOURCE_NONE;
  bool reported = false;    // the main loop has logged and applied this name
  char ssid[33] = {0};
};

enum class WifiDetailMode {
  History,
  Bssid,
  List,
};

enum class BleDetailMode {
  History,
  Address,
  MfgData,
  List,
};

TDisplayC5 tft;
AXP2602 pmu(AXP2602_I2C_ADDR_DEFAULT, Wire);
Preferences batteryPrefs;

static constexpr uint8_t MAX_NETWORKS = 24;
static constexpr uint8_t MAX_BLE_DEVICES = 32;
static constexpr uint8_t HISTORY_SAMPLES = 40;
static constexpr uint32_t SCAN_INTERVAL_MS = 10000;
static constexpr uint32_t WIFI_SCAN_CHANNEL_MS = 200;
static constexpr uint32_t BLE_SCAN_INTERVAL_MS = 5000;
static constexpr uint32_t BLE_SCAN_DURATION_MS = 3000;
static constexpr uint32_t BLE_STALE_MS = 60000;
static constexpr uint32_t BLE_HISTORY_INTERVAL_MS = 700;
static constexpr uint32_t BOOT_SCREEN_MS = 1000;
static constexpr uint32_t BUTTON_DEBOUNCE_MS = 25;
static constexpr uint32_t MODE_HOLD_MS = 700;
static constexpr uint32_t CHORD_WINDOW_MS = 3000;
static constexpr const char *AUDIT_TOOLS[] = {
  "WiFi security", "WiFi channel survey", "Deauth monitor", "Rogue AP check", "Hidden SSID reveal",
};
static constexpr int AUDIT_TOOL_COUNT = sizeof(AUDIT_TOOLS) / sizeof(AUDIT_TOOLS[0]);
static constexpr int AUDIT_TOOL_DEAUTH = 2;
static constexpr int AUDIT_TOOL_ROGUE = 3;
static constexpr int AUDIT_TOOL_HIDDEN = 4;
// Ordered by wifi_5g_channel_bit_t, whose first channel is at bit 1.
static constexpr uint8_t DEAUTH_5G_CHANNELS[] = {
  36, 40, 44, 48, 52, 56, 60, 64,
  100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
  149, 153, 157, 161, 165, 169, 173, 177,
};
static constexpr int DEAUTH_MAX_2G_CHANNEL = 14;
static constexpr int DEAUTH_MAX_OFFENDERS = 8;
static constexpr uint32_t DEAUTH_HOP_MS = 250;
// If a deauth source claims a BSSID we also see beaconing, but its signal
// differs from that beacon by more than this many dB, it is likely a different
// (spoofing) transmitter rather than the real AP.
static constexpr int DEAUTH_SPOOF_RSSI_DELTA = 15;
static constexpr uint32_t DEAUTH_MANUAL_DWELL_MS = 1000;
static constexpr uint32_t DEAUTH_DRAW_MS = 500;
static constexpr int HIDDEN_MAX_TARGETS = 16;
static constexpr int HIDDEN_VISIBLE_ROWS = 4;
// Sweep dwell on each channel that still has an unnamed hidden AP. Names only
// appear when a client joins or probes, so longer dwells catch more of them.
static constexpr uint32_t HIDDEN_TARGET_DWELL_MS = 2000;
static constexpr uint32_t BATTERY_INTERVAL_MS = 5000;
static constexpr uint32_t BATTERY_STORE_INTERVAL_MS = 300000;
static constexpr uint8_t BATTERY_SAMPLE_COUNT = 5;
static constexpr uint32_t BATTERY_SAMPLE_DELAY_MS = 12;
static constexpr int BATTERY_BOOT_REUSE_TOLERANCE = 4;
static constexpr float BATTERY_CHARGE_ON_CURRENT_A = 0.04f;
static constexpr float BATTERY_CHARGE_OFF_CURRENT_A = 0.005f;
static constexpr float BATTERY_FULL_VOLTAGE = 4.18f;
static constexpr int HEADER_WIFI_SCAN_X = 48;
static constexpr int HEADER_WIFI_BATTERY_X = 98;
static constexpr int HEADER_BLE_SCAN_MODE_X = 160;
static constexpr const char *APP_NAME = "PocketProwler";
static constexpr const char *APP_VERSION = "2.4.1";
static constexpr const char *APP_COPYRIGHT = "Copyright (c) 2026 Paul Hodara";
static constexpr BleCompanyName BLE_COMPANY_NAMES[] = {
  {0x0000, "Ericsson"},
  {0x0001, "Nokia"},
  {0x0002, "Intel"},
  {0x0006, "Microsoft"},
  {0x0008, "Motorola"},
  {0x0009, "Infineon"},
  {0x000A, "Qualcomm"},
  {0x000D, "TI"},
  {0x000F, "Broadcom"},
  {0x001D, "Qualcomm"},
  {0x0025, "NXP"},
  {0x0030, "STMicro"},
  {0x0036, "Renesas"},
  {0x003A, "Panasonic"},
  {0x0046, "MediaTek"},
  {0x004C, "Apple"},
  {0x0055, "Plantronics"},
  {0x0057, "Harman"},
  {0x0059, "Nordic"},
  {0x005A, "EM Micro"},
  {0x005C, "Belkin"},
  {0x005D, "Realtek"},
  {0x0065, "HP"},
  {0x0067, "GN Hearing"},
  {0x0068, "GM"},
  {0x006B, "Polar"},
  {0x0075, "Samsung"},
  {0x0077, "Laird"},
  {0x0078, "Nike"},
  {0x0087, "Garmin"},
  {0x0089, "GN Hearing"},
  {0x0094, "Airoha"},
  {0x009E, "Bose"},
  {0x009F, "Suunto"},
  {0x00B9, "JCI"},
  {0x00C3, "adidas"},
  {0x00C4, "LG"},
  {0x00CC, "Beats"},
  {0x00CD, "Microchip"},
  {0x00D0, "Dexcom"},
  {0x00D1, "Polar"},
  {0x00D2, "Renesas"},
  {0x00D7, "Qualcomm"},
  {0x00D8, "Qualcomm"},
  {0x00E0, "Google"},
  {0x0103, "B&O"},
  {0x0107, "Demant"},
  {0x010E, "Audi"},
  {0x011A, "Qualcomm"},
  {0x011F, "VW"},
  {0x0120, "Porsche"},
  {0x0124, "HID"},
  {0x012D, "Sony"},
  {0x012E, "ASSA"},
  {0x0131, "Cypress"},
  {0x013B, "Allegion"},
  {0x014B, "MasterLock"},
  {0x0154, "Pebble"},
  {0x0155, "Netatmo"},
  {0x0157, "Huami"},
  {0x015D, "Estimote"},
  {0x015E, "Unikey"},
  {0x0164, "Yeelink"},
  {0x0165, "Milwaukee"},
  {0x0170, "Roche"},
  {0x0171, "Amazon"},
  {0x0178, "Casio"},
  {0x017C, "Mercedes"},
  {0x018E, "Google"},
  {0x01AB, "Meta"},
  {0x01D1, "August"},
  {0x01DA, "Logitech"},
  {0x01DD, "Philips"},
  {0x022B, "Tesla"},
  {0x027D, "Huawei"},
  {0x0282, "Sonova"},
  {0x0295, "Sivantos"},
  {0x02A6, "Bosch"},
  {0x02C5, "Lenovo"},
  {0x02DE, "Samsung"},
  {0x02E5, "Espressif"},
  {0x02F2, "GoPro"},
  {0x038F, "Xiaomi"},
  {0x03FF, "Withings"},
  {0x041E, "Dell"},
  {0x0494, "Sennheiser"},
  {0x0499, "Ruuvi"},
  {0x0526, "Honeywell"},
  {0x058E, "Meta"},
  {0x060F, "Signify"},
  {0x067C, "Tile"},
  {0x0723, "Ford"},
  {0x0977, "Toyota"},
  {0x0A2A, "Yamaha"},
  {0x0BA3, "Sonova"},
  {0x0BDE, "Yale"},
  {0x0CC2, "Anker"},
  {0x0EC5, "Alibaba"},
  {0x0FA6, "Ugreen"},
  {0x1040, "RaspberryPi"},
};

static NetworkInfo networks[MAX_NETWORKS];
static BleDeviceInfo bleDevices[MAX_BLE_DEVICES];
static ButtonState upperButton = {BUTTON_BOOT, "upper GPIO28"};
static ButtonState lowerButton = {BUTTON_PIN, "lower GPIO0"};
static int32_t rssiHistory[HISTORY_SAMPLES];
static int32_t bleRssiHistory[HISTORY_SAMPLES];
static uint8_t historyCount = 0;
static uint8_t bleHistoryCount = 0;
static String trackedBssid;
static String trackedBleAddress;
static AppMode appMode = AppMode::Wifi;
static AppMode previousScannerMode = AppMode::Wifi;
static int selectedAuditTool = 0;
static bool auditToolOpen = false;
static bool deauthMonitorActive = false;
// All of the counters below are shared with the promiscuous callback and are
// only ever touched inside the deauthMux critical section.
static portMUX_TYPE deauthMux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t deauthTotal = 0;
static uint32_t disassocTotal = 0;
static DeauthOffender deauthOffenders[DEAUTH_MAX_OFFENDERS];
static int deauthOffenderCount = 0;
static uint8_t deauthChannels[DEAUTH_MAX_2G_CHANNEL + sizeof(DEAUTH_5G_CHANNELS)];
static int deauthChannelCount = 0;
static int deauthChannelIndex = 0;
static int deauthDisplayedChannelIndex = -1;
static uint8_t deauthListeningChannel = 0;
static bool deauthChannelLocked = false;
static uint32_t deauthHopAtMs = 0;
static uint32_t deauthDrawAtMs = 0;
static uint32_t deauthRateAtMs = 0;
static uint32_t deauthRateBaseCount = 0;
static uint32_t deauthLastRate = 0;
static bool hiddenRevealActive = false;
// hiddenTargets and hiddenTargetCount are shared with the promiscuous callback
// and are only ever touched inside the hiddenMux critical section.
static portMUX_TYPE hiddenMux = portMUX_INITIALIZER_UNLOCKED;
static HiddenTarget hiddenTargets[HIDDEN_MAX_TARGETS];
static int hiddenTargetCount = 0;
static int selectedHiddenTarget = 0;
static uint8_t hiddenListeningChannel = 0;
static bool hiddenChannelLocked = false;
static bool hiddenDiscovering = false;
static int hiddenDiscoverIndex = 0;
static uint32_t hiddenHopAtMs = 0;
static uint32_t hiddenDrawAtMs = 0;
static int networkCount = 0;
static int bleDeviceCount = 0;
static int selectedNetwork = 0;
static int selectedBleDevice = 0;
static bool scanning = false;
static bool bleScanning = false;
static bool bleActiveScan = false;
static bool buttonsArmed = false;
static WifiDetailMode wifiDetailMode = WifiDetailMode::History;
static BleDetailMode bleDetailMode = BleDetailMode::History;
static ButtonChord buttonChord = ButtonChord::Idle;
static bool pmuReady = false;
static uint32_t lastScanMs = 0;
static uint32_t lastBleScanMs = 0;
static uint32_t lastBleHistoryMs = 0;
static uint32_t bothButtonsPressedAtMs = 0;
static uint32_t buttonsArmAtMs = 0;
static uint32_t lastBatteryMs = 0;
static uint32_t lastBatteryStoreMs = 0;
static uint32_t nextWifiScanMs = 0;
static uint32_t scanCount = 0;
static uint32_t bleScanCount = 0;
static float batteryVoltage = 0.0f;
static float batteryCurrent = 0.0f;
static int batteryPercent = -1;
static int lastStoredBatteryPercent = -1;
static int storedBatteryPercent = -1;
static bool batteryCharging = false;
static bool batteryPrefsReady = false;

void drawAnalyzer();
void drawBootScreen();
void drawCurrentScreen();
void drawCurrentHeader();
void drawCurrentBody();
void refreshDeauthMonitor();
void refreshHiddenReveal();
String formatMac(const uint8_t *mac);
void startWifiScan();
void startBleScan();

NimBLEScan *bleScan = nullptr;

int visibleRowCount()
{
  return min(networkCount, 2);
}

int detailPanelY()
{
  return 34 + (max(1, visibleRowCount()) * 22);
}

bool timeReached(uint32_t deadlineMs)
{
  return static_cast<int32_t>(millis() - deadlineMs) >= 0;
}

void scheduleNextWifiScan()
{
  nextWifiScanMs = millis() + SCAN_INTERVAL_MS;
}

void clearHistory()
{
  historyCount = 0;
  trackedBssid = networkCount > 0 ? networks[selectedNetwork].bssid : "";
}

void appendHistory(int32_t rssi)
{
  if (historyCount < HISTORY_SAMPLES) {
    rssiHistory[historyCount] = rssi;
    historyCount++;
    return;
  }

  for (uint8_t i = 1; i < HISTORY_SAMPLES; i++) {
    rssiHistory[i - 1] = rssiHistory[i];
  }
  rssiHistory[HISTORY_SAMPLES - 1] = rssi;
}

void clearBleHistory()
{
  bleHistoryCount = 0;
  trackedBleAddress = bleDeviceCount > 0 ? bleDevices[selectedBleDevice].address : "";
}

void appendBleHistory(int32_t rssi)
{
  const uint32_t now = millis();
  if (now - lastBleHistoryMs < BLE_HISTORY_INTERVAL_MS) {
    return;
  }

  lastBleHistoryMs = now;
  if (bleHistoryCount < HISTORY_SAMPLES) {
    bleRssiHistory[bleHistoryCount] = rssi;
    bleHistoryCount++;
    return;
  }

  for (uint8_t i = 1; i < HISTORY_SAMPLES; i++) {
    bleRssiHistory[i - 1] = bleRssiHistory[i];
  }
  bleRssiHistory[HISTORY_SAMPLES - 1] = rssi;
}

String displayBleName(const BleDeviceInfo &device)
{
  if (device.name.length() > 0) {
    return device.name;
  }

  if (device.address.length() >= 5) {
    return "BLE " + device.address.substring(device.address.length() - 5);
  }

  return "<unnamed>";
}

const char *bleScanModeLabel()
{
  return bleActiveScan ? "active" : "passive";
}

const char *bleAddressTypeLabel(uint8_t addressType)
{
  switch (addressType) {
    case 0:
      return "public";
    case 1:
      return "random";
    case 2:
      return "pub-id";
    case 3:
      return "rnd-id";
    default:
      return "addr";
  }
}

String compactBleUuid(const String &uuid)
{
  if (uuid.length() <= 8) {
    return uuid;
  }

  return uuid.substring(0, 8);
}

String bytesToHex(const std::string &data)
{
  static constexpr char HEX_DIGITS[] = "0123456789ABCDEF";
  String hex;
  hex.reserve(data.length() * 2);
  for (size_t i = 0; i < data.length(); i++) {
    const uint8_t value = static_cast<uint8_t>(data[i]);
    hex += HEX_DIGITS[value >> 4];
    hex += HEX_DIGITS[value & 0x0F];
  }
  return hex;
}

String formatCompanyId(uint16_t companyId)
{
  char label[7];
  snprintf(label, sizeof(label), "0x%04X", companyId);
  return String(label);
}

const char *lookupBleCompanyName(uint16_t companyId)
{
  for (const BleCompanyName &company : BLE_COMPANY_NAMES) {
    if (company.id == companyId) {
      return company.name;
    }
  }

  return nullptr;
}

String bleManufacturerLabel(const BleDeviceInfo &device)
{
  if (device.manufacturerDataBytes == 0) {
    return "--";
  }

  if (!device.hasManufacturerCompanyId) {
    return "data";
  }

  const char *companyName = lookupBleCompanyName(device.manufacturerCompanyId);
  if (companyName) {
    return companyName;
  }

  return formatCompanyId(device.manufacturerCompanyId);
}

String bleAdvertisementSummary(const BleDeviceInfo &device)
{
  String summary = "ADV";
  summary += " MFG ";
  summary += bleManufacturerLabel(device);
  if (device.manufacturerDataBytes > 0) {
    summary += " " + String(device.manufacturerDataBytes) + "B";
  }
  summary += " SVC ";
  if (device.serviceUuidCount > 0) {
    summary += compactBleUuid(device.serviceUuid);
    if (device.serviceUuidCount > 1) {
      summary += "+" + String(device.serviceUuidCount - 1);
    }
  } else {
    summary += "--";
  }
  return summary;
}

void sortBleDevices()
{
  for (int i = 0; i < bleDeviceCount - 1; i++) {
    for (int j = i + 1; j < bleDeviceCount; j++) {
      if (bleDevices[j].rssi > bleDevices[i].rssi) {
        BleDeviceInfo temp = bleDevices[i];
        bleDevices[i] = bleDevices[j];
        bleDevices[j] = temp;
      }
    }
  }
}

void pruneBleDevices()
{
  const uint32_t now = millis();
  for (int i = 0; i < bleDeviceCount;) {
    if (now - bleDevices[i].lastSeenMs > BLE_STALE_MS) {
      for (int j = i + 1; j < bleDeviceCount; j++) {
        bleDevices[j - 1] = bleDevices[j];
      }
      bleDeviceCount--;
      continue;
    }
    i++;
  }

  if (selectedBleDevice >= bleDeviceCount) {
    selectedBleDevice = 0;
  }
}

void updateBleDevice(const String &address,
                     const String &name,
                     int32_t rssi,
                     bool connectable,
                     uint8_t addressType,
                     bool hasManufacturerCompanyId,
                     uint16_t manufacturerCompanyId,
                     uint16_t manufacturerDataBytes,
                     const String &manufacturerDataHex,
                     uint8_t serviceUuidCount,
                     const String &serviceUuid)
{
  const uint32_t now = millis();
  String selectedAddress = bleDeviceCount > 0 ? bleDevices[selectedBleDevice].address : trackedBleAddress;
  int index = -1;
  for (int i = 0; i < bleDeviceCount; i++) {
    if (bleDevices[i].address == address) {
      index = i;
      break;
    }
  }

  if (index < 0 && name.length() > 0) {
    for (int i = 0; i < bleDeviceCount; i++) {
      if (bleDevices[i].name == name) {
        index = i;
        break;
      }
    }
  }

  if (index < 0) {
    if (bleDeviceCount < MAX_BLE_DEVICES) {
      index = bleDeviceCount++;
    } else {
      index = bleDeviceCount - 1;
    }
  }

  bleDevices[index].address = address;
  if (name.length() > 0 || bleDevices[index].name.length() == 0) {
    bleDevices[index].name = name;
  }
  bleDevices[index].rssi = rssi;
  bleDevices[index].lastSeenMs = now;
  bleDevices[index].connectable = connectable;
  bleDevices[index].addressType = addressType;
  bleDevices[index].hasManufacturerCompanyId = hasManufacturerCompanyId;
  bleDevices[index].manufacturerCompanyId = manufacturerCompanyId;
  bleDevices[index].manufacturerDataBytes = manufacturerDataBytes;
  bleDevices[index].manufacturerDataHex = manufacturerDataHex;
  bleDevices[index].serviceUuidCount = serviceUuidCount;
  bleDevices[index].serviceUuid = serviceUuid;

  sortBleDevices();

  if (selectedAddress.length() > 0) {
    for (int i = 0; i < bleDeviceCount; i++) {
      if (bleDevices[i].address == selectedAddress) {
        selectedBleDevice = i;
        break;
      }
    }
  }

  if (bleDeviceCount > 0 && trackedBleAddress.length() == 0) {
    trackedBleAddress = bleDevices[selectedBleDevice].address;
  }

  if (bleDeviceCount > 0 && bleDevices[selectedBleDevice].address == trackedBleAddress) {
    appendBleHistory(bleDevices[selectedBleDevice].rssi);
  }
}

class BleScanCallbacks : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice *device) override
  {
    String address = device->getAddress().toString().c_str();
    String name = device->haveName() ? device->getName().c_str() : "";
    bool hasManufacturerCompanyId = false;
    uint16_t manufacturerCompanyId = 0;
    uint16_t manufacturerDataBytes = 0;
    String manufacturerDataHex;
    const uint8_t manufacturerDataCount = device->getManufacturerDataCount();
    for (uint8_t i = 0; i < manufacturerDataCount; i++) {
      const std::string manufacturerData = device->getManufacturerData(i);
      if (!hasManufacturerCompanyId && manufacturerData.length() >= 2) {
        manufacturerCompanyId = static_cast<uint8_t>(manufacturerData[0]) |
                                (static_cast<uint16_t>(static_cast<uint8_t>(manufacturerData[1])) << 8);
        hasManufacturerCompanyId = true;
      }
      manufacturerDataBytes += manufacturerData.length();
      manufacturerDataHex += bytesToHex(manufacturerData);
    }

    const uint8_t serviceUuidCount = device->getServiceUUIDCount();
    String serviceUuid = serviceUuidCount > 0 ? device->getServiceUUID(0).toString().c_str() : "";
    updateBleDevice(address,
                    name,
                    device->getRSSI(),
                    device->isConnectable(),
                    device->getAddressType(),
                    hasManufacturerCompanyId,
                    manufacturerCompanyId,
                    manufacturerDataBytes,
                    manufacturerDataHex,
                    serviceUuidCount,
                    serviceUuid);
  }

  void onScanEnd(const NimBLEScanResults &results, int reason) override
  {
    (void)results;
    (void)reason;
    bleScanning = false;
    lastBleScanMs = millis();
    bleScanCount++;
    pruneBleDevices();
    Serial.printf("BLE scan %lu complete: %d devices\n",
                  static_cast<unsigned long>(bleScanCount),
                  bleDeviceCount);
    if (appMode == AppMode::Bluetooth) {
      drawCurrentScreen();
    }
  }
};

static BleScanCallbacks bleCallbacks;

int graphYForRssi(int32_t rssi, int graphTop, int graphHeight)
{
  const int clamped = constrain(rssi, -95, -35);
  return map(clamped, -95, -35, graphTop + graphHeight - 1, graphTop);
}

uint16_t rssiColor(int32_t rssi)
{
  if (rssi >= -55) {
    return TFT_GREEN;
  }
  if (rssi >= -68) {
    return TFT_YELLOW;
  }
  if (rssi >= -78) {
    return TFT_ORANGE;
  }
  return TFT_RED;
}

int signalPercent(int32_t rssi)
{
  if (rssi <= -95) {
    return 0;
  }
  if (rssi >= -35) {
    return 100;
  }
  return map(rssi, -95, -35, 0, 100);
}

String batteryLabel()
{
  if (!pmuReady || batteryPercent < 0) {
    return "BAT --% --.--V";
  }

  return "BAT " + String(batteryPercent) + "% " + String(batteryVoltage, 2) + "V";
}

void readBatterySample(float &voltage, float &current, uint8_t &soc)
{
  uint8_t socSamples[BATTERY_SAMPLE_COUNT];
  float voltageSum = 0.0f;
  float currentSum = 0.0f;

  for (uint8_t i = 0; i < BATTERY_SAMPLE_COUNT; i++) {
    voltageSum += pmu.getBatteryVoltage();
    currentSum += pmu.getBatteryCurrent();
    socSamples[i] = pmu.getSOC();
    if (i + 1 < BATTERY_SAMPLE_COUNT) {
      delay(BATTERY_SAMPLE_DELAY_MS);
    }
  }

  for (uint8_t i = 1; i < BATTERY_SAMPLE_COUNT; i++) {
    const uint8_t value = socSamples[i];
    int j = i - 1;
    while (j >= 0 && socSamples[j] > value) {
      socSamples[j + 1] = socSamples[j];
      j--;
    }
    socSamples[j + 1] = value;
  }

  voltage = voltageSum / BATTERY_SAMPLE_COUNT;
  current = currentSum / BATTERY_SAMPLE_COUNT;
  soc = socSamples[BATTERY_SAMPLE_COUNT / 2];
}

int estimateBatteryPercentFromVoltage(float voltage)
{
  if (voltage >= BATTERY_FULL_VOLTAGE) return 100;
  if (voltage >= 4.10f) return map(static_cast<int>(voltage * 1000), 4100, 4180, 90, 100);
  if (voltage >= 3.98f) return map(static_cast<int>(voltage * 1000), 3980, 4100, 75, 90);
  if (voltage >= 3.85f) return map(static_cast<int>(voltage * 1000), 3850, 3980, 55, 75);
  if (voltage >= 3.75f) return map(static_cast<int>(voltage * 1000), 3750, 3850, 35, 55);
  if (voltage >= 3.65f) return map(static_cast<int>(voltage * 1000), 3650, 3750, 20, 35);
  if (voltage >= 3.50f) return map(static_cast<int>(voltage * 1000), 3500, 3650, 8, 20);
  if (voltage >= 3.30f) return map(static_cast<int>(voltage * 1000), 3300, 3500, 0, 8);
  return 0;
}

int normalizeBatteryPercent(uint8_t rawSoc, float voltage, bool charging)
{
  int percent = constrain(static_cast<int>(rawSoc), 0, 100);

  if (percent >= 99 || (voltage >= BATTERY_FULL_VOLTAGE && percent >= 95)) {
    return 100;
  }

  if (percent == 0 && voltage > 3.50f) {
    percent = estimateBatteryPercentFromVoltage(voltage);
  }

  if (charging && voltage >= 4.15f && percent >= 96) {
    return 100;
  }

  return percent;
}

bool chargingStateFromCurrent(float current)
{
  if (batteryCharging) {
    return current > BATTERY_CHARGE_OFF_CURRENT_A;
  }
  return current > BATTERY_CHARGE_ON_CURRENT_A;
}

int stabilizeBatteryPercent(int candidatePercent, bool charging)
{
  if (candidatePercent == 100) {
    return 100;
  }

  if (batteryPercent < 0) {
    if (storedBatteryPercent >= 0 && abs(candidatePercent - storedBatteryPercent) <= BATTERY_BOOT_REUSE_TOLERANCE) {
      return storedBatteryPercent;
    }
    return candidatePercent;
  }

  if (batteryPercent == 100 && candidatePercent >= 96) {
    return 100;
  }

  const int delta = candidatePercent - batteryPercent;
  if (abs(delta) <= 1) {
    return batteryPercent;
  }

  if (charging && delta < 0 && abs(delta) <= 3) {
    return batteryPercent;
  }

  if (!charging && delta > 0 && delta <= 3) {
    return batteryPercent;
  }

  return candidatePercent;
}

void storeBatteryPercentIfNeeded()
{
  if (!batteryPrefsReady || batteryPercent < 0 || batteryPercent == lastStoredBatteryPercent) {
    return;
  }

  const uint32_t now = millis();
  if (lastStoredBatteryPercent >= 0 &&
      abs(batteryPercent - lastStoredBatteryPercent) < 5 &&
      now - lastBatteryStoreMs < BATTERY_STORE_INTERVAL_MS) {
    return;
  }

  batteryPrefs.putInt("pct", batteryPercent);
  lastStoredBatteryPercent = batteryPercent;
  lastBatteryStoreMs = now;
}

void updateBattery(bool forceRedraw = false)
{
  const uint32_t now = millis();
  if (!forceRedraw && now - lastBatteryMs < BATTERY_INTERVAL_MS) {
    return;
  }

  lastBatteryMs = now;
  if (!pmuReady) {
    return;
  }

  const int previousPercent = batteryPercent;
  const bool previousCharging = batteryCharging;

  uint8_t rawSoc = 0;
  readBatterySample(batteryVoltage, batteryCurrent, rawSoc);
  batteryCharging = chargingStateFromCurrent(batteryCurrent);
  batteryPercent = stabilizeBatteryPercent(normalizeBatteryPercent(rawSoc, batteryVoltage, batteryCharging), batteryCharging);
  storeBatteryPercentIfNeeded();

  if (forceRedraw) {
    return;
  }

  if (batteryPercent != previousPercent || batteryCharging != previousCharging) {
    drawCurrentHeader();
  }
}

void drawChargingBolt(int x, int y, uint16_t color, uint16_t bg)
{
  tft.fillRect(x, y, 9, 16, bg);
  tft.fillTriangle(x + 5, y, x, y + 8, x + 5, y + 8, color);
  tft.fillTriangle(x + 3, y + 7, x + 8, y + 7, x + 3, y + 15, color);
}

void drawBatteryStatus(int x, const String &label)
{
  tft.setTextColor(pmuReady ? TFT_GREEN : TFT_DARKGREY, TFT_NAVY);
  if (batteryCharging) {
    drawChargingBolt(x - 11, 6, TFT_YELLOW, TFT_NAVY);
  }
  tft.drawString(label, x, 6);
}

void drawBatteryStatus(int x)
{
  drawBatteryStatus(x, batteryLabel());
}

const char *bandLabel(int32_t channel)
{
  return channel > 14 ? "5G" : "2.4G";
}

const char *securityLabel(wifi_auth_mode_t auth)
{
  switch (auth) {
    case WIFI_AUTH_OPEN:
      return "OPEN";
    case WIFI_AUTH_WEP:
      return "WEP";
    case WIFI_AUTH_WPA_PSK:
      return "WPA";
    case WIFI_AUTH_WPA2_PSK:
      return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:
      return "WPA/WPA2";
    case WIFI_AUTH_WPA2_ENTERPRISE:
      return "WPA2-E";
    case WIFI_AUTH_WPA3_PSK:
      return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK:
      return "WPA2/3";
    default:
      return "SEC";
  }
}

const char *securityDetailLabel(wifi_auth_mode_t auth)
{
  switch (auth) {
    case WIFI_AUTH_WPA_PSK:
      return "WPA-PSK";
    case WIFI_AUTH_WPA2_PSK:
      return "WPA2-PSK";
    default:
      return securityLabel(auth);
  }
}

String displaySsid(const NetworkInfo &network)
{
  if (network.ssid.length() == 0) {
    if (network.revealedSsid.length() > 0) {
      return "[" + network.revealedSsid + "]";  // brackets mark a name learned while hidden
    }
    return network.hidden ? "<hidden>" : "<blank>";
  }
  return network.ssid;
}

String fitText(String text, size_t maxChars)
{
  if (text.length() <= maxChars) {
    return text;
  }
  return text.substring(0, maxChars - 1) + "~";
}

String bssidSuffix(const String &bssid)
{
  if (bssid.length() <= 8) {
    return bssid;
  }
  return bssid.substring(bssid.length() - 8);
}

int channelLoad(int32_t channel)
{
  int count = 0;
  for (int i = 0; i < networkCount; i++) {
    if (networks[i].channel == channel) {
      count++;
    }
  }
  return count;
}

// Promiscuous RX callback. Runs in the WiFi task, so it stays short, touches no
// display or heap, and guards shared counters with a spinlock. It only reads
// frames; it never transmits.
void IRAM_ATTR deauthSniffer(void *buf, wifi_promiscuous_pkt_type_t type)
{
  if (type != WIFI_PKT_MGMT || buf == nullptr) {
    return;
  }
  const wifi_promiscuous_pkt_t *pkt = static_cast<const wifi_promiscuous_pkt_t *>(buf);
  // 24-byte management header + 2-byte reason code (FCS may or may not be present).
  if (pkt->rx_ctrl.sig_len < 26) {
    return;
  }
  const uint8_t *frame = pkt->payload;
  const uint8_t frameControl = frame[0];
  const uint8_t frameType = (frameControl >> 2) & 0x03;
  const uint8_t subtype = (frameControl >> 4) & 0x0F;
  if (frameType != 0) {
    return;  // not a management frame
  }
  const bool isDeauth = subtype == 12;
  const bool isDisassoc = subtype == 10;
  if (!isDeauth && !isDisassoc) {
    return;
  }

  const uint8_t *dst = frame + 4;   // addr1 = receiver (FF.. = broadcast kick-everyone)
  const uint8_t *src = frame + 10;  // addr2 = transmitter (the spoofed AP for a deauth)
  const int8_t rssi = pkt->rx_ctrl.rssi;
  const uint8_t channel = pkt->rx_ctrl.channel;
  const uint16_t reason = frame[24] | (static_cast<uint16_t>(frame[25]) << 8);
  bool broadcast = true;
  for (int b = 0; b < 6; b++) {
    if (dst[b] != 0xFF) {
      broadcast = false;
      break;
    }
  }

  portENTER_CRITICAL_ISR(&deauthMux);
  if (isDeauth) {
    deauthTotal++;
  } else {
    disassocTotal++;
  }
  int idx = -1;
  for (int i = 0; i < deauthOffenderCount; i++) {
    if (memcmp(deauthOffenders[i].mac, src, 6) == 0) {
      idx = i;
      break;
    }
  }
  if (idx < 0 && deauthOffenderCount < DEAUTH_MAX_OFFENDERS) {
    idx = deauthOffenderCount++;
    memcpy(deauthOffenders[idx].mac, src, 6);
    deauthOffenders[idx].count = 0;
    deauthOffenders[idx].disassoc = false;
    deauthOffenders[idx].sawBroadcast = false;
  }
  if (idx >= 0) {
    deauthOffenders[idx].count++;
    deauthOffenders[idx].rssi = rssi;
    deauthOffenders[idx].channel = channel;
    deauthOffenders[idx].lastReason = reason;
    if (isDisassoc) {
      deauthOffenders[idx].disassoc = true;
    }
    if (broadcast) {
      deauthOffenders[idx].sawBroadcast = true;
    }
  }
  portEXIT_CRITICAL_ISR(&deauthMux);
}

void resetDeauthStats()
{
  portENTER_CRITICAL(&deauthMux);
  deauthTotal = 0;
  disassocTotal = 0;
  deauthOffenderCount = 0;
  portEXIT_CRITICAL(&deauthMux);
  deauthLastRate = 0;
  deauthRateBaseCount = 0;
}

void buildDeauthChannelList(const wifi_country_t &country)
{
  deauthChannelCount = 0;
  const int end = country.schan + country.nchan;
  for (int channel = max(1, static_cast<int>(country.schan));
       channel < end && channel <= DEAUTH_MAX_2G_CHANNEL; ++channel) {
    deauthChannels[deauthChannelCount++] = channel;
  }

  // A zero mask or automatic policy leaves 5 GHz selection to the driver.
  const uint32_t mask = country.policy == WIFI_COUNTRY_POLICY_MANUAL
                          ? country.wifi_5g_channel_mask : 0;
  for (size_t i = 0; i < sizeof(DEAUTH_5G_CHANNELS); ++i) {
    if (mask == 0 || (mask & (1UL << (i + 1)))) {
      deauthChannels[deauthChannelCount++] = DEAUTH_5G_CHANNELS[i];
    }
  }
}

bool tuneListenChannel(uint8_t channel)
{
  // In AUTO band mode the driver selects the band from the primary channel.
  uint8_t primary;
  wifi_second_chan_t secondary;
  return esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE) == ESP_OK &&
         esp_wifi_get_channel(&primary, &secondary) == ESP_OK && primary == channel;
}

bool tuneDeauthChannel(int index)
{
  const uint8_t channel = deauthChannels[index];
  if (!tuneListenChannel(channel)) {
    return false;
  }
  deauthChannelIndex = index;
  deauthListeningChannel = channel;
  return true;
}

void hopDeauthChannel(int index, uint32_t dwellMs = DEAUTH_HOP_MS)
{
  // A rejected channel gets no dwell time in either mode.
  deauthListeningChannel = 0;
  for (int attempt = 0; attempt < deauthChannelCount; ++attempt) {
    index = (index + 1) % deauthChannelCount;
    if (tuneDeauthChannel(index)) {
      break;
    }
  }
  deauthHopAtMs = millis() + dwellMs;
}

void handleDeauthChannelButton(bool held)
{
  if (!deauthMonitorActive) {
    return;
  }

  if (!held) {
    // Advance from the channel the user sees, even if the sweep has moved on.
    const int shownIndex = deauthDisplayedChannelIndex >= 0
                             ? deauthDisplayedChannelIndex : deauthChannelIndex;
    hopDeauthChannel(shownIndex, DEAUTH_MANUAL_DWELL_MS);
    deauthChannelLocked = deauthChannelLocked && deauthListeningChannel != 0;
  } else if (deauthChannelLocked) {
    deauthChannelLocked = false;
    deauthHopAtMs = millis() + DEAUTH_HOP_MS;
  } else if (deauthDisplayedChannelIndex >= 0) {
    // The sweep may have advanced since the last screen refresh.
    deauthChannelLocked = tuneDeauthChannel(deauthDisplayedChannelIndex);
    if (!deauthChannelLocked) {
      deauthListeningChannel = 0;
    }
  }
}

void startDeauthMonitor()
{
  if (deauthMonitorActive) {
    return;
  }
  if (scanning) {
    esp_wifi_scan_stop();
    WiFi.scanDelete();
    scanning = false;
  }
  resetDeauthStats();
  deauthListeningChannel = 0;
  deauthDisplayedChannelIndex = -1;
  deauthChannelLocked = false;

  wifi_country_t country = {};
  wifi_promiscuous_filter_t filter = {};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
  if (esp_wifi_get_country(&country) != ESP_OK ||
      esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO) != ESP_OK ||
      esp_wifi_set_promiscuous_filter(&filter) != ESP_OK ||
      esp_wifi_set_promiscuous_rx_cb(&deauthSniffer) != ESP_OK ||
      esp_wifi_set_promiscuous(true) != ESP_OK) {
    esp_wifi_set_promiscuous_rx_cb(nullptr);
    Serial.println("Deauth monitor failed to start");
    return;
  }

  buildDeauthChannelList(country);
  deauthChannelIndex = deauthChannelCount - 1;
  hopDeauthChannel(deauthChannelIndex);
  deauthRateAtMs = millis();
  deauthDrawAtMs = deauthRateAtMs + DEAUTH_DRAW_MS;
  deauthMonitorActive = true;
  Serial.println("Deauth monitor started (passive, 2.4 + 5 GHz)");
}

void stopDeauthMonitor()
{
  if (!deauthMonitorActive) {
    return;
  }
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(nullptr);
  deauthMonitorActive = false;
  deauthListeningChannel = 0;
  nextWifiScanMs = millis();  // let the scanner catch up when we return
  Serial.println("Deauth monitor stopped");
}

void serviceDeauthMonitor()
{
  if (!deauthMonitorActive) {
    return;
  }
  const uint32_t now = millis();
  // Pause as soon as the upper button goes down, including during debounce.
  if (!deauthChannelLocked && !upperButton.rawPressed && !upperButton.stablePressed &&
      now - upperButton.changedAtMs >= BUTTON_DEBOUNCE_MS &&
      timeReached(deauthHopAtMs)) {
    hopDeauthChannel(deauthChannelIndex);
  }
  if (timeReached(deauthDrawAtMs)) {
    portENTER_CRITICAL(&deauthMux);
    const uint32_t total = deauthTotal + disassocTotal;
    portEXIT_CRITICAL(&deauthMux);
    const uint32_t elapsed = now - deauthRateAtMs;
    if (elapsed >= 1000) {
      deauthLastRate = (total - deauthRateBaseCount) * 1000 / elapsed;
      deauthRateBaseCount = total;
      deauthRateAtMs = now;
    }
    refreshDeauthMonitor();
    deauthDrawAtMs = now + DEAUTH_DRAW_MS;
  }
}

// ---------------------------------------------------------------------------
// Hidden SSID reveal. A hidden AP blanks the SSID in its beacons, but the real
// name still crosses the air in probe responses, association and
// reassociation requests, and directed probe requests. This tool listens for
// those frames from or to each hidden BSSID and records the name. It is
// passive: it never transmits, and in particular never deauths clients to
// force them to reconnect.

// Returns the offset of the first element with the given ID inside
// frame[start, end), or -1. Every element length is bounds-checked.
int IRAM_ATTR findFrameElement(const uint8_t *frame, int start, int end, uint8_t id)
{
  int p = start;
  while (p + 2 <= end) {
    const int len = frame[p + 1];
    if (p + 2 + len > end) {
      return -1;
    }
    if (frame[p] == id) {
      return p;
    }
    p += 2 + len;
  }
  return -1;
}

int IRAM_ATTR findTargetIn(const HiddenTarget *list, int count, const uint8_t *bssid)
{
  for (int i = 0; i < count; i++) {
    if (memcmp(list[i].bssid, bssid, 6) == 0) {
      return i;
    }
  }
  return -1;
}

// Promiscuous RX callback. Same rules as deauthSniffer: short, no display or
// heap, shared state only under hiddenMux, and receive-only.
void IRAM_ATTR hiddenSsidSniffer(void *buf, wifi_promiscuous_pkt_type_t type)
{
  if (type != WIFI_PKT_MGMT || buf == nullptr) {
    return;
  }
  const wifi_promiscuous_pkt_t *pkt = static_cast<const wifi_promiscuous_pkt_t *>(buf);
  const uint8_t *frame = pkt->payload;
  const int end = static_cast<int>(pkt->rx_ctrl.sig_len) - 4;  // sig_len counts the FCS
  if (end < 24) {
    return;
  }
  const uint8_t frameControl = frame[0];
  const uint8_t flags = frame[1];
  if (((frameControl >> 2) & 0x03) != 0 || (flags & 0x40)) {
    return;  // not a management frame, or a protected one
  }
  const int header = (flags & 0x80) ? 28 : 24;  // the Order bit adds an HT Control field
  const uint8_t subtype = (frameControl >> 4) & 0x0F;
  int fixedFields;
  uint8_t source = HIDDEN_SOURCE_NONE;
  switch (subtype) {
    case 0:  // association request: capability, listen interval
      fixedFields = 4;
      source = HIDDEN_SOURCE_ASSOC_REQ;
      break;
    case 2:  // reassociation request: capability, listen interval, current AP
      fixedFields = 10;
      source = HIDDEN_SOURCE_ASSOC_REQ;
      break;
    case 4:  // probe request: elements only
      fixedFields = 0;
      source = HIDDEN_SOURCE_PROBE_REQ;
      break;
    case 5:  // probe response: timestamp, beacon interval, capability
      fixedFields = 12;
      source = HIDDEN_SOURCE_PROBE_RESP;
      break;
    case 8:  // beacon: finds hidden APs and the SSID length hint
      fixedFields = 12;
      break;
    default:
      return;
  }

  const int elements = header + fixedFields;
  const int ssidAt = findFrameElement(frame, elements, end, 0);
  if (ssidAt < 0) {
    return;
  }
  const uint8_t ssidLen = frame[ssidAt + 1];
  if (ssidLen > 32) {
    return;
  }
  const uint8_t *ssid = frame + ssidAt + 2;
  bool blank = true;
  for (int i = 0; i < ssidLen; i++) {
    if (ssid[i] != 0) {
      blank = false;
      break;
    }
  }
  const bool isBeacon = subtype == 8;
  if (isBeacon != blank) {
    return;  // a named beacon is not hidden; a blank request or response reveals nothing
  }

  // addr3 is the BSSID in all of these frames. A broadcast probe request never
  // matches a target, so only probes aimed at a hidden BSSID count.
  const uint8_t *bssid = frame + 16;
  const bool fromAp = subtype == 5 || isBeacon;
  uint8_t channel = hiddenListeningChannel;
  if (isBeacon) {
    // 2.4 GHz beacons carry DS Parameter Set; 5 GHz ones carry HT Operation.
    const int ds = findFrameElement(frame, elements, end, 3);
    const int ht = findFrameElement(frame, elements, end, 61);
    if (ds >= 0 && frame[ds + 1] >= 1) {
      channel = frame[ds + 2];
    } else if (ht >= 0 && frame[ht + 1] >= 1) {
      channel = frame[ht + 2];
    }
  }

  portENTER_CRITICAL_ISR(&hiddenMux);
  int idx = findTargetIn(hiddenTargets, hiddenTargetCount, bssid);
  if (idx < 0 && isBeacon && channel != 0 && hiddenTargetCount < HIDDEN_MAX_TARGETS) {
    idx = hiddenTargetCount++;
    HiddenTarget &added = hiddenTargets[idx];
    memcpy(added.bssid, bssid, 6);
    added.channel = channel;
    added.ssidLen = 0;
    added.lengthHint = 0;
    added.source = HIDDEN_SOURCE_NONE;
    added.reported = false;
    added.ssid[0] = 0;
  }
  if (idx >= 0) {
    HiddenTarget &target = hiddenTargets[idx];
    if (fromAp) {
      target.rssi = pkt->rx_ctrl.rssi;
    }
    if (isBeacon) {
      if (ssidLen > 0) {
        target.lengthHint = ssidLen;
      }
    } else if (source > target.source) {
      memcpy(target.ssid, ssid, ssidLen);
      target.ssid[ssidLen] = 0;
      target.ssidLen = ssidLen;
      target.source = source;
      target.reported = false;
    }
  }
  portEXIT_CRITICAL_ISR(&hiddenMux);
}

String printableSsid(const char *ssid, uint8_t len)
{
  String name;
  name.reserve(len);
  for (uint8_t i = 0; i < len; i++) {
    const uint8_t c = static_cast<uint8_t>(ssid[i]);
    name += (c < 0x20 || c == 0x7F) ? '?' : static_cast<char>(c);
  }
  return name;
}

const char *hiddenSourceLabel(uint8_t source)
{
  switch (source) {
    case HIDDEN_SOURCE_PROBE_RESP:
      return "probe response";
    case HIDDEN_SOURCE_ASSOC_REQ:
      return "(re)association request";
    case HIDDEN_SOURCE_PROBE_REQ:
      return "directed probe request";
    default:
      return "?";
  }
}

String revealedHiddenSsid(const uint8_t *bssid)
{
  char ssid[33];
  uint8_t len = 0;
  portENTER_CRITICAL(&hiddenMux);
  const int idx = findTargetIn(hiddenTargets, hiddenTargetCount, bssid);
  if (idx >= 0) {
    len = hiddenTargets[idx].ssidLen;
    memcpy(ssid, hiddenTargets[idx].ssid, len);
  }
  portEXIT_CRITICAL(&hiddenMux);
  return len > 0 ? printableSsid(ssid, len) : String();
}

// Rebuilds the target list from the hidden APs in the last scan, carrying over
// names already learned. Named APs that dropped out of the scan stay listed
// while there is room, so their names are not lost.
void seedHiddenTargets()
{
  HiddenTarget seeded[HIDDEN_MAX_TARGETS];
  int count = 0;
  portENTER_CRITICAL(&hiddenMux);
  for (int i = 0; i < networkCount && count < HIDDEN_MAX_TARGETS; i++) {
    if (!networks[i].hidden || findTargetIn(seeded, count, networks[i].mac) >= 0) {
      continue;
    }
    const int prior = findTargetIn(hiddenTargets, hiddenTargetCount, networks[i].mac);
    if (prior >= 0) {
      seeded[count] = hiddenTargets[prior];
    } else {
      memcpy(seeded[count].bssid, networks[i].mac, 6);
    }
    seeded[count].channel = static_cast<uint8_t>(networks[i].channel);
    seeded[count].rssi = static_cast<int8_t>(networks[i].rssi);
    count++;
  }
  for (int i = 0; i < hiddenTargetCount && count < HIDDEN_MAX_TARGETS; i++) {
    if (hiddenTargets[i].ssidLen > 0 && findTargetIn(seeded, count, hiddenTargets[i].bssid) < 0) {
      seeded[count++] = hiddenTargets[i];
    }
  }
  for (int i = 0; i < count; i++) {
    hiddenTargets[i] = seeded[i];
  }
  hiddenTargetCount = count;
  portEXIT_CRITICAL(&hiddenMux);
}

// Logs newly revealed names and applies them to the last scan so the WiFi
// list shows them without waiting for the next scan.
void reportHiddenReveals()
{
  HiddenTarget found[HIDDEN_MAX_TARGETS];
  int foundCount = 0;
  portENTER_CRITICAL(&hiddenMux);
  for (int i = 0; i < hiddenTargetCount; i++) {
    if (hiddenTargets[i].ssidLen > 0 && !hiddenTargets[i].reported) {
      hiddenTargets[i].reported = true;
      found[foundCount++] = hiddenTargets[i];
    }
  }
  portEXIT_CRITICAL(&hiddenMux);

  for (int i = 0; i < foundCount; i++) {
    const String name = printableSsid(found[i].ssid, found[i].ssidLen);
    Serial.printf("Hidden SSID revealed: %s ch %u \"%s\" via %s\n",
                  formatMac(found[i].bssid).c_str(),
                  found[i].channel,
                  name.c_str(),
                  hiddenSourceLabel(found[i].source));
    for (int k = 0; k < networkCount; k++) {
      if (networks[k].hidden && memcmp(networks[k].mac, found[i].bssid, 6) == 0) {
        networks[k].revealedSsid = name;
      }
    }
  }
}

// Sweep: rotate through the channels that still have an unnamed hidden AP,
// dwelling long enough to catch a client joining. With every AP named, or none
// known, run a discovery sweep across all channels looking for blank beacons.
void hopHiddenChannel()
{
  uint8_t channels[HIDDEN_MAX_TARGETS];
  int channelCount = 0;
  portENTER_CRITICAL(&hiddenMux);
  for (int i = 0; i < hiddenTargetCount; i++) {
    const uint8_t channel = hiddenTargets[i].channel;
    if (hiddenTargets[i].ssidLen > 0 || channel == 0) {
      continue;
    }
    bool listed = false;
    for (int k = 0; k < channelCount; k++) {
      if (channels[k] == channel) {
        listed = true;
        break;
      }
    }
    if (!listed) {
      channels[channelCount++] = channel;
    }
  }
  portEXIT_CRITICAL(&hiddenMux);

  const uint8_t previous = hiddenListeningChannel;
  if (channelCount > 0) {
    int current = -1;
    for (int k = 0; k < channelCount; k++) {
      if (channels[k] == previous) {
        current = k;
        break;
      }
    }
    for (int attempt = 1; attempt <= channelCount; attempt++) {
      const uint8_t channel = channels[(current + attempt) % channelCount];
      if (channel == previous || tuneListenChannel(channel)) {
        hiddenListeningChannel = channel;
        hiddenDiscovering = false;
        hiddenHopAtMs = millis() + HIDDEN_TARGET_DWELL_MS;
        return;
      }
    }
  }

  hiddenDiscovering = true;
  hiddenListeningChannel = 0;
  for (int attempt = 0; attempt < deauthChannelCount; attempt++) {
    hiddenDiscoverIndex = (hiddenDiscoverIndex + 1) % deauthChannelCount;
    if (tuneListenChannel(deauthChannels[hiddenDiscoverIndex])) {
      hiddenListeningChannel = deauthChannels[hiddenDiscoverIndex];
      break;
    }
  }
  hiddenHopAtMs = millis() + DEAUTH_HOP_MS;
}

// Upper tap selects the next hidden AP (and follows it when Locked). Holding
// upper toggles Sweep and Locked on the selected AP's channel.
void handleHiddenRevealButton(bool held)
{
  if (!hiddenRevealActive) {
    return;
  }
  portENTER_CRITICAL(&hiddenMux);
  const int count = hiddenTargetCount;
  portEXIT_CRITICAL(&hiddenMux);

  if (!held) {
    if (count == 0) {
      return;
    }
    selectedHiddenTarget = (selectedHiddenTarget + 1) % count;
    if (!hiddenChannelLocked) {
      return;
    }
  } else if (hiddenChannelLocked) {
    hiddenChannelLocked = false;
    hiddenHopAtMs = millis();  // resume the sweep right away
    return;
  }

  // With no APs listed, lock wherever the discovery sweep is.
  uint8_t channel = hiddenListeningChannel;
  if (count > 0) {
    selectedHiddenTarget = min(selectedHiddenTarget, count - 1);
    portENTER_CRITICAL(&hiddenMux);
    channel = hiddenTargets[selectedHiddenTarget].channel;
    portEXIT_CRITICAL(&hiddenMux);
  }
  if (channel != hiddenListeningChannel) {
    hiddenListeningChannel = tuneListenChannel(channel) ? channel : 0;
  }
  hiddenDiscovering = false;
  hiddenChannelLocked = hiddenListeningChannel != 0;
  if (!hiddenChannelLocked) {
    hiddenHopAtMs = millis();  // could not tune; keep sweeping
  }
}

void startHiddenReveal()
{
  // Let a scan in progress finish first so its hidden APs become targets.
  // collectScanResults() calls syncWifiAuditRadio() again when it completes.
  if (hiddenRevealActive || scanning) {
    return;
  }
  seedHiddenTargets();
  const int seededCount = hiddenTargetCount;  // the callback is not running yet
  selectedHiddenTarget = 0;
  hiddenListeningChannel = 0;
  hiddenChannelLocked = false;
  hiddenDiscovering = false;

  wifi_country_t country = {};
  wifi_promiscuous_filter_t filter = {};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
  if (esp_wifi_get_country(&country) != ESP_OK ||
      esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO) != ESP_OK ||
      esp_wifi_set_promiscuous_filter(&filter) != ESP_OK ||
      esp_wifi_set_promiscuous_rx_cb(&hiddenSsidSniffer) != ESP_OK ||
      esp_wifi_set_promiscuous(true) != ESP_OK) {
    esp_wifi_set_promiscuous_rx_cb(nullptr);
    Serial.println("Hidden SSID reveal failed to start");
    return;
  }

  // The discovery sweep shares the deauth monitor's channel list; the two
  // tools never run at the same time.
  buildDeauthChannelList(country);
  hiddenDiscoverIndex = deauthChannelCount - 1;
  hiddenRevealActive = true;
  hopHiddenChannel();
  hiddenDrawAtMs = millis() + DEAUTH_DRAW_MS;
  Serial.printf("Hidden SSID reveal started (passive): %d hidden APs from last scan\n", seededCount);
}

void stopHiddenReveal()
{
  if (!hiddenRevealActive) {
    return;
  }
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(nullptr);
  hiddenRevealActive = false;
  hiddenListeningChannel = 0;
  reportHiddenReveals();      // pick up anything heard since the last refresh
  nextWifiScanMs = millis();  // let the scanner catch up when we return
  Serial.println("Hidden SSID reveal stopped");
}

void serviceHiddenReveal()
{
  if (!hiddenRevealActive) {
    return;
  }
  if (!hiddenChannelLocked && timeReached(hiddenHopAtMs)) {
    hopHiddenChannel();
  }
  if (timeReached(hiddenDrawAtMs)) {
    reportHiddenReveals();
    refreshHiddenReveal();
    hiddenDrawAtMs = millis() + DEAUTH_DRAW_MS;
  }
}

// Keeps the radio state matched to the UI: each promiscuous tool runs only
// while it is open inside the WiFi Security Audit menu, and at most one runs at a time.
void syncWifiAuditRadio()
{
  const bool toolOpen = appMode == AppMode::WifiAudit && auditToolOpen;
  const bool runDeauth = toolOpen && selectedAuditTool == AUDIT_TOOL_DEAUTH;
  const bool runHidden = toolOpen && selectedAuditTool == AUDIT_TOOL_HIDDEN;
  if (!runDeauth) {
    stopDeauthMonitor();
  }
  if (!runHidden) {
    stopHiddenReveal();
  }
  if (runDeauth) {
    startDeauthMonitor();
  }
  if (runHidden) {
    startHiddenReveal();
  }
}

void drawSignalBar(int x, int y, int w, int h, int32_t rssi)
{
  const int pct = signalPercent(rssi);
  const int fillW = (w * pct) / 100;
  tft.drawRect(x, y, w, h, TFT_DARKGREY);
  tft.fillRect(x + 1, y + 1, max(0, fillW - 2), h - 2, rssiColor(rssi));
}

void drawHeader()
{
  tft.fillRect(0, 0, tft.width(), 28, TFT_NAVY);
  String status;
  if (appMode == AppMode::Wifi) {
    if (networkCount > 0) {
      status = String(selectedNetwork + 1) + "/" + String(networkCount) + " APs";
    } else {
      status = "0 APs";
    }
  } else {
    if (bleDeviceCount > 0) {
      status = String(selectedBleDevice + 1) + "/" + String(bleDeviceCount) + " BLE";
    } else {
      status = "0 BLE";
    }
  }
  tft.setTextColor(TFT_WHITE, TFT_NAVY);
  const char *modeTitle = appMode == AppMode::Wifi ? "Wifi" : "BLE";
  tft.drawString(modeTitle, 8, 6);

  const bool activeScan = appMode == AppMode::Wifi ? scanning : bleScanning;
  if (activeScan) {
    tft.setTextColor(TFT_YELLOW, TFT_NAVY);
    const int scanX = appMode == AppMode::Bluetooth ? (8 + tft.textWidth(modeTitle) + HEADER_BLE_SCAN_MODE_X) / 2 : HEADER_WIFI_SCAN_X;
    tft.drawString("Scan", scanX, 6);
    if (appMode == AppMode::Bluetooth) {
      tft.setTextColor(TFT_GREEN, TFT_NAVY);
      tft.drawString(bleActiveScan ? "Active" : "Passive", HEADER_BLE_SCAN_MODE_X, 6);
    } else {
      drawBatteryStatus(HEADER_WIFI_BATTERY_X);
    }
  } else if (appMode == AppMode::Bluetooth) {
    tft.setTextColor(TFT_GREEN, TFT_NAVY);
    tft.drawString(bleActiveScan ? "Active" : "Passive", HEADER_BLE_SCAN_MODE_X, 6);
  } else {
    drawBatteryStatus(HEADER_WIFI_BATTERY_X);
  }

  tft.setTextColor(TFT_CYAN, TFT_NAVY);
  tft.drawRightString(status, tft.width() - 8, 6);
}

void drawNetworkRow(int row, int networkIndex, int startY = 34, int rowHeight = 22)
{
  const NetworkInfo &network = networks[networkIndex];
  const int y = startY + (row * rowHeight);
  const bool selected = networkIndex == selectedNetwork;
  const uint16_t bg = selected ? TFT_DARKCYAN : TFT_BLACK;

  tft.fillRect(0, y - 2, tft.width(), rowHeight - 1, bg);
  tft.setTextColor(TFT_WHITE, bg);
  tft.drawString(fitText(displaySsid(network), 15), 8, y);

  drawSignalBar(138, y + 3, 52, 10, network.rssi);

  tft.setTextColor(rssiColor(network.rssi), bg);
  tft.drawRightString(String(network.rssi), 232, y);

  tft.setTextColor(TFT_LIGHTGREY, bg);
  tft.drawRightString(String(network.channel), 266, y);
  tft.drawRightString(bandLabel(network.channel), 312, y);
}

void drawDetails()
{
  const int panelY = detailPanelY();
  tft.fillRect(0, panelY, tft.width(), tft.height() - panelY, TFT_BLACK);
  tft.drawFastHLine(0, panelY, tft.width(), TFT_DARKGREY);

  if (networkCount == 0) {
    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    tft.drawString(scanning ? "Scanning for nearby networks..." : "No networks found yet", 8, panelY + 14);
    return;
  }

  const NetworkInfo &network = networks[selectedNetwork];
  const int load = channelLoad(network.channel);

  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.drawString(fitText(displaySsid(network), 21), 8, panelY + 6);

  if (wifiDetailMode == WifiDetailMode::History) {
    tft.setTextColor(TFT_CYAN, TFT_BLACK);
    tft.drawRightString("BSSID " + bssidSuffix(network.bssid), tft.width() - 8, panelY + 6);
  }

  if (wifiDetailMode == WifiDetailMode::Bssid) {
    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    tft.drawString("BSSID", 8, panelY + 24);
    tft.setTextColor(TFT_CYAN, TFT_BLACK);
    tft.drawString(network.bssid, 76, panelY + 24);

    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    tft.drawString("SEC " + String(securityDetailLabel(network.auth)) + "  hidden " + String(network.hidden ? "yes" : "no"), 8, panelY + 42);
    tft.drawString(String(bandLabel(network.channel)) + " ch " + String(network.channel) + "  BSSIDs " + String(load), 8, panelY + 60);
    tft.drawString("RSSI " + String(network.rssi) + " dBm  " + String(signalPercent(network.rssi)) + "%", 8, panelY + 78);
    return;
  }

  tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
  tft.drawString("RSSI " + String(network.rssi) + " dBm  " + String(signalPercent(network.rssi)) + "%", 8, panelY + 20);
  String details = String(bandLabel(network.channel)) + " ch " + String(network.channel) + "  " + securityLabel(network.auth) +
                   "  BSSIDs " + String(load);
  tft.drawString(details,
                 8,
                 panelY + 36);

  const int graphX = 8;
  const int graphY = panelY + 54;
  const int graphW = tft.width() - 16;
  const int graphH = tft.height() - graphY - 4;
  if (graphH < 18) {
    return;
  }

  tft.drawRect(graphX, graphY, graphW, graphH, TFT_DARKGREY);
  tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
  tft.drawString("-35", graphX + 3, graphY + 2);
  tft.drawString("-95", graphX + 3, graphY + graphH - 16);

  if (historyCount < 2) {
    tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
    tft.drawCentreString("history fills each scan", graphX + graphW / 2, graphY + graphH / 2 - 8);
    return;
  }

  const int plotX = graphX + 28;
  const int plotW = graphW - 34;
  const int plotTop = graphY + 3;
  const int plotH = graphH - 6;
  const int start = historyCount > HISTORY_SAMPLES ? historyCount - HISTORY_SAMPLES : 0;
  const int samples = historyCount - start;

  for (int i = 1; i < samples; i++) {
    const int x0 = plotX + ((i - 1) * (plotW - 1)) / max(1, samples - 1);
    const int x1 = plotX + (i * (plotW - 1)) / max(1, samples - 1);
    const int y0 = graphYForRssi(rssiHistory[start + i - 1], plotTop, plotH);
    const int y1 = graphYForRssi(rssiHistory[start + i], plotTop, plotH);
    tft.drawLine(x0, y0, x1, y1, rssiColor(rssiHistory[start + i]));
  }
}

void drawWifiList()
{
  tft.fillRect(0, 28, tft.width(), tft.height() - 28, TFT_BLACK);

  tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
  tft.drawString("SSID", 8, 29);
  tft.drawString("Signal", 138, 29);
  tft.drawRightString("dBm", 232, 29);
  tft.drawRightString("Ch", 266, 29);
  tft.drawRightString("Band", 312, 29);

  if (networkCount == 0) {
    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    tft.drawString(scanning ? "Scanning for nearby networks..." : "No networks found yet", 8, 54);
    return;
  }

  const int rowHeight = 20;
  const int maxRows = max(1, static_cast<int>((tft.height() - 34) / rowHeight));
  const int visibleRows = min(networkCount, maxRows);
  int firstNetwork = 0;
  if (selectedNetwork >= visibleRows) {
    firstNetwork = selectedNetwork - visibleRows + 1;
  }

  for (int i = 0; i < visibleRows; i++) {
    drawNetworkRow(i, firstNetwork + i, 34, rowHeight);
  }
}

void drawWifiBody()
{
  if (wifiDetailMode == WifiDetailMode::List) {
    drawWifiList();
    return;
  }

  tft.fillRect(0, 28, tft.width(), detailPanelY() - 28, TFT_BLACK);

  tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
  tft.drawString("SSID", 8, 29);
  tft.drawString("Signal", 138, 29);
  tft.drawRightString("dBm", 232, 29);
  tft.drawRightString("Ch", 266, 29);
  tft.drawRightString("Band", 312, 29);

  const int visibleRows = visibleRowCount();
  int firstNetwork = 0;
  if (selectedNetwork >= visibleRows) {
    firstNetwork = selectedNetwork - visibleRows + 1;
  }

  for (int i = 0; i < visibleRows; i++) {
    drawNetworkRow(i, firstNetwork + i);
  }

  drawDetails();
}

void drawAnalyzer()
{
  drawHeader();
  drawWifiBody();
}

void drawBootScreen()
{
  tft.startWrite();
  tft.fillScreen(TFT_BLACK);

  const int w = tft.width();
  const int h = tft.height();
  const uint16_t bands[] = {TFT_NAVY, TFT_BLUE, TFT_DARKCYAN, TFT_GREEN, TFT_YELLOW, TFT_ORANGE, TFT_RED};
  const int bandCount = sizeof(bands) / sizeof(bands[0]);
  const int bandH = max(1, h / bandCount);
  for (int i = 0; i < bandCount; i++) {
    tft.fillRect(0, i * bandH, w, bandH + 1, bands[i]);
  }

  tft.fillRect(18, 22, w - 36, h - 44, TFT_BLACK);
  tft.drawRect(18, 22, w - 36, h - 44, TFT_CYAN);
  tft.drawRect(22, 26, w - 44, h - 52, TFT_DARKGREY);

  const int centerX = w / 2;
  for (int i = 0; i < 5; i++) {
    const int barH = 10 + (i * 8);
    const uint16_t color = i < 2 ? TFT_RED : (i < 4 ? TFT_YELLOW : TFT_GREEN);
    tft.fillRect(36 + (i * 13), 118 - barH, 8, barH, color);
  }
  for (int i = 0; i < 5; i++) {
    const int barH = 10 + (i * 8);
    const uint16_t color = i < 2 ? TFT_RED : (i < 4 ? TFT_YELLOW : TFT_GREEN);
    tft.fillRect(w - 44 - (i * 13), 118 - barH, 8, barH, color);
  }

  tft.setTextDatum(textdatum_t::middle_center);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.setFont(&fonts::Font4);
  tft.drawString(APP_NAME, centerX, 58);

  const int appNameW = tft.textWidth(APP_NAME);
  const int markX = centerX + (appNameW / 2) + 9;
  const int markY = 45;
  tft.drawCircle(markX, markY, 7, TFT_WHITE);
  tft.setFont(&fonts::Font0);
  tft.drawString("R", markX + 1, markY);

  tft.setFont(&fonts::Font2);
  tft.setTextColor(TFT_CYAN, TFT_BLACK);
  tft.drawString(String("Version ") + APP_VERSION, centerX, 92);

  tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
  tft.drawString(APP_COPYRIGHT, centerX, 126);

  tft.setTextDatum(textdatum_t::top_left);
  tft.endWrite();
}

void drawBleRow(int row, int deviceIndex, int startY = 34, int rowHeight = 20)
{
  const BleDeviceInfo &device = bleDevices[deviceIndex];
  const int y = startY + (row * rowHeight);
  const bool selected = deviceIndex == selectedBleDevice;
  const uint16_t bg = selected ? TFT_DARKCYAN : TFT_BLACK;

  tft.fillRect(0, y - 2, tft.width(), rowHeight - 1, bg);
  tft.setTextColor(TFT_WHITE, bg);
  tft.drawString(fitText(displayBleName(device), 22), 8, y);

  drawSignalBar(184, y + 3, 48, 10, device.rssi);

  tft.setTextColor(rssiColor(device.rssi), bg);
  tft.drawRightString(String(device.rssi), 276, y);

  tft.setTextColor(TFT_LIGHTGREY, bg);
  tft.drawRightString(String((millis() - device.lastSeenMs) / 1000) + "s", 314, y);
}

void drawBleDetails(int panelY)
{
  tft.fillRect(0, panelY, tft.width(), tft.height() - panelY, TFT_BLACK);
  tft.drawFastHLine(0, panelY, tft.width(), TFT_DARKGREY);

  if (bleDeviceCount == 0) {
    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    tft.drawString(bleScanning ? "Scanning for BLE devices..." : "No BLE devices found", 8, panelY + 14);
    tft.drawString(String("Scan mode ") + bleScanModeLabel(), 8, panelY + 32);
    return;
  }

  const BleDeviceInfo &device = bleDevices[selectedBleDevice];
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.drawString(fitText(displayBleName(device), 21), 8, panelY + 6);

  if (bleDetailMode == BleDetailMode::History) {
    tft.setTextColor(TFT_CYAN, TFT_BLACK);
    tft.drawRightString(String(selectedBleDevice + 1) + "/" + String(bleDeviceCount), tft.width() - 8, panelY + 6);
  }

  if (bleDetailMode == BleDetailMode::Address) {
    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    tft.drawString(String("ADDR ") + bleAddressTypeLabel(device.addressType), 8, panelY + 24);
    tft.setTextColor(TFT_CYAN, TFT_BLACK);
    tft.drawString(device.address, 112, panelY + 24);

    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    tft.drawString(String("RSSI ") + String(device.rssi) + " dBm  " + String(signalPercent(device.rssi)) + "%", 8, panelY + 42);
    tft.drawString(String("Seen ") + String((millis() - device.lastSeenMs) / 1000) + "s  " +
                     (device.connectable ? "connectable" : "beacon"),
                   8,
                   panelY + 60);
    tft.drawString(bleAdvertisementSummary(device), 8, panelY + 78);
    return;
  }

  if (bleDetailMode == BleDetailMode::MfgData) {
    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    String mfgTitle = "MFG " + bleManufacturerLabel(device);
    if (device.manufacturerDataBytes > 0) {
      mfgTitle += " " + String(device.manufacturerDataBytes) + "B";
    }
    tft.drawString(fitText(mfgTitle, 23), 8, panelY + 24);
    if (device.serviceUuidCount > 0) {
      tft.drawRightString("SVC " + compactBleUuid(device.serviceUuid), tft.width() - 8, panelY + 24);
    }

    if (device.manufacturerDataHex.length() == 0) {
      tft.drawString("No manufacturer data", 8, panelY + 42);
      return;
    }

    static constexpr int HEX_CHARS_PER_LINE = 32;
    int y = panelY + 42;
    for (int start = 0; start < device.manufacturerDataHex.length() && y < tft.height() - 2; start += HEX_CHARS_PER_LINE) {
      tft.drawString(device.manufacturerDataHex.substring(start, start + HEX_CHARS_PER_LINE), 8, y);
      y += 16;
    }
    return;
  }

  tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
  tft.drawString(String("RSSI ") + String(device.rssi) + " dBm  " + String(signalPercent(device.rssi)) + "%", 8, panelY + 20);
  tft.drawString(String("Seen ") + String((millis() - device.lastSeenMs) / 1000) + "s  " +
                   (device.connectable ? "connectable" : "beacon") + "  " +
                   bleScanModeLabel(),
                 8,
                 panelY + 36);

  const int graphX = 8;
  const int graphY = panelY + 54;
  const int graphW = tft.width() - 16;
  const int graphH = tft.height() - graphY - 4;
  if (graphH < 18) {
    return;
  }

  tft.drawRect(graphX, graphY, graphW, graphH, TFT_DARKGREY);
  tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
  tft.drawString("-35", graphX + 3, graphY + 2);
  tft.drawString("-95", graphX + 3, graphY + graphH - 16);

  if (bleHistoryCount < 2) {
    tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
    tft.drawCentreString("history fills each scan", graphX + graphW / 2, graphY + graphH / 2 - 8);
    return;
  }

  const int plotX = graphX + 28;
  const int plotW = graphW - 34;
  const int plotTop = graphY + 3;
  const int plotH = graphH - 6;
  for (int i = 1; i < bleHistoryCount; i++) {
    const int x0 = plotX + ((i - 1) * (plotW - 1)) / max(1, bleHistoryCount - 1);
    const int x1 = plotX + (i * (plotW - 1)) / max(1, bleHistoryCount - 1);
    const int y0 = graphYForRssi(bleRssiHistory[i - 1], plotTop, plotH);
    const int y1 = graphYForRssi(bleRssiHistory[i], plotTop, plotH);
    tft.drawLine(x0, y0, x1, y1, rssiColor(bleRssiHistory[i]));
  }
}

void drawBleList()
{
  tft.fillRect(0, 28, tft.width(), tft.height() - 28, TFT_BLACK);

  tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
  tft.drawString("BLE name", 8, 29);
  tft.drawString("Signal", 184, 29);
  tft.drawRightString("dBm", 276, 29);
  tft.drawRightString("Seen", 314, 29);

  if (bleDeviceCount == 0) {
    tft.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
    tft.drawString(bleScanning ? "Scanning for BLE devices..." : "No BLE devices found", 8, 54);
    tft.drawString(String("Scan mode ") + bleScanModeLabel(), 8, 72);
    return;
  }

  const int rowHeight = 20;
  const int maxRows = max(1, static_cast<int>((tft.height() - 34) / rowHeight));
  const int visibleRows = min(bleDeviceCount, maxRows);
  int firstDevice = 0;
  if (selectedBleDevice >= visibleRows) {
    firstDevice = selectedBleDevice - visibleRows + 1;
  }

  for (int i = 0; i < visibleRows; i++) {
    drawBleRow(i, firstDevice + i, 34, rowHeight);
  }
}

void drawBleBody()
{
  if (bleDetailMode == BleDetailMode::List) {
    drawBleList();
    return;
  }

  const int maxVisibleRows = bleDetailMode == BleDetailMode::Address || bleDetailMode == BleDetailMode::MfgData ? 2 : 3;
  const int visibleRows = min(bleDeviceCount, maxVisibleRows);
  const int panelY = 36 + (max(1, visibleRows) * 20);
  tft.fillRect(0, 28, tft.width(), panelY - 28, TFT_BLACK);

  tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
  tft.drawString("BLE name", 8, 29);
  tft.drawString("Signal", 184, 29);
  tft.drawRightString("dBm", 276, 29);
  tft.drawRightString("Seen", 314, 29);

  int firstDevice = 0;
  if (selectedBleDevice >= visibleRows) {
    firstDevice = selectedBleDevice - visibleRows + 1;
  }

  for (int i = 0; i < visibleRows; i++) {
    drawBleRow(i, firstDevice + i);
  }

  drawBleDetails(panelY);
}

void drawBleScanner()
{
  drawHeader();
  drawBleBody();
}

void drawWifiAuditHeader()
{
  tft.fillRect(0, 0, tft.width(), 28, TFT_NAVY);
  tft.setTextColor(TFT_WHITE, TFT_NAVY);
  tft.drawString("WiFi Security Audit", 8, 6);
  drawBatteryStatus(194);
}

// Group the reported authentication modes for the WiFi security summary.
enum class SecTier { Open, Weak, Wpa2, Wpa3Pmf };

SecTier authTier(wifi_auth_mode_t auth)
{
  switch (auth) {
    case WIFI_AUTH_OPEN:
      return SecTier::Open;
    case WIFI_AUTH_WEP:
    case WIFI_AUTH_WPA_PSK:
    case WIFI_AUTH_WPA_WPA2_PSK:
    case WIFI_AUTH_WPA_ENTERPRISE:
      return SecTier::Weak;
    case WIFI_AUTH_WPA3_PSK:
    case WIFI_AUTH_WPA2_WPA3_PSK:
    case WIFI_AUTH_OWE:
    case WIFI_AUTH_WPA3_ENT_192:
    case WIFI_AUTH_WPA3_EXT_PSK:
    case WIFI_AUTH_WPA3_EXT_PSK_MIXED_MODE:
    case WIFI_AUTH_WPA3_ENTERPRISE:
    case WIFI_AUTH_WPA2_WPA3_ENTERPRISE:
    case WIFI_AUTH_DPP:
      return SecTier::Wpa3Pmf;
    default:  // WPA2-PSK, WPA2-Enterprise, WAPI, anything else
      return SecTier::Wpa2;
  }
}

void drawWifiSecuritySummary()
{
  int open = 0;
  int weak = 0;
  int wpa2 = 0;
  int wpa3 = 0;
  for (int i = 0; i < networkCount; i++) {
    switch (authTier(networks[i].auth)) {
      case SecTier::Open: open++; break;
      case SecTier::Weak: weak++; break;
      case SecTier::Wpa2: wpa2++; break;
      case SecTier::Wpa3Pmf: wpa3++; break;
    }
  }

  tft.setTextColor(open > 0 ? TFT_RED : TFT_WHITE, TFT_BLACK);
  tft.drawString("Open APs: " + String(open), 8, 74);
  tft.setTextColor(weak > 0 ? TFT_RED : TFT_WHITE, TFT_BLACK);
  tft.drawString("Weak WEP/WPA: " + String(weak), 8, 92);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.drawString("WPA2, no PMF: " + String(wpa2), 8, 110);
  tft.setTextColor(TFT_GREEN, TFT_BLACK);
  tft.drawString("WPA3/PMF: " + String(wpa3), 8, 128);
}

void drawWifiChannelSummary()
{
  for (int band = 0; band < 2; band++) {
    int32_t busiestChannel = 0;
    int busiestCount = 0;
    for (int i = 0; i < networkCount; i++) {
      const int32_t channel = networks[i].channel;
      if (channel <= 0 || (channel > 14) != (band == 1)) {
        continue;
      }
      const int count = channelLoad(channel);
      if (count > busiestCount) {
        busiestChannel = channel;
        busiestCount = count;
      }
    }

    const String bandName = band == 0 ? "2.4 GHz" : "5 GHz";
    const String summary = busiestCount == 0
                             ? String("no APs seen")
                             : "ch " + String(busiestChannel) + " (" + String(busiestCount) + " APs)";
    tft.drawString(bandName + ": " + summary, 8, 88 + band * 24);
  }
}

// Flags SSIDs advertised by more than one BSSID, and within those, the ones
// whose BSSIDs disagree on security (especially an open BSSID alongside a
// secured one, the classic evil-twin lure). Works entirely from the last scan.
// Duplicates alone are often legitimate (mesh, band steering); the security
// mismatch is the stronger signal.
void drawEvilTwinSummary()
{
  int duplicateSsids = 0;
  int mismatchSsids = 0;
  String suspName[2];
  int suspBssids[2] = {0, 0};
  bool suspOpenTwin[2] = {false, false};
  int suspCount = 0;

  for (int i = 0; i < networkCount; i++) {
    if (networks[i].ssid.length() == 0) {
      continue;  // skip hidden/blank SSIDs
    }
    bool firstOccurrence = true;
    for (int k = 0; k < i; k++) {
      if (networks[k].ssid == networks[i].ssid) {
        firstOccurrence = false;
        break;
      }
    }
    if (!firstOccurrence) {
      continue;
    }

    int bssids = 0;
    bool mismatch = false;
    bool hasOpen = false;
    bool hasSecured = false;
    wifi_auth_mode_t firstAuth = WIFI_AUTH_OPEN;
    for (int j = 0; j < networkCount; j++) {
      if (networks[j].ssid != networks[i].ssid) {
        continue;
      }
      if (bssids == 0) {
        firstAuth = networks[j].auth;
      } else if (networks[j].auth != firstAuth) {
        mismatch = true;
      }
      if (networks[j].auth == WIFI_AUTH_OPEN) {
        hasOpen = true;
      } else {
        hasSecured = true;
      }
      bssids++;
    }
    if (bssids <= 1) {
      continue;
    }

    duplicateSsids++;
    const bool openTwin = hasOpen && hasSecured;
    if (mismatch) {
      mismatchSsids++;
    }
    if ((mismatch || openTwin) && suspCount < 2) {
      suspName[suspCount] = networks[i].ssid.length() > 14
                              ? networks[i].ssid.substring(0, 14)
                              : networks[i].ssid;
      suspBssids[suspCount] = bssids;
      suspOpenTwin[suspCount] = openTwin;
      suspCount++;
    }
  }

  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.drawString("Duplicate SSIDs: " + String(duplicateSsids), 8, 74);
  tft.setTextColor(mismatchSsids > 0 ? TFT_RED : TFT_GREEN, TFT_BLACK);
  tft.drawString("Security mismatch: " + String(mismatchSsids), 8, 92);

  if (suspCount > 0) {
    for (int s = 0; s < suspCount; s++) {
      tft.setTextColor(TFT_RED, TFT_BLACK);
      tft.drawString(suspName[s] + " x" + String(suspBssids[s]) +
                       (suspOpenTwin[s] ? " OPEN!" : " !"),
                     8, 110 + s * 18);
    }
  } else {
    tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
    if (duplicateSsids > 0) {
      tft.drawString("All consistent (mesh/", 8, 110);
      tft.drawString("band-steering likely)", 8, 128);
    } else {
      tft.drawString("No duplicate SSIDs seen.", 8, 110);
    }
  }
}

String formatMac(const uint8_t *mac)
{
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(buf);
}

void drawDeauthMonitor()
{
  // Snapshot the shared counters under the lock, then render outside it.
  uint32_t deauths;
  uint32_t disassocs;
  int count;
  DeauthOffender snapshot[DEAUTH_MAX_OFFENDERS];
  portENTER_CRITICAL(&deauthMux);
  deauths = deauthTotal;
  disassocs = disassocTotal;
  count = deauthOffenderCount;
  for (int i = 0; i < count; i++) {
    snapshot[i] = deauthOffenders[i];
  }
  portEXIT_CRITICAL(&deauthMux);

  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  if (!deauthMonitorActive || deauthListeningChannel == 0) {
    deauthDisplayedChannelIndex = -1;
    tft.drawString(deauthMonitorActive ? "No available channel" : "Monitor unavailable", 8, 58);
  } else {
    deauthDisplayedChannelIndex = deauthChannelIndex;
    const char *modeLabel = deauthChannelLocked ? "Locked" : "Sweep";
    const char *bandLabel = deauthListeningChannel > DEAUTH_MAX_2G_CHANNEL ? "5G" : "2G";
    tft.drawString(String(modeLabel) + " " + bandLabel + " ch " + String(deauthListeningChannel) +
                     "   " + String(deauthLastRate) + "/s",
                   8, 58);
  }

  const uint16_t alertColor = (deauths + disassocs) > 0 ? TFT_RED : TFT_GREEN;
  tft.setTextColor(alertColor, TFT_BLACK);
  tft.drawString("Deauth " + String(deauths) + "   Disassoc " + String(disassocs), 8, 78);

  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  if (count == 0) {
    tft.drawString("No deauth frames seen.", 8, 100);
    tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
    tft.drawString("Passive detector, 2.4+5 GHz", 8, 118);
    return;
  }

  // Order the snapshot by frame count (descending) so the loudest source is first.
  for (int i = 1; i < count; i++) {
    DeauthOffender key = snapshot[i];
    int j = i - 1;
    while (j >= 0 && snapshot[j].count < key.count) {
      snapshot[j + 1] = snapshot[j];
      j--;
    }
    snapshot[j + 1] = key;
  }

  const int rows = min(count, 2);
  for (int i = 0; i < rows; i++) {
    const int y = 100 + i * 18;
    const DeauthOffender &o = snapshot[i];

    // Spoof verdict: a deauth claims a BSSID as its source. If that BSSID is
    // also beaconing in the last scan but at a very different signal level, the
    // deauth is coming from a different transmitter -> spoofed. If the BSSID
    // never beacons, it is not a real AP here. If the signal matches, it is
    // most likely the real AP's own management traffic.
    const String omac = formatMac(o.mac);
    int matchIdx = -1;
    for (int k = 0; k < networkCount; k++) {
      if (networks[k].bssid.equalsIgnoreCase(omac)) {
        matchIdx = k;
        break;
      }
    }
    String verdict;
    uint16_t color;
    if (scanCount == 0) {
      verdict = "?";
      color = TFT_DARKGREY;
    } else if (matchIdx < 0) {
      verdict = "NEW";
      color = TFT_ORANGE;
    } else if (abs(static_cast<int>(o.rssi) - static_cast<int>(networks[matchIdx].rssi)) >
               DEAUTH_SPOOF_RSSI_DELTA) {
      verdict = "SPOOF";
      color = TFT_RED;
    } else {
      verdict = "REAL";
      color = TFT_GREEN;
    }

    tft.setTextColor(color, TFT_BLACK);
    tft.drawString(omac + " x" + String(o.count) + " r" + String(o.lastReason) +
                     " " + (o.sawBroadcast ? "B" : "u") + " " + verdict,
                   8, y);
  }
  if (rows == 1) {
    tft.setTextColor(TFT_WHITE, TFT_BLACK);
    tft.drawString("", 8, 118);  // clear the second row / old hint
  }
}

void refreshDeauthMonitor()
{
  // Opaque text and padding overwrite each row without clearing the screen.
  tft.startWrite();
  tft.setTextPadding(tft.width() - 8);
  drawDeauthMonitor();
  const char *controls = "Lower: Back   Both: Exit";
  if (deauthListeningChannel != 0) {
    controls = deauthChannelLocked ? "Upper: Next   Hold upper: Sweep   Lower: Back"
                                  : "Upper: Next   Hold upper: Lock   Lower: Back";
  }
  tft.setTextColor(TFT_CYAN, TFT_BLACK);
  tft.drawString(controls, 8, tft.height() - 22);
  tft.setTextPadding(0);
  tft.endWrite();
}

// One hidden AP: BSSID tail, channel, RSSI, then the name or what is known.
// Each column is drawn with opaque padding so refreshes do not flicker.
void drawHiddenRevealRow(int y, const HiddenTarget &target, bool selected)
{
  const uint16_t bg = selected ? TFT_DARKCYAN : TFT_BLACK;
  uint16_t fg = TFT_LIGHTGREY;
  String status;
  if (target.ssidLen > 0) {
    fg = TFT_GREEN;
    status = printableSsid(target.ssid, target.ssidLen);
  } else {
    if (target.channel == hiddenListeningChannel) {
      fg = TFT_YELLOW;  // listening on this AP's channel now
    }
    status = target.lengthHint > 0 ? "? len " + String(target.lengthHint) : String("?");
  }

  tft.fillRect(0, y, 8, 16, bg);
  tft.setTextColor(fg, bg);
  tft.setTextPadding(70);
  tft.drawString(bssidSuffix(formatMac(target.bssid)), 8, y);
  tft.setTextPadding(32);
  tft.drawString(String(target.channel), 78, y);
  tft.setTextPadding(36);
  tft.drawString(target.rssi > -127 ? String(target.rssi) : String("--"), 110, y);
  tft.setTextPadding(tft.width() - 146);
  tft.drawString(fitText(status, 19), 146, y);
}

void drawHiddenReveal()
{
  HiddenTarget snapshot[HIDDEN_MAX_TARGETS];
  int count;
  int named = 0;
  portENTER_CRITICAL(&hiddenMux);
  count = hiddenTargetCount;
  for (int i = 0; i < count; i++) {
    snapshot[i] = hiddenTargets[i];
  }
  portEXIT_CRITICAL(&hiddenMux);
  for (int i = 0; i < count; i++) {
    if (snapshot[i].ssidLen > 0) {
      named++;
    }
  }
  if (count > 0 && selectedHiddenTarget >= count) {
    selectedHiddenTarget = 0;
  }

  tft.setTextPadding(tft.width() - 8);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  if (!hiddenRevealActive) {
    tft.drawString(scanning ? "Waiting for WiFi scan..." : "Monitor unavailable", 8, 58);
  } else if (hiddenListeningChannel == 0) {
    tft.drawString("No available channel", 8, 58);
  } else {
    const char *modeLabel = hiddenChannelLocked ? "Locked" : (hiddenDiscovering ? "Discover" : "Sweep");
    const char *bandLabel = hiddenListeningChannel > DEAUTH_MAX_2G_CHANNEL ? "5G" : "2G";
    tft.drawString(String(modeLabel) + " " + bandLabel + " ch " + String(hiddenListeningChannel) +
                     "   named " + String(named) + "/" + String(count),
                   8, 58);
  }

  int row = 0;
  if (!hiddenRevealActive) {
    // Nothing to list until the tool is listening.
  } else if (count == 0) {
    tft.setTextColor(TFT_WHITE, TFT_BLACK);
    tft.drawString("No hidden APs found yet.", 8, 78);
    tft.setTextColor(TFT_DARKGREY, TFT_BLACK);
    tft.drawString("Listening for blank beacons", 8, 96);
    tft.drawString("Passive, receive only", 8, 114);
    row = 3;
  } else {
    const int visibleRows = min(count, HIDDEN_VISIBLE_ROWS);
    const int first = selectedHiddenTarget >= visibleRows ? selectedHiddenTarget - visibleRows + 1 : 0;
    for (; row < visibleRows; row++) {
      drawHiddenRevealRow(78 + row * 18, snapshot[first + row], first + row == selectedHiddenTarget);
    }
  }
  tft.setTextPadding(0);
  for (; row < HIDDEN_VISIBLE_ROWS; row++) {
    tft.fillRect(0, 78 + row * 18, tft.width(), 16, TFT_BLACK);
  }
}

void refreshHiddenReveal()
{
  tft.startWrite();
  drawHiddenReveal();
  const char *controls = "Lower: Back   Both: Exit";
  if (hiddenRevealActive && hiddenListeningChannel != 0) {
    controls = hiddenChannelLocked ? "Upper: Next   Hold upper: Sweep   Lower: Back"
                                   : "Upper: Next   Hold upper: Lock   Lower: Back";
  }
  tft.setTextPadding(tft.width() - 8);
  tft.setTextColor(TFT_CYAN, TFT_BLACK);
  tft.drawString(controls, 8, tft.height() - 22);
  tft.setTextPadding(0);
  tft.endWrite();
}

void drawWifiAuditScreen()
{
  drawWifiAuditHeader();
  tft.fillRect(0, 28, tft.width(), tft.height() - 28, TFT_BLACK);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  if (!auditToolOpen) {
    for (int i = 0; i < AUDIT_TOOL_COUNT; i++) {
      const int y = 32 + i * 22;
      const uint16_t background = i == selectedAuditTool ? TFT_DARKCYAN : TFT_BLACK;
      tft.fillRect(0, y, tft.width(), 21, background);
      tft.setTextColor(TFT_WHITE, background);
      tft.drawString(AUDIT_TOOLS[i], 8, y + 3);
    }
  } else {
    tft.drawString(AUDIT_TOOLS[selectedAuditTool], 8, 38);
    if (selectedAuditTool == AUDIT_TOOL_DEAUTH) {
      refreshDeauthMonitor();
      return;
    }
    if (selectedAuditTool == AUDIT_TOOL_HIDDEN) {
      refreshHiddenReveal();
      return;
    }
    if (scanCount == 0) {
      tft.drawString(scanning ? "Waiting for WiFi scan..." : "No WiFi scan results yet", 8, 78);
    } else {
      tft.drawString("Last WiFi scan: " + String(networkCount) + " APs shown", 8, 56);
      if (selectedAuditTool == AUDIT_TOOL_ROGUE) {
        drawEvilTwinSummary();
      } else if (selectedAuditTool == 1) {
        drawWifiChannelSummary();
      } else {
        drawWifiSecuritySummary();
      }
    }
  }

  tft.setTextColor(TFT_CYAN, TFT_BLACK);
  const char *controls = auditToolOpen ? "Lower: Back   Both: Exit"
                                        : "Upper: Next   Lower: Open   Both: Exit";
  tft.drawString(controls, 8, tft.height() - 22);
}

void drawCurrentScreen()
{
  tft.startWrite();
  if (appMode == AppMode::Wifi) {
    drawAnalyzer();
  } else if (appMode == AppMode::Bluetooth) {
    drawBleScanner();
  } else {
    drawWifiAuditScreen();
  }
  tft.endWrite();
}

void drawCurrentHeader()
{
  tft.startWrite();
  if (appMode == AppMode::WifiAudit) {
    drawWifiAuditHeader();
  } else {
    drawHeader();
  }
  tft.endWrite();
}

void drawCurrentBody()
{
  tft.startWrite();
  if (appMode == AppMode::Wifi) {
    drawWifiBody();
  } else {
    drawBleBody();
  }
  tft.endWrite();
}

void collectScanResults(int found)
{
  networkCount = min(found, static_cast<int>(MAX_NETWORKS));

  for (int i = 0; i < networkCount; i++) {
    networks[i].ssid = WiFi.SSID(i);
    networks[i].bssid = WiFi.BSSIDstr(i);
    networks[i].rssi = WiFi.RSSI(i);
    networks[i].channel = WiFi.channel(i);
    networks[i].auth = WiFi.encryptionType(i);
    networks[i].hidden = networks[i].ssid.length() == 0;
    WiFi.BSSID(i, networks[i].mac);
    networks[i].revealedSsid = networks[i].hidden ? revealedHiddenSsid(networks[i].mac) : String();
  }

  for (int i = 0; i < networkCount - 1; i++) {
    for (int j = i + 1; j < networkCount; j++) {
      if (networks[j].rssi > networks[i].rssi) {
        NetworkInfo temp = networks[i];
        networks[i] = networks[j];
        networks[j] = temp;
      }
    }
  }

  if (selectedNetwork >= networkCount) {
    selectedNetwork = 0;
  }

  if (networkCount > 0) {
    if (trackedBssid.length() == 0) {
      trackedBssid = networks[selectedNetwork].bssid;
    }

    int trackedIndex = -1;
    for (int i = 0; i < networkCount; i++) {
      if (networks[i].bssid == trackedBssid) {
        trackedIndex = i;
        break;
      }
    }

    if (trackedIndex >= 0) {
      selectedNetwork = trackedIndex;
      appendHistory(networks[trackedIndex].rssi);
    }
  } else {
    clearHistory();
  }

  WiFi.scanDelete();
  scanCount++;
  scanning = false;

  Serial.printf("Scan %lu complete: %d networks\n", static_cast<unsigned long>(scanCount), networkCount);
  for (int i = 0; i < networkCount; i++) {
    Serial.printf("%2d  %4ld dBm  ch %2ld  %-4s  %-8s  %s  %s\n",
                  i + 1,
                  static_cast<long>(networks[i].rssi),
                  static_cast<long>(networks[i].channel),
                  bandLabel(networks[i].channel),
                  securityLabel(networks[i].auth),
                  networks[i].bssid.c_str(),
                  displaySsid(networks[i]).c_str());
  }

  if (appMode == AppMode::WifiAudit) {
    syncWifiAuditRadio();  // starts a Hidden SSID reveal that was waiting for this scan
  }
  if (appMode == AppMode::Wifi || (appMode == AppMode::WifiAudit && auditToolOpen)) {
    drawCurrentScreen();
  }

  lastScanMs = millis();
  scheduleNextWifiScan();
}

void finishFailedWifiScan()
{
  WiFi.scanDelete();
  scanning = false;
  Serial.println("WiFi scan failed");
  if (appMode == AppMode::WifiAudit) {
    syncWifiAuditRadio();
  }
  if (appMode == AppMode::Wifi || (appMode == AppMode::WifiAudit && auditToolOpen)) {
    drawCurrentScreen();
  }
  lastScanMs = millis();
  scheduleNextWifiScan();
}

void startWifiScan()
{
  if (bleScanning && bleScan) {
    bleScan->stop();
    bleScanning = false;
  }

  scanning = true;
  Serial.println("Starting WiFi scan...");
  WiFi.scanDelete();
  const int result = WiFi.scanNetworks(true, true, false, WIFI_SCAN_CHANNEL_MS);
  if (appMode == AppMode::Wifi) {
    drawCurrentHeader();
  }

  if (result >= 0) {
    collectScanResults(result);
  } else if (result == WIFI_SCAN_FAILED) {
    finishFailedWifiScan();
  }
}

void startBleScan()
{
  if (!bleScan || bleScanning || scanning) {
    return;
  }

  bleScanning = true;
  Serial.printf("Starting BLE %s scan...\n", bleScanModeLabel());
  bleScan->clearResults();
  bleScan->setActiveScan(bleActiveScan);
  if (appMode == AppMode::Bluetooth) {
    drawCurrentHeader();
  }
  if (!bleScan->start(BLE_SCAN_DURATION_MS, false, true)) {
    bleScanning = false;
    lastBleScanMs = millis();
    Serial.println("BLE scan failed to start");
    if (appMode == AppMode::Bluetooth) {
      drawCurrentHeader();
    }
  }
}

void initBleScanner()
{
  NimBLEDevice::init("LilyGO-RF-Scanner");
  bleScan = NimBLEDevice::getScan();
  bleScan->setScanCallbacks(&bleCallbacks, false);
  bleScan->setActiveScan(bleActiveScan);
  bleScan->setInterval(100);
  bleScan->setWindow(80);
}

void toggleBleActiveScan(const char *reason)
{
  if (appMode != AppMode::Bluetooth || !bleScan) {
    return;
  }

  bleActiveScan = !bleActiveScan;
  if (bleScanning) {
    bleScan->stop();
    bleScanning = false;
  }

  Serial.printf("BLE scan mode via %s: %s\n", reason, bleScanModeLabel());
  drawCurrentScreen();
  startBleScan();
}

void selectNextWifiNetwork(const char *reason)
{
  if (networkCount == 0) {
    return;
  }

  selectedNetwork++;
  if (selectedNetwork >= networkCount) {
    selectedNetwork = 0;
  }

  clearHistory();
  Serial.printf("Selected network %d/%d via %s\n", selectedNetwork + 1, networkCount, reason);
  drawCurrentScreen();
}

void selectNextBleDevice(const char *reason)
{
  if (bleDeviceCount == 0) {
    return;
  }

  selectedBleDevice++;
  if (selectedBleDevice >= bleDeviceCount) {
    selectedBleDevice = 0;
  }

  clearBleHistory();
  Serial.printf("Selected BLE device %d/%d via %s\n", selectedBleDevice + 1, bleDeviceCount, reason);
  drawCurrentScreen();
}

void toggleDetailView(const char *reason)
{
  if (appMode == AppMode::Wifi) {
    if (wifiDetailMode == WifiDetailMode::History) {
      wifiDetailMode = WifiDetailMode::Bssid;
    } else if (wifiDetailMode == WifiDetailMode::Bssid) {
      wifiDetailMode = WifiDetailMode::List;
    } else {
      wifiDetailMode = WifiDetailMode::History;
    }

    const char *modeLabel = wifiDetailMode == WifiDetailMode::History ? "RSSI history" :
                            wifiDetailMode == WifiDetailMode::Bssid   ? "BSSID/MAC" :
                                                                         "AP list";
    Serial.printf("WiFi detail view via %s: %s\n", reason, modeLabel);
  } else {
    if (bleDetailMode == BleDetailMode::History) {
      bleDetailMode = BleDetailMode::Address;
    } else if (bleDetailMode == BleDetailMode::Address) {
      bleDetailMode = BleDetailMode::MfgData;
    } else if (bleDetailMode == BleDetailMode::MfgData) {
      bleDetailMode = BleDetailMode::List;
    } else {
      bleDetailMode = BleDetailMode::History;
    }

    const char *modeLabel = bleDetailMode == BleDetailMode::History ? "RSSI history" :
                            bleDetailMode == BleDetailMode::Address ? "address" :
                            bleDetailMode == BleDetailMode::MfgData ? "manufacturer data" :
                                                                      "device list";
    Serial.printf("BLE detail view via %s: %s\n", reason, modeLabel);
  }

  drawCurrentBody();
}

void switchMode()
{
  if (appMode == AppMode::Wifi) {
    if (scanning) {
      WiFi.scanDelete();
      scanning = false;
    }
    appMode = AppMode::Bluetooth;
    Serial.println("Mode switched to Bluetooth devices");
    drawCurrentScreen();
    if (!bleScanning) {
      startBleScan();
    }
    return;
  }

  if (bleScanning && bleScan) {
    bleScan->stop();
    bleScanning = false;
  }
  appMode = AppMode::Wifi;
  Serial.println("Mode switched to WiFi analyzer");
  drawCurrentScreen();
  if (!scanning && (networkCount == 0 || timeReached(nextWifiScanMs))) {
    startWifiScan();
  }
}

void toggleWifiAuditMode()
{
  if (appMode == AppMode::WifiAudit) {
    appMode = previousScannerMode;
    tft.fillScreen(TFT_BLACK);
  } else {
    previousScannerMode = appMode;
    appMode = AppMode::WifiAudit;
    selectedAuditTool = 0;
    auditToolOpen = false;
  }
  syncWifiAuditRadio();
  drawCurrentScreen();
}

bool buttonPressed(ButtonState &button, uint32_t now)
{
  const bool pressed = digitalRead(button.pin) == LOW;
  if (pressed != button.rawPressed) {
    button.rawPressed = pressed;
    button.changedAtMs = now;
  }
  if (pressed != button.stablePressed && now - button.changedAtMs >= BUTTON_DEBOUNCE_MS) {
    button.stablePressed = pressed;
    if (pressed) {
      button.pressedAtMs = now;
    }
  }
  return button.stablePressed;
}

void handleSingleButton(const ButtonState &button, uint32_t heldMs)
{
  if (appMode == AppMode::WifiAudit) {
    if (&button == &upperButton) {
      if (auditToolOpen) {
        if (selectedAuditTool == AUDIT_TOOL_DEAUTH) {
          handleDeauthChannelButton(heldMs >= MODE_HOLD_MS);
          refreshDeauthMonitor();
        } else if (selectedAuditTool == AUDIT_TOOL_HIDDEN) {
          handleHiddenRevealButton(heldMs >= MODE_HOLD_MS);
          refreshHiddenReveal();
        }
        return;
      } else {
        selectedAuditTool = (selectedAuditTool + 1) % AUDIT_TOOL_COUNT;
      }
    } else {
      auditToolOpen = !auditToolOpen;
      syncWifiAuditRadio();
    }
    drawCurrentScreen();
  } else if (&button == &upperButton) {
    if (appMode == AppMode::Wifi) {
      selectNextWifiNetwork(button.label);
    } else {
      selectNextBleDevice(button.label);
    }
  } else if (appMode == AppMode::Bluetooth && heldMs >= MODE_HOLD_MS) {
    toggleBleActiveScan(button.label);
  } else {
    toggleDetailView(button.label);
  }
}

void handleButtons()
{
  static bool toolHoldHandled = false;
  const uint32_t now = millis();
  const bool upperWasRawPressed = upperButton.rawPressed;
  const bool upperWasPressed = upperButton.stablePressed;
  const bool lowerWasPressed = lowerButton.stablePressed;
  const bool upperPressed = buttonPressed(upperButton, now);
  const bool lowerPressed = buttonPressed(lowerButton, now);
  if (upperPressed && !upperWasPressed) {
    toolHoldHandled = false;
  }
  if (!buttonsArmed) {
    if (!timeReached(buttonsArmAtMs) || upperButton.rawPressed || lowerButton.rawPressed ||
        upperPressed || lowerPressed) {
      return;
    }

    buttonsArmed = true;
    Serial.printf("Buttons armed: %s=%d %s=%d\n",
                  upperButton.label,
                  digitalRead(upperButton.pin),
                  lowerButton.label,
                  digitalRead(lowerButton.pin));
    return;
  }

  if (buttonChord == ButtonChord::WaitForRelease) {
    if (!upperPressed && !lowerPressed) {
      buttonChord = ButtonChord::Idle;
    }
    return;
  }

  if (buttonChord == ButtonChord::Together) {
    const bool held = now - bothButtonsPressedAtMs >= MODE_HOLD_MS;
    if (!held && upperPressed && lowerPressed) {
      return;
    }

    buttonChord = upperPressed || lowerPressed ? ButtonChord::WaitForRelease : ButtonChord::Idle;
    if (held) {
      switchMode();
    } else {
      toggleWifiAuditMode();
    }
    return;
  }

  if (upperPressed && lowerPressed &&
      now - upperButton.pressedAtMs <= CHORD_WINDOW_MS &&
      now - lowerButton.pressedAtMs <= CHORD_WINDOW_MS) {
    if (appMode == AppMode::WifiAudit) {
      buttonChord = ButtonChord::WaitForRelease;
      toggleWifiAuditMode();
    } else {
      buttonChord = ButtonChord::Together;
      bothButtonsPressedAtMs = now;
    }
    return;
  }

  // A sweep hop can precede the screen refresh. Start a press on the channel
  // the user saw so it stays selected throughout the hold.
  if (deauthMonitorActive && !deauthChannelLocked && !upperWasRawPressed &&
      upperButton.rawPressed && !upperWasPressed && !lowerButton.rawPressed &&
      deauthDisplayedChannelIndex >= 0 && deauthDisplayedChannelIndex != deauthChannelIndex) {
    if (!tuneDeauthChannel(deauthDisplayedChannelIndex)) {
      deauthListeningChannel = 0;
    }
  }

  // Dispatch taps on release so the first button in a chord does not navigate.
  const uint32_t upperHeldMs = now - upperButton.pressedAtMs;
  if (upperWasPressed && !upperPressed && !toolHoldHandled) {
    handleSingleButton(upperButton, upperHeldMs);
  }
  if (lowerWasPressed && !lowerPressed) {
    handleSingleButton(lowerButton, now - lowerButton.pressedAtMs);
  }

  // Dispatch a solo Deauth or Hidden SSID hold once, while the button is still down.
  if ((deauthMonitorActive || hiddenRevealActive) && !toolHoldHandled && upperPressed && upperButton.rawPressed &&
      !lowerPressed && !lowerButton.rawPressed && upperHeldMs >= MODE_HOLD_MS) {
    toolHoldHandled = true;
    handleSingleButton(upperButton, upperHeldMs);
  }
}

void configureButtonPin(uint8_t pin)
{
  gpio_num_t gpio = static_cast<gpio_num_t>(pin);
  gpio_reset_pin(gpio);
  gpio_set_direction(gpio, GPIO_MODE_INPUT);
  gpio_set_pull_mode(gpio, GPIO_PULLUP_ONLY);
}

void initButtons()
{
  configureButtonPin(upperButton.pin);
  configureButtonPin(lowerButton.pin);
  delay(20);

  Serial.printf("Button raw at boot: %s=%d %s=%d\n",
                upperButton.label,
                digitalRead(upperButton.pin),
                lowerButton.label,
                digitalRead(lowerButton.pin));

  buttonsArmed = false;
  buttonsArmAtMs = millis() + 100;
}

void initBattery()
{
  pmuReady = pmu.begin();
  if (pmuReady) {
    batteryPrefsReady = batteryPrefs.begin("battery", false);
    if (batteryPrefsReady) {
      storedBatteryPercent = batteryPrefs.getInt("pct", -1);
      lastStoredBatteryPercent = storedBatteryPercent;
    }
    updateBattery(true);
    Serial.printf("AXP2602 battery: %d%% %.2fV %.3fA%s\n",
                  batteryPercent,
                  batteryVoltage,
                  batteryCurrent,
                  batteryCharging ? " charging" : "");
  } else {
    Serial.println("AXP2602 PMU not found");
  }
}

void setup()
{
  pinMode(LCD_BLK_POWER, OUTPUT);
  digitalWrite(LCD_BLK_POWER, HIGH);

  Serial.begin(115200);
  // Debug output must never hold up navigation when the USB host stops reading.
  Serial.setTxTimeoutMs(0);
  delay(300);
  Serial.println();
  Serial.println("LilyGO T-Display C5 WiFi analyzer booting...");

  initButtons();

  Wire.begin(IIC_SDA_PIN, IIC_SCL_PIN);
  initBattery();

  tft.init();
  tft.setRotation(1);
  tft.setTextSize(1);
  tft.setFont(&fonts::Font2);
  tft.setTextDatum(textdatum_t::top_left);
  drawBootScreen();
  delay(BOOT_SCREEN_MS);

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  initBleScanner();

  drawCurrentScreen();
  startWifiScan();
}

void loop()
{
  handleButtons();
  updateBattery();
  serviceDeauthMonitor();
  serviceHiddenReveal();

  if (scanning) {
    const int result = WiFi.scanComplete();
    if (result >= 0) {
      collectScanResults(result);
    } else if (result == WIFI_SCAN_FAILED) {
      finishFailedWifiScan();
    }
  } else if (appMode == AppMode::Wifi && timeReached(nextWifiScanMs)) {
    startWifiScan();
  }

  if (appMode == AppMode::Bluetooth && !bleScanning && millis() - lastBleScanMs >= BLE_SCAN_INTERVAL_MS) {
    startBleScan();
  }
  delay(5);
}
