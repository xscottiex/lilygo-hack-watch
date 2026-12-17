#include "report.h"

#include <stdio.h>
#include <string.h>
#include <inttypes.h>

#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_chip_info.h"
#include "esp_mac.h"
#include "esp_timer.h"

#include "../wifi/wifi.h"
#include "../wifi/wifi_aplist.h"
#include "../ui/tile-capture.h"

/* === Header / device info ============================================ */

void hackwatch_report_print_header(void)
{
  esp_chip_info_t chip;
  esp_chip_info(&chip);

  uint8_t mac[6];
  esp_efuse_mac_get_default(mac);

  printf("[HWREPORT] =============================\n");
  printf("[HWREPORT] HackWatch diagnostic\n");
  printf("[HWREPORT] fw    : HackWatch + Capture tile\n");
  printf("[HWREPORT] chip  : ESP32 r%" PRIu32 " cores=%" PRIu32 " rev=%" PRIu32 "\n",
         chip.model, chip.cores, chip.revision);
  printf("[HWREPORT] mac   : %02x:%02x:%02x:%02x:%02x:%02x\n",
         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  printf("[HWREPORT] heap  : %" PRIu32 " bytes free\n", esp_get_free_heap_size());
  printf("[HWREPORT] uptime: %" PRIu64 " ms\n", esp_timer_get_time() / 1000);

  wifi_mode_t mode = 0;
  if (esp_wifi_get_mode(&mode) == ESP_OK) {
    const char *m = "off";
    switch (mode) {
      case WIFI_MODE_STA:   m = "sta";   break;
      case WIFI_MODE_AP:    m = "ap";    break;
      case WIFI_MODE_APSTA: m = "apsta"; break;
      case WIFI_MODE_NULL:  m = "null";  break;
      default: break;
    }
    printf("[HWREPORT] wifi  : mode=%s\n", m);
  }

  printf("[HWREPORT] capture: %d EAPOL frame(s) in buffer\n",
         hackwatch_capture_get_frame_count());
  printf("[HWREPORT] =============================\n");
}

/* === Hex dump ======================================================= */

static void print_hex_ascii_line(const uint8_t *buf, int len)
{
  for (int i = 0; i < len; i++) {
    printf("%02x", buf[i]);
    if ((i + 1) % 32 == 0) printf("\n[HWREPORT] ");
  }
  if (len % 32 != 0) printf("\n");
}

void hackwatch_report_print_hex(void)
{
  hackwatch_report_print_header();

  const uint8_t *bssid = hackwatch_capture_get_bssid();
  printf("[HWREPORT] target bssid: %02x:%02x:%02x:%02x:%02x:%02x\n",
         bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);

  int n = hackwatch_capture_get_frame_count();
  if (n == 0) {
    printf("[HWREPORT] no frames captured - run a deauth+reconnect first\n");
    return;
  }
  for (int i = 0; i < n && i < HCAP_MAX_FRAMES; i++) {
    int len = hackwatch_capture_get_frame_len(i);
    const uint8_t *data = hackwatch_capture_get_frame_data(i);
    printf("[HWREPORT] frame %d (len=%d):\n[HWREPORT] ", i, len);
    print_hex_ascii_line(data, len);
  }
  printf("[HWREPORT] -- end hex report --\n");
}

/* === PCAP dump ======================================================
 *
 * Standard pcap format so aircrack-ng / tshark / hcxpcapngtool eat it.
 *
 *   global header (24 bytes):
 *     magic          0xa1b2c3d4
 *     version major  2
 *     version minor  4
 *     thiszone       0
 *     sigfigs        0
 *     snaplen        65535
 *     network        105  (LINKTYPE_IEEE802_11)
 *
 *   per-packet header (16 bytes):
 *     ts_sec         seconds
 *     ts_usec        microseconds
 *     incl_len       captured length
 *     orig_len       original length
 *
 * Followed by incl_len bytes of the raw 802.11 frame.
 *
 * We then base64 the whole thing so copy/paste over a serial terminal
 * survives line breaks / wrapping. Reassemble on the host with:
 *   base64 -d > capture.pcap
 *   aircrack-ng capture.pcap
 *   hcxpcapngtool -o cap.hc22000 capture.pcap
 *   hashcat -m 22000 cap.hc22000 wordlist.txt
 */

static const char b64_alphabet[] =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t b64_encode(const uint8_t *in, size_t in_len, char *out)
{
  size_t o = 0;
  for (size_t i = 0; i < in_len; i += 3) {
    uint32_t triple = ((uint32_t)in[i]) << 16;
    if (i + 1 < in_len) triple |= ((uint32_t)in[i + 1]) << 8;
    if (i + 2 < in_len) triple |= ((uint32_t)in[i + 2]);

    out[o++] = b64_alphabet[(triple >> 18) & 0x3F];
    out[o++] = b64_alphabet[(triple >> 12) & 0x3F];
    out[o++] = (i + 1 < in_len) ? b64_alphabet[(triple >> 6) & 0x3F] : '=';
    out[o++] = (i + 2 < in_len) ? b64_alphabet[triple & 0x3F]        : '=';
  }
  out[o] = 0;
  return o;
}

void hackwatch_report_print_pcap64(void)
{
  hackwatch_report_print_header();

  int n = hackwatch_capture_get_frame_count();
  if (n == 0) {
    printf("[HWREPORT] no frames captured - run a deauth+reconnect first\n");
    return;
  }

  /* Build the pcap file in a heap buffer. Each EAPOL frame is small (<256 B),
     the global header is 24 B, each per-packet header is 16 B. We need at
     most (24 + 16 * 4) + (256 * 4) = 1112 bytes for a full 4-way handshake. */
  size_t cap = 24 + n * 16 + 256 * n + 64;
  uint8_t *pcap = malloc(cap);
  if (!pcap) {
    printf("[HWREPORT] out of memory for pcap buffer (%u bytes)\n", (unsigned)cap);
    return;
  }
  size_t off = 0;

  /* Global header - little-endian */
  uint32_t magic = 0xa1b2c3d4;
  uint16_t ver_maj = 2, ver_min = 4;
  uint32_t thiszone = 0, sigfigs = 0, snaplen = 65535, network = 105;

  memcpy(pcap + off, &magic, 4); off += 4;
  memcpy(pcap + off, &ver_maj, 2); off += 2;
  memcpy(pcap + off, &ver_min, 2); off += 2;
  memcpy(pcap + off, &thiszone, 4); off += 4;
  memcpy(pcap + off, &sigfigs, 4); off += 4;
  memcpy(pcap + off, &snaplen, 4); off += 4;
  memcpy(pcap + off, &network, 4); off += 4;

  /* Timestamp */
  uint64_t us = esp_timer_get_time();
  uint32_t sec = (uint32_t)(us / 1000000);
  uint32_t sub = (uint32_t)(us % 1000000);

  for (int i = 0; i < n && i < HCAP_MAX_FRAMES; i++) {
    int len = hackwatch_capture_get_frame_len(i);
    const uint8_t *data = hackwatch_capture_get_frame_data(i);

    uint32_t incl = (uint32_t)len;
    uint32_t orig = incl;
    memcpy(pcap + off, &sec, 4); off += 4;
    memcpy(pcap + off, &sub, 4); off += 4;
    memcpy(pcap + off, &incl, 4); off += 4;
    memcpy(pcap + off, &orig, 4); off += 4;
    memcpy(pcap + off, data, len);
    off += len;
  }

  /* Base64 to ASCII, then wrap at 76 columns. */
  size_t b64_max = ((off + 2) / 3) * 4 + 8;
  char *b64 = malloc(b64_max);
  if (!b64) {
    free(pcap);
    printf("[HWREPORT] out of memory for base64 buffer\n");
    return;
  }
  b64_encode(pcap, off, b64);
  free(pcap);

  printf("[HWREPORT] pcap (base64): %u bytes -> %u b64 chars\n",
         (unsigned)off, (unsigned)strlen(b64));
  printf("[HWREPORT] --- BEGIN PCAP ---\n");
  /* Wrap at 76 chars for safe copy-paste */
  for (size_t i = 0; i < strlen(b64); i += 76) {
    printf("%.*s\n", 76, b64 + i);
  }
  printf("[HWREPORT] --- END PCAP ---\n");
  printf("[HWREPORT] host: base64 -d < above > capture.pcap\n");
  printf("[HWREPORT] host: hcxpcapngtool -o cap.hc22000 capture.pcap && hashcat -m 22000 cap.hc22000 wordlist.txt\n");

  free(b64);
}
