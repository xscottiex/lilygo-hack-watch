#ifndef __INC_TILE_CAPTURE_H
#define __INC_TILE_CAPTURE_H

#include "ui/ui.h"

/*
 * tile_capture_init()
 *
 * Initialize the EAPOL handshake capture tile and link it into the
 * HackWatch WiFi menu (last position, swipe-right of the deauth tile).
 *
 * Workflow on the watch:
 *   1. Run a regular WiFi scan from the Scanner tile first.
 *   2. Open Capture, tap "Pick AP" to set the last-seen AP as target.
 *   3. Tap "Deauth" - the radio switches to monitor mode on the target's
 *      channel and a background loop fires 60 deauth frames over 3 s.
 *      Any client associated with the target will try to re-connect, and
 *      the 4-way EAPOL handshake lands in the live capture buffer.
 *   4. Watch the "n / 4" counter - when it hits 4 the handshake is
 *      complete.
 *   5. Tap "Save" - the captured frames are dumped as hex to the serial
 *      console under [HCAP] tags so you can paste them into a pcap.
 */

tile_t *tile_capture_init(void);

/* Accessors used by the Report tile (main/report/) to expose the live
 * handshake capture buffer. We deliberately do not define the struct here
 * so its layout stays private to tile-capture.c. */
#define HCAP_MAX_FRAMES 4
#define HCAP_FRAME_MAX  256

const uint8_t *hackwatch_capture_get_bssid(void);
int  hackwatch_capture_get_frame_count(void);
int  hackwatch_capture_get_frame_len(int slot);
const uint8_t *hackwatch_capture_get_frame_data(int slot);
uint32_t hackwatch_capture_get_timestamp_ms(void);

#endif
