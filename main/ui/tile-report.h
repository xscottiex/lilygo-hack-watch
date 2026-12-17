#ifndef __INC_TILE_REPORT_H
#define __INC_TILE_REPORT_H

#include "ui/ui.h"

/*
 * tile_report_init()
 *
 * Adds the "Report" tile to the main menu (next to Settings). Two buttons:
 *
 *   Hex    - dumps a compact hex report over UART
 *   PCAP   - dumps a base64-encoded pcap of the captured EAPOL handshake
 *            ready for `base64 -d > capture.pcap` on the host
 *
 * Plug the watch into a host with a serial terminal at 115200 baud, tap
 * the button, copy the blob out, crack on a real GPU.
 */

tile_t *tile_report_init(void);

#endif
