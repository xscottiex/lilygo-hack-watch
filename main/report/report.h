#ifndef __INC_REPORT_H
#define __INC_REPORT_H

/*
 * Generates a single-shot diagnostic + handshake capture report and prints
 * it over UART. Two flavors:
 *
 *   hackwatch_report_print_hex()    -> compact hex, copy-paste-friendly
 *   hackwatch_report_print_pcap64() -> base64-encoded pcap, ready for
 *                                      `base64 -d > capture.pcap` on the host
 *
 * Both functions are safe to call from a tile button handler.
 */

#include <stddef.h>

void hackwatch_report_print_header(void);
void hackwatch_report_print_hex(void);
void hackwatch_report_print_pcap64(void);

#endif
