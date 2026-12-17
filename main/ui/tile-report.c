#include "tile-report.h"

#include <stdio.h>
#include <string.h>

#include "ui/ui.h"
#include "ui/label.h"
#include "ui/button.h"

#include "../report/report.h"
#include "tile-capture.h"

static tile_t         report_tile;
static widget_label_t report_title_lbl;
static widget_label_t report_status_lbl;
static widget_label_t report_count_lbl;
static widget_button_t report_hex_btn;
static widget_button_t report_pcap_btn;

static char psz_status[64];

static void refresh(void)
{
  int n = hackwatch_capture_get_frame_count();
  if (n == 0) {
    widget_label_set_text(&report_count_lbl, "no captures");
    snprintf(psz_status, sizeof(psz_status), "Idle");
  } else {
    snprintf(psz_status, sizeof(psz_status), "%d / 4 frames", n);
    widget_label_set_text(&report_count_lbl, psz_status);
  }
}

int report_tile_event_handler(tile_t *p_tile, tile_event_t event, int x, int y, int velocity)
{
  (void)p_tile; (void)x; (void)y; (void)velocity;
  if (event == TE_ENTER) refresh();
  return TE_PROCESSED;
}

int report_hex_btn_onclick(widget_t *p_widget)
{
  widget_label_set_text(&report_status_lbl, "Hex dump...");
  hackwatch_report_print_hex();
  widget_label_set_text(&report_status_lbl, "Hex sent");
  return TE_PROCESSED;
}

int report_pcap_btn_onclick(widget_t *p_widget)
{
  widget_label_set_text(&report_status_lbl, "PCAP dump...");
  hackwatch_report_print_pcap64();
  widget_label_set_text(&report_status_lbl, "PCAP sent");
  return TE_PROCESSED;
}

tile_t *tile_report_init(void)
{
  tile_init(&report_tile, NULL);
  tile_set_event_handler(&report_tile, report_tile_event_handler);

  widget_label_init(&report_title_lbl,  &report_tile, 3,  3, 200, 18, "Report");
  widget_label_init(&report_count_lbl,  &report_tile, 3, 22, 200, 16, "");
  widget_label_init(&report_status_lbl, &report_tile, 3, 40, 200, 16, "Idle");

  widget_button_init(&report_hex_btn,  &report_tile,   3, 70, 95, 32, "Hex");
  widget_button_init(&report_pcap_btn, &report_tile, 100, 70, 95, 32, "PCAP");

  widget_button_set_handler(&report_hex_btn,  report_hex_btn_onclick);
  widget_button_set_handler(&report_pcap_btn, report_pcap_btn_onclick);

  refresh();
  return &report_tile;
}
